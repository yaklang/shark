package stream_parser

import (
	"fmt"
	"slices"
	"strings"

	"github.com/yaklang/shark/bin-parser/parser/base"
	"github.com/yaklang/shark/internal/utils"
	"github.com/yaklang/shark/ruleexpr"
)

const ctxParseState = "__bin_parser_parse_state"

// Short lists are cheaper to add up than to track.
const listProgressMinimum = 16

// maxNodeDepth bounds nodes being parsed inside one another. A rule can refer to
// itself, so the input chooses the depth. The deepest message in the test corpus
// needs 25; a nested BER element takes two.
const maxNodeDepth = 64

// parseState belongs to one node tree and is only meaningful while that tree is
// being parsed. Imported rules have their own context but share this value.
type parseState struct {
	active []*base.Node
	lists  map[*base.Node]*listProgress
	// live is set once rule code holds a raw *base.Node or replaces children.
	// Later changes may then go unnoticed, so every length is read from the
	// tree again.
	live bool
	// drained is set once a field without any boundary has read to the end.
	// Recovering a backup restores it together with the input.
	drained bool
}

// listProgress is the consumed length of a list's leading, finished elements.
type listProgress struct {
	count int
	bits  uint64
	last  *base.Node
	stale bool
}

func (s *parseState) enter(node *base.Node) error {
	if len(s.active) >= maxNodeDepth {
		return fmt.Errorf("rule nesting exceeds %d nodes", maxNodeDepth)
	}
	s.active = append(s.active, node)
	if p := s.lists[node]; p != nil && !p.stale {
		delete(s.lists, node)
	}
	return nil
}

func (s *parseState) leave() {
	s.active[len(s.active)-1] = nil
	s.active = s.active[:len(s.active)-1]
	if len(s.active) == 0 {
		s.lists = nil
		s.drained = false
	}
}

// parseStateOf returns nil outside a parse, where all reads stay live.
func parseStateOf(node *base.Node) *parseState {
	if node.Ctx == nil {
		return nil
	}
	s, _ := node.Ctx.GetItem(ctxParseState).(*parseState)
	if s == nil || len(s.active) == 0 || s.live {
		return nil
	}
	return s
}

func (s *parseState) isActive(node *base.Node) bool {
	for i := len(s.active) - 1; i >= 0; i-- {
		if s.active[i] == node {
			return true
		}
	}
	return false
}

// finishedElements extends and returns the progress of every element of a long
// list except the last one. It returns nil when the elements must be read live.
func finishedElements(list *base.Node) *listProgress {
	children := list.Children
	if len(children) <= listProgressMinimum || !list.Cfg.GetBool(CfgIsList) {
		return nil
	}
	s := parseStateOf(list)
	if s == nil {
		return nil
	}
	p := s.lists[list]
	if p == nil {
		p = &listProgress{}
		if s.lists == nil {
			s.lists = make(map[*base.Node]*listProgress)
		}
		s.lists[list] = p
	}
	if p.stale {
		return nil
	}
	if p.count > len(children) || p.count > 0 && children[p.count-1] != p.last {
		*p = listProgress{}
	}
	for p.count < len(children)-1 {
		child := children[p.count]
		// An unnamed element can match an absent length-for-start-field.
		if child.Name == "" || s.isActive(child) {
			return nil
		}
		p.bits += calcNodeConsumedLength(child)
		p.last = child
		p.count++
	}
	return p
}

// nodeChanging must precede any write by rule code that can alter how much a
// node consumed. Lists that already moved past the node are read live again.
func nodeChanging(node *base.Node) {
	s := parseStateOf(node)
	if s == nil {
		return
	}
	for {
		parent, _ := node.Cfg.GetItem(CfgParent).(*base.Node)
		if parent == nil {
			return
		}
		n := len(parent.Children)
		isLast := n > 0 && parent.Children[n-1] == node
		p := s.lists[parent]
		if (!isLast || p != nil && p.count == n) && parent.Cfg.GetBool(CfgIsList) {
			if p == nil {
				p = &listProgress{}
				if s.lists == nil {
					s.lists = make(map[*base.Node]*listProgress)
				}
				s.lists[parent] = p
			}
			p.stale = true
		}
		node = parent
	}
}

func cfgChanging(node *base.Node, key string) {
	switch key {
	case CfgNodeResult, CfgConsumedBits:
		nodeChanging(node)
	case CfgParent, CfgIsList:
		// nodeChanging finds the affected lists through these.
		readLive(node)
	}
}

// exposeNode returns a configuration or context value to rule code.
func exposeNode(node *base.Node, value any) any {
	switch value.(type) {
	case *base.Node, map[string]*base.Node:
		readLive(node)
	}
	return value
}

// exposeExpression handles expressions that can reach a raw node: through the
// out binding, a result's Origin, or a value given to a caller's Go function.
func exposeExpression(node *base.Node, code string, out bool) {
	s := parseStateOf(node)
	if s == nil {
		return
	}
	_, ext := node.Extensions()
	exposed := out && strings.Contains(code, "node")
	if strings.Contains(code, "Origin") || ext && strings.Contains(code, "ext") {
		uses := identifierUsesOf(code)
		exposed = exposed || uses.origin || ext && uses.ext
	}
	if exposed {
		s.live = true
	}
}

// identifierUses tells identifiers from quoted field names and longer words,
// however the expression is spaced.
type identifierUses struct{ origin, ext bool }

var identifierUsesCache = utils.NewLRUCache[identifierUses](2048)

func identifierUsesOf(code string) identifierUses {
	uses, _ := identifierUsesCache.GetOrLoad(code, func() (identifierUses, error) {
		tokens := ruleexpr.Tokens(code)
		return identifierUses{slices.Contains(tokens, "Origin"), slices.Contains(tokens, "ext")}, nil
	})
	return uses
}

// readLive ends progress tracking for the rest of the parse.
func readLive(node *base.Node) {
	if s := parseStateOf(node); s != nil {
		s.live = true
	}
}
