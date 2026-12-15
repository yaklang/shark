package base

import (
	"bytes"
	"fmt"
	"maps"

	yaml "github.com/yaklang/shark/internal/orderedyaml"
	"github.com/yaklang/shark/ruleexpr"
)

// Rule owns the immutable construction plan and bytecode for one custom YAML
// document. It never registers a path or writes into the embedded rule cache.
type Rule struct {
	tree     cachedRulePlan
	programs map[string]*ruleexpr.Program
}

// CompileRule compiles trusted YAML and checks all expression bodies up front.
func CompileRule(source []byte) (*Rule, error) {
	r := &Rule{programs: make(map[string]*ruleexpr.Program)}
	if err := yaml.Unmarshal(source, &r.tree.document); err != nil {
		return nil, err
	}
	if len(r.tree.document) == 0 {
		return nil, fmt.Errorf("empty rule document")
	}
	if err := r.compileExpressions(r.tree.document); err != nil {
		return nil, err
	}
	plan, err := compileRulePlan("root", r.tree.document)
	if err != nil {
		return nil, err
	}
	r.tree.plan = plan
	return r, nil
}

func (r *Rule) compileExpressions(v any) error {
	switch items := v.(type) {
	case yaml.MapSlice:
		for _, item := range items {
			switch item.Key {
			case "operator", "out", "input":
				src, ok := item.Value.(string)
				if !ok {
					return fmt.Errorf("%s requires an expression", item.Key)
				}
				if _, ok := r.programs[src]; ok {
					continue
				}
				p, err := ruleexpr.Compile(src)
				if err != nil {
					return fmt.Errorf("%s: %w", item.Key, err)
				}
				r.programs[src] = p
			default:
				if err := r.compileExpressions(item.Value); err != nil {
					return fmt.Errorf("%v: %w", item.Key, err)
				}
			}
		}
	case []any:
		for _, item := range items {
			if err := r.compileExpressions(item); err != nil {
				return err
			}
		}
	}
	return nil
}

const ctxRule = "shark.customRule"

type invocation struct {
	rule      *Rule
	functions extensions
}

type extensions map[string]ruleexpr.Function

func (e extensions) RuleMember(name string) (any, bool) { v, ok := e[name]; return v, ok }

// Parse constructs a fresh tree for one bounded input. Functions are visible
// only through ext.name in this tree, including deferred Result calls.
func (r *Rule) Parse(data []byte, functions map[string]ruleexpr.Function) (*Node, error) {
	root := r.tree.plan.newRoot(r.tree.document)
	root.Cfg.SetItem(CfgLength, uint64(len(data))*8)
	root.Ctx.SetItem(ctxRule, &invocation{r, maps.Clone(functions)})
	if err := root.Parse(NewBitReader(bytes.NewReader(data))); err != nil {
		return nil, err
	}
	return root, nil
}

// Expression resolves precompiled custom bodies before the shared cache.
func (n *Node) Expression(source string) (*ruleexpr.Program, error) {
	if n != nil && n.Ctx != nil {
		if i, ok := n.Ctx.GetItem(ctxRule).(*invocation); ok {
			if p := i.rule.programs[source]; p != nil {
				return p, nil
			}
		}
	}
	return ruleexpr.Prepare(source)
}

// Extensions provides the per-parse namespace used by the rule VM.
func (n *Node) Extensions() (any, bool) {
	if n != nil && n.Ctx != nil {
		if i, ok := n.Ctx.GetItem(ctxRule).(*invocation); ok {
			return i.functions, true
		}
	}
	return nil, false
}

// RuleMember resolves common field projections without reflection.
func (n *NodeValue) RuleMember(name string) (any, bool) {
	switch name {
	case "Value":
		return n.Value, true
	case "Name":
		return n.Name, true
	case "Child":
		return n.Child, true
	case "Children":
		return n.Children, true
	}
	return nil, false
}
