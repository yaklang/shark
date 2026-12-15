package stream_parser

import (
	"fmt"
	"strconv"
	"strings"
	"sync"

	"github.com/yaklang/shark/internal/ruleexpr"

	"github.com/yaklang/shark/bin-parser/parser/base"
	"github.com/yaklang/shark/internal/utils"
)

// These are closed, declarative operations, not a second Yak interpreter.
// Compilation recognizes the COMPLETE operator before running any operation.
// Plans own only immutable source, field names and lookup tables; nodes,
// transactions, results and callbacks always belong to the invocation.
type operatorPlan struct {
	kind   string
	source string
	run    func(*planExecution) bool
	ports  *portDispatchPlan
}

var operatorPlans = utils.NewLRUCache[*operatorPlan](512)

type embeddedPlanEntry struct {
	once sync.Once
	plan *operatorPlan
	err  error
}

// The embedded source set is finite and immutable. Pin both admitted plans
// and negative decisions for this build; a mixed corpus must not evict and
// re-lex unsupported rules on every pass through a bounded general LRU.
var embeddedPlans sync.Map

func embeddedOperatorEntry(source string) *embeddedPlanEntry {
	entry, exists := embeddedPlans.Load(source)
	if !exists {
		entry, _ = embeddedPlans.LoadOrStore(source, &embeddedPlanEntry{})
	}
	return entry.(*embeddedPlanEntry)
}

func loadEmbeddedOperatorPlan(source string) (*operatorPlan, error) {
	p := embeddedOperatorEntry(source)
	p.once.Do(func() { p.plan, p.err = loadOperatorPlan(source) })
	return p.plan, p.err
}

type planExecution struct {
	plan       *operatorPlan
	this       *operatorNode
	location   string
	occurrence int
}

func (e *planExecution) at(expression string) { e.atNth(expression, 0) }
func (e *planExecution) atNth(expression string, occurrence int) {
	e.location, e.occurrence = expression, occurrence
}

func (e *planExecution) diagnostic(v any) error { return fmt.Errorf("operator: %v", v) }
func planTokens(source string) string           { return strings.Join(planLex(source), " ") }
func planLex(source string) []string            { return ruleexpr.Tokens(source) }

const operatorProgramSourceLimit = 64 << 10

func loadOperatorPlan(source string) (*operatorPlan, error) {
	if len(source) > operatorProgramSourceLimit {
		return nil, nil
	}
	return operatorPlans.GetOrLoad(source, func() (plan *operatorPlan, err error) {
		defer func() {
			if recovered := recover(); recovered != nil {
				err = fmt.Errorf("compile operator plan: %v", recovered)
			}
		}()
		tokens := planTokens(source)
		plan = compileSequencePlan(tokens)
		if plan == nil {
			plan = compilePortDispatchPlan(tokens)
		}
		if plan == nil {
			plan = compileByteLoopPlan(tokens)
		}
		if plan == nil {
			plan = compileFieldDispatchPlan(tokens)
		}
		if plan == nil {
			plan = compileBoundedDispatchPlan(tokens)
		}
		if plan == nil {
			plan = compileOptionsLoopPlan(tokens)
		}
		if plan == nil {
			plan = compileNativeCallPlan(tokens)
		}
		if plan == nil {
			return nil, nil
		}
		plan.source = source
		return plan, nil
	})
}

func execOperatorPlan(node *base.Node, source string, process func(*base.Node) (func(bool), error), modes []string) (handled bool, err error) {
	if len(modes) == 0 || modes[0] != ParserMode || node == nil || !embeddedOperatorSources()[source] {
		return false, nil
	}
	if node.Ctx.GetBool("operatorPlanLegacy") || node.Ctx.GetBool("preparedOperatorLegacy") {
		return false, nil
	}
	plan, err := loadEmbeddedOperatorPlan(source)
	if err != nil || plan == nil {
		return false, nil
	}
	if plan.kind == "native-call" && node.Ctx.GetBool("nativeBridgeLegacy") {
		return false, nil
	}
	e := &planExecution{plan: plan, this: convertOperatorNode(node, process)}
	handled = true
	defer func() {
		if recovered := recover(); recovered != nil {
			err = e.diagnostic(recovered)
		}
	}()
	return plan.run(e), nil
}

type sequenceStep struct {
	method, name, expression string
	occurrence               int
}

func compileSequencePlan(tokens string) *operatorPlan {
	var steps []sequenceStep
	occurrences := make(map[string]int)
	rest := tokens
	for strings.HasPrefix(rest, "this . ") {
		method, next, ok := strings.Cut(strings.TrimPrefix(rest, "this . "), " ( ")
		if !ok || method != "ProcessSubNode" && method != "ProcessByType" {
			break
		}
		quoted, next, ok := strings.Cut(next, " )")
		name, err := strconv.Unquote(quoted)
		if !ok || err != nil {
			return nil
		}
		expression := "this." + method + "(" + quoted + ")"
		steps = append(steps, sequenceStep{method, name, expression, occurrences[expression]})
		occurrences[expression]++
		rest = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(next), ";"))
	}
	if len(steps) == 0 {
		return nil
	}
	tail := rest == planTokens(frameTrailerPlanSource)
	if rest != "" && !tail {
		return nil
	}
	return &operatorPlan{kind: "sequence", run: func(e *planExecution) bool {
		for _, step := range steps {
			e.atNth(step.expression, step.occurrence)
			if step.method == "ProcessSubNode" {
				e.this.processSubNodeDiscard(step.name)
			} else {
				e.this.processByTypeDiscard(step.name)
			}
		}
		if tail {
			e.at("this.HasMaxLength()")
			if !e.this.HasMaxLength() {
				return true
			}
			e.at("this.Length()")
			length := e.this.Length()
			e.at("this.GetMaxLength()")
			if length >= e.this.GetMaxLength() {
				return true
			}
			e.at(`this.NewUnknownNode("Frame Trailer")`)
			n := e.this.NewUnknownNode("Frame Trailer")
			e.at("this.GetMaxLength()")
			maximum := e.this.GetMaxLength()
			e.at("this.Length()")
			length = e.this.Length()
			e.at("tail.SetMaxLength(this.GetMaxLength()-this.Length())")
			n.SetMaxLength(maximum - length)
			e.at("tail.Process()")
			n.processDiscard()
		}
		return true
	}}
}

const frameTrailerPlanSource = `if this.HasMaxLength() && this.Length() < this.GetMaxLength() {
 tail = this.NewUnknownNode("Frame Trailer")
 tail.SetMaxLength(this.GetMaxLength()-this.Length())
 tail.Process()
}`

const byteLoopPlanSource = `for {
 res, op = this.TryProcessByType("PeekByte")
 if !op.OK { op.Recovery(); break }
 op.Recovery()
 ele = this.NewElement()
 ele.Process()
}`

func compileByteLoopPlan(tokens string) *operatorPlan {
	// Semicolons and newlines are equivalent here, but semicolons remain tokens
	// elsewhere (notably inside for clauses).
	canonical := func(s string) string { return strings.ReplaceAll(planTokens(s), " ;", "") }
	if strings.ReplaceAll(tokens, " ;", "") != canonical(byteLoopPlanSource) {
		return nil
	}
	return &operatorPlan{kind: "byte-loop", run: func(e *planExecution) bool {
		for {
			e.at(`this.TryProcessByType("PeekByte")`)
			op := e.this.tryProcessByTypeDiscard("PeekByte")
			if op.ok {
				e.atNth("op.Recovery()", 1)
			} else {
				e.at("op.Recovery()")
			}
			op.recovery()
			if !op.ok {
				break
			}
			e.at("this.NewElement()")
			ele := e.this.NewElement()
			e.at("ele.Process()")
			ele.processDiscard()
		}
		return true
	}}
}
