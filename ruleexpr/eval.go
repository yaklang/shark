package ruleexpr

import (
	"fmt"
	"reflect"
	"strconv"
	"sync"
)

// Resolver supplies host bindings on first use in a run.
type Resolver interface{ Lookup(string) (any, bool) }

// MemberResolver can bypass reflection for frequently used fields and methods.
type MemberResolver interface{ RuleMember(string) (any, bool) }

type bindings map[string]any

func (b bindings) Lookup(name string) (any, bool) { v, ok := b[name]; return v, ok }

// Eval prepares a cached program and runs it once.
func Eval(source string, env map[string]any) (any, error) {
	p, err := Prepare(source)
	if err != nil {
		return nil, err
	}
	return p.Run(env)
}

// Run executes synchronously. Assignments are local to a run. The objects
// referenced by env (including byte slices and maps) remain caller-owned.
func (p *Program) Run(env map[string]any) (any, error) { return p.RunWithResolver(bindings(env)) }

type frame struct {
	program      *Program
	parent       *frame
	host         Resolver
	slots, stack []any
	iters        []iterator
	remaining    int
	depth        int
}
type closure struct {
	env  *frame
	body *Program
}
type tuple []any

var unbound = new(struct{ unused byte })
var frames = sync.Pool{New: func() any { return new(frame) }}

// RunWithResolver executes the same program with lazily supplied bindings.
func (p *Program) RunWithResolver(host Resolver) (result any, err error) {
	var f *frame
	// A host callback may retain a closure, so its lexical frames must never
	// be recycled for another packet.
	if p.captures {
		f = new(frame)
	} else {
		f = frames.Get().(*frame)
	}
	defer func() {
		if !p.captures {
			clear(f.slots)
			clear(f.stack[:cap(f.stack)])
			clear(f.iters)
			f.host = nil
			f.program = nil
			if cap(f.slots)+cap(f.stack) < 4096 && cap(f.iters) < 128 {
				frames.Put(f)
			}
		}
		if v := recover(); v != nil {
			if e, ok := v.(error); ok {
				err = fmt.Errorf("operator: %w", e)
			} else {
				err = fmt.Errorf("operator: %v", v)
			}
		}
	}()
	f.host = host
	f.remaining = 16 << 20
	f.init(p)
	return f.run(f), nil
}

func (f *frame) init(p *Program) {
	f.program = p
	if cap(f.slots) < len(p.names) {
		f.slots = make([]any, len(p.names))
	}
	f.slots = f.slots[:len(p.names)]
	for i := range f.slots {
		f.slots[i] = unbound
	}
	if cap(f.iters) < len(p.loops) {
		f.iters = make([]iterator, len(p.loops))
	}
	f.iters = f.iters[:len(p.loops)]
	if f.stack == nil {
		f.stack = make([]any, 0, 16)
	}
}

func (c *closure) invoke(args []any) any {
	if len(args) != c.body.params {
		panic("wrong number of rule arguments")
	}
	root := c.env
	for root.parent != nil {
		root = root.parent
	}
	if root.depth >= 64 {
		panic("rule call depth exceeded")
	}
	root.depth++
	defer func() { root.depth-- }()
	child := &frame{parent: c.env}
	child.init(c.body)
	copy(child.slots, args)
	return child.run(root)
}

func (f *frame) resolve(slot int) any {
	name := f.program.names[slot]
	parent := f
	for parent.parent != nil {
		parent = parent.parent
		for i, key := range parent.program.names {
			if key == name && parent.slots[i] != unbound {
				return parent.slots[i]
			}
		}
	}
	if parent.host != nil {
		if v, ok := parent.host.Lookup(name); ok {
			return v
		}
	}
	panic("unknown rule binding " + name)
}

func (f *frame) run(root *frame) any {
	p := f.program
	s := f.stack[:0]
	slots := f.slots
	var result any
	for pc := 0; pc < len(p.code); {
		root.remaining--
		if root.remaining < 0 {
			panic("rule operation budget exceeded")
		}
		ins := p.code[pc]
		pc++
		a, b := int(ins.a), int(ins.b)
		top := len(s) - 1
		switch ins.op {
		case opConst:
			s = append(s, p.constants[a])
		case opLoad, opTest:
			if slots[a] == unbound {
				slots[a] = f.resolve(a)
			}
			if ins.op == opTest {
				pred := p.predicates[b]
				if root.remaining >= pred.skip {
					if matched, ok := pred.match(slots[a]); ok {
						root.remaining -= pred.skip
						pc += pred.skip
						s = append(s, matched)
						continue
					}
				}
			}
			s = append(s, slots[a])
		case opStore:
			slots[a] = s[top]
			s = s[:top]
			result = nil
		case opResult:
			result = s[top]
			s = s[:top]
		case opReturn:
			return s[top]
		case opJump:
			pc = a
		case opTrue, opFalse:
			if truth(s[top]) == (ins.op == opTrue) {
				pc = a
			}
			s = s[:top]
		case opAnd, opOr:
			if v := truth(s[top]); v == (ins.op == opOr) {
				s[top] = v
				pc = a
			} else {
				s = s[:top]
			}
		case opBool:
			s[top] = truth(s[top])
		case opNot:
			s[top] = !truth(s[top])
		case opNeg:
			s[top] = -number(s[top])
		case opPos:
			s[top] = number(s[top])
		case opComplement:
			s[top] = ^number(s[top])
		case opMember:
			s[top] = member(s[top], p.constants[a].(string))
		case opIndex:
			s[top-1] = index(s[top-1], s[top])
			s = s[:top]
		case opKeepIndex:
			s = append(s, index(s[top-1], s[top]))
		case opSetIndex:
			setIndex(s[top-2], s[top-1], s[top])
			s = s[:top-2]
			result = nil
		case opSlice:
			s[top-2] = slice(s[top-2], s[top-1], s[top])
			s = s[:top-1]
		case opLiteral:
			start := len(s) - b
			s = append(s[:start], literal(p.constants[a].(reflect.Type), s[start:]))
		case opConvert:
			s[top] = convert(s[top], p.constants[a].(reflect.Type)).Interface()
		case opNormalize:
			if numeric(s[top]) {
				s[top] = number(s[top])
			}
		case opCall, opAppend:
			spread := a < 0
			if spread {
				a = -a
			}
			start := top - a
			args := s[start+1 : len(s) : len(s)]
			if spread {
				args = expand(args)
			}
			if ins.op == opCall {
				s[start] = call(s[start], args)
			} else {
				v := reflect.ValueOf(s[start])
				for _, arg := range args {
					v = reflect.Append(v, convert(arg, v.Type().Elem()))
				}
				slots[b] = v.Interface()
				s[start] = slots[b]
			}
			s = s[:start+1]
		case opUnpack:
			start := len(s) - b
			f.assign(p.constants[a].([]int), s[start:])
			s = s[:start]
			result = nil
		case opClosure:
			s = append(s, &closure{f, p.constants[a].(*Program)})
		case opReduce:
			if p.reductions[b].run(s[top], p.loops[a], slots, root) {
				s = s[:top]
				result = nil
				pc = int(p.code[pc].a)
				continue
			}
			fallthrough
		case opIter:
			f.iters[a].reset(s[top])
			s = s[:top]
		case opNext:
			if !f.iters[b].next(p.loops[b], slots) {
				pc = a
			}
		case opLen:
			switch v := s[top].(type) {
			case nil:
				s[top] = 0
			case []byte:
				s[top] = len(v)
			case string:
				s[top] = len(v)
			default:
				s[top] = reflect.ValueOf(v).Len()
			}
		case opInt:
			switch s[top].(type) {
			case string, []byte:
				x, err := strconv.Atoi(asString(s[top]))
				if err != nil {
					panic(err)
				}
				s[top] = x
			default:
				s[top] = number(s[top])
			}
		case opString:
			s[top] = asString(s[top])
		case opByte:
			s[top] = byte(number(s[top]))
		case opUint64:
			s[top] = uint64(number(s[top]))
		case opPanic:
			panic(fmt.Errorf("rule rejected: %v", s[top]))
		case opAssert:
			if !truth(s[top-1]) {
				panic(fmt.Errorf("rule rejected: %v", s[top]))
			}
			s[top-1] = nil
			s = s[:top]
		case opChoose:
			if truth(s[top-2]) {
				s[top-2] = s[top-1]
			} else {
				s[top-2] = s[top]
			}
			s = s[:top-1]
		default:
			s[top-1] = binary(ins.op, s[top-1], s[top])
			s = s[:top]
		}
	}
	return result
}

func (f *frame) assign(dst []int, args []any) {
	n := 0
	put := func(v any) {
		if n < len(dst) && f.program.names[dst[n]] != "_" {
			f.slots[dst[n]] = v
		}
		n++
	}
	for _, x := range args {
		if vs, ok := x.(tuple); ok {
			for _, v := range vs {
				put(v)
			}
		} else {
			put(x)
		}
	}
	if n != len(dst) {
		panic(fmt.Sprintf("assignment: got %d results, want %d", n, len(dst)))
	}
}

func expand(args []any) []any {
	n := len(args) - 1
	tail := reflect.ValueOf(args[n])
	out := make([]any, n, n+tail.Len())
	copy(out, args)
	for i := 0; i < tail.Len(); i++ {
		out = append(out, tail.Index(i).Interface())
	}
	return out
}
