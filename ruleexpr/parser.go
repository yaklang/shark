package ruleexpr

import (
	"reflect"
	"strconv"
)

type parser struct {
	*compiler
	src       string
	tokens    []token
	at, depth int
}

func (p *parser) fail(msg string, args ...any) {
	panic(parseError{syntax(p.src, p.tokens[p.at].pos, msg, args...)})
}
func (p *parser) enter() {
	p.depth++
	if p.depth > 256 {
		p.fail("nesting limit exceeded")
	}
}
func (p *parser) leave() { p.depth-- }
func (p *parser) peek(n int) string {
	if p.at+n >= len(p.tokens) {
		return ""
	}
	return p.tokens[p.at+n].text
}
func (p *parser) take(s string) bool {
	if p.peek(0) != s {
		return false
	}
	p.at++
	return true
}
func (p *parser) expect(s string) {
	if !p.take(s) {
		p.fail("expected %q, got %q", s, p.peek(0))
	}
}
func (p *parser) name() string {
	t := p.tokens[p.at]
	if t.kind != identifier {
		p.fail("expected an identifier, got %q", t.text)
	}
	p.at++
	return t.text
}

// Precedence climbing emits the left operand first. Lazy operators branch
// around the right operand, leaving exactly one value on either path.
func (p *parser) expr(min int) (assignable bool) {
	p.enter()
	defer p.leave()
	assignable = p.prefix()
	for {
		bin, ok := infix[p.peek(0)]
		if !ok || bin.prec < min {
			break
		}
		assignable = false
		p.at++
		if bin.op == opNotIn {
			p.expect("in")
		}
		if bin.op == opAnd || bin.op == opOr {
			done := p.emit(bin.op)
			p.expr(bin.prec + 1)
			p.emit(opBool)
			p.patch(done)
		} else {
			p.expr(bin.prec + 1)
			p.emit(bin.op)
		}
	}
	if min == 0 && p.take("?") {
		assignable = false
		otherwise := p.emit(opFalse)
		p.expr(0)
		p.expect(":")
		done := p.emit(opJump)
		p.patch(otherwise)
		p.expr(0)
		p.patch(done)
	}
	return assignable
}

func (p *parser) prefix() (assignable bool) {
	t := p.tokens[p.at]
	switch t.text {
	case "!", "not", "+", "-", "^":
		p.at++
		p.expr(6)
		switch t.text {
		case "!", "not":
			p.emit(opNot)
		case "+":
			p.emit(opPos)
		case "-":
			p.emit(opNeg)
		case "^":
			p.emit(opComplement)
		}
		return
	case "(":
		if p.arrow() {
			p.function(true)
		} else {
			p.at++
			assignable = p.expr(0)
			p.expect(")")
		}
	case "func":
		p.at++
		p.function(false)
	case "true", "false":
		p.at++
		p.push(t.text == "true")
	case "nil", "undefined":
		p.at++
		p.push(nil)
	case "[":
		if p.peek(1) == "]" && scalarTypes[p.peek(2)] != nil {
			typ := p.literalType()
			if p.take("(") {
				p.expr(0)
				p.expect(")")
				p.emit(opConvert, p.constant(typ))
			} else {
				p.expect("{")
				p.literal(typ, "}")
			}
		} else {
			p.at++
			p.literal(reflect.TypeFor[[]any](), "]")
		}
	case "{":
		p.at++
		p.literal(reflect.TypeFor[map[string]any](), "}")
	case "map":
		if p.peek(1) == "[" && scalarTypes[p.peek(2)] != nil && p.peek(3) == "]" && scalarTypes[p.peek(4)] != nil {
			typ := p.literalType()
			p.expect("{")
			p.literal(typ, "}")
		} else {
			assignable = true
			p.emit(opLoad, p.slot(p.name()))
		}
	case "make":
		p.at++
		p.expect("(")
		typ := p.literalType()
		if typ.Kind() != reflect.Map {
			p.fail("make requires a map type")
		}
		p.expect(")")
		p.emit(opLiteral, p.constant(typ), 0)
	default:
		switch t.kind {
		case integer:
			v, err := strconv.ParseUint(t.text, 0, 64)
			if err != nil {
				p.fail("%v", err)
			}
			p.at++
			p.push(int(v))
		case quoted:
			p.stringLiteral()
		case identifier:
			name := p.name()
			if name == "b" && p.tokens[p.at].kind == quoted {
				p.stringLiteral()
				p.emit(opConvert, p.constant(reflect.TypeFor[[]byte]()))
			} else if f, ok := builtins[name]; ok && p.peek(0) == "(" {
				n := p.args()
				if n != f.arity {
					p.fail("%s requires %d argument(s)", name, f.arity)
				}
				p.emit(f.op)
			} else {
				assignable = true
				p.emit(opLoad, p.slot(name))
			}
		default:
			p.fail("expected expression, got %q", t.text)
		}
	}
	for {
		switch p.peek(0) {
		case ".":
			p.at++
			key := p.name()
			if key == "Append" && p.peek(0) == "(" {
				recv := p.code[len(p.code)-1]
				if !assignable || recv.op != opLoad {
					p.fail("Append needs a variable receiver")
				}
				p.emit(opAppend, p.args(), int(recv.a))
			} else {
				p.emit(opMember, p.constant(key))
			}
			assignable = false
		case "(":
			assignable = false
			fn := p.code[len(p.code)-1]
			n := p.args()
			// Keep metadata integers consistent with the native node builders.
			if n == 2 && (fn.op == opLoad && p.names[fn.a] == "newValue" || fn.op == opMember && p.constants[fn.a] == "AddInfo") {
				p.emit(opNormalize)
			}
			p.emit(opCall, n)
		case "[":
			assignable = false
			p.at++
			if p.take(":") {
				p.push(nil)
			} else {
				p.expr(0)
				if p.take("]") {
					assignable = true
					p.emit(opIndex)
					continue
				}
				p.expect(":")
			}
			if p.peek(0) == "]" {
				p.push(nil)
			} else {
				p.expr(0)
			}
			p.expect("]")
			p.emit(opSlice)
		default:
			return
		}
	}
}

func (p *parser) stringLiteral() {
	s := p.peek(0)
	v, err := strconv.Unquote(s)
	if err != nil {
		p.fail("invalid string %q", s)
	}
	p.at++
	if s[0] == '\'' && len(v) == 1 {
		p.push(v[0])
	} else {
		p.push(v)
	}
}

func (p *parser) literalType() reflect.Type {
	if p.take("map") {
		p.expect("[")
		key := p.scalarType()
		p.expect("]")
		return reflect.MapOf(key, p.scalarType())
	}
	p.expect("[")
	p.expect("]")
	return reflect.SliceOf(p.scalarType())
}

func (p *parser) scalarType() reflect.Type {
	t := scalarTypes[p.peek(0)]
	if t == nil {
		p.fail("unsupported scalar type %q", p.peek(0))
	}
	p.at++
	return t
}

func (p *parser) literal(typ reflect.Type, end string) {
	n := 0
	for p.peek(0) != end {
		p.expr(0)
		n++
		if typ.Kind() == reflect.Map {
			p.expect(":")
			p.expr(0)
			n++
		}
		if !p.take(",") {
			break
		}
	}
	p.expect(end)
	p.emit(opLiteral, p.constant(typ), n)
}

// A negative argument count marks a final spread argument.
func (p *parser) args() int {
	p.expect("(")
	n := 0
	for p.peek(0) != ")" {
		p.expr(0)
		n++
		if p.take("...") {
			n = -n
			break
		}
		if !p.take(",") {
			break
		}
	}
	p.expect(")")
	return n
}

func (p *parser) arrow() bool {
	for j := p.at + 1; j < len(p.tokens); j++ {
		t := p.tokens[j]
		if t.kind == identifier || t.text == "," {
			continue
		}
		return t.text == ")" && p.tokens[j+1].text == "=>"
	}
	return false
}

func (p *parser) function(arrow bool) {
	parent := p.compiler
	p.compiler = newCompiler()
	p.expect("(")
	for p.peek(0) != ")" {
		name := p.name()
		if _, ok := p.slots[name]; ok {
			p.fail("duplicate parameter %q", name)
		}
		p.slot(name)
		p.params++
		if !p.take(",") {
			break
		}
	}
	p.expect(")")
	if arrow {
		p.expect("=>")
	}
	p.block()
	child := p.Program
	p.compiler = parent
	p.captures = true
	p.emit(opClosure, p.constant(child))
}
