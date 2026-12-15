package ruleexpr

func (p *parser) block() {
	p.expect("{")
	p.statements(false)
	p.expect("}")
}

func (p *parser) statements(cases bool) {
	p.enter()
	defer p.leave()
	for {
		for p.take(";") {
		}
		word := p.peek(0)
		if word == "" || word == "}" || cases && (word == "case" || word == "default") {
			return
		}
		switch word {
		case "return":
			p.at++
			switch p.peek(0) {
			case ";", "}", "":
				p.push(nil)
			default:
				p.expr(0)
			}
			p.emit(opReturn)
		case "assert":
			if p.peek(1) == "(" {
				p.simple()
				break
			}
			p.at++
			p.expr(0)
			if p.take(",") {
				p.expr(0)
			} else {
				p.push("assertion failed")
			}
			p.emit(opAssert)
			p.emit(opResult)
		case "if":
			p.conditional()
		case "for":
			p.loop()
		case "switch":
			p.selection()
		case "break":
			if p.control == nil {
				p.fail("break outside loop or switch")
			}
			p.at++
			p.control.breaks = append(p.control.breaks, p.emit(opJump))
		case "continue":
			target := p.control
			for target != nil && target.again < 0 {
				target = target.parent
			}
			if target == nil {
				p.fail("continue outside loop")
			}
			p.at++
			p.emit(opJump, target.again)
		case "{":
			p.block()
		default:
			p.simple()
		}
		switch p.peek(0) {
		case ";", "}", "":
		default:
			p.fail("expected end of statement, got %q", p.peek(0))
		}
	}
}

func (p *parser) simple() {
	if p.take("var") && p.peek(1) != "=" && p.peek(1) != ":=" && p.peek(1) != "," {
		i := p.slot(p.name())
		p.push(nil)
		p.emit(opStore, i)
		return
	}
	if p.tokens[p.at].kind == identifier && p.peek(1) == "," {
		var dst []int
		for {
			dst = append(dst, p.slot(p.name()))
			if !p.take(",") {
				break
			}
		}
		if !p.take(":=") {
			p.expect("=")
		}
		n := 0
		for {
			p.expr(0)
			n++
			if !p.take(",") {
				break
			}
		}
		p.emit(opUnpack, p.constant(dst), n)
		return
	}
	assignable := p.expr(0)
	op := p.peek(0)
	switch op {
	case "=", ":=", "++", "--", "+=", "-=", "*=", "/=", "%=", "<<=", ">>=", "&=", "|=", "^=", "&^=":
	default:
		p.emit(opResult)
		return
	}
	end := len(p.code) - 1
	lhs := p.code[end]
	indexed := lhs.op == opIndex
	if !assignable || !indexed && lhs.op != opLoad {
		p.fail("invalid assignment target")
	}
	p.at++
	if op == "=" || op == ":=" {
		p.code = p.code[:end]
		p.expr(0)
	} else {
		if indexed {
			p.code[end].op = opKeepIndex
		}
		if op == "++" || op == "--" {
			p.push(1)
		} else {
			p.expr(0)
		}
		p.emit(infix[op[:len(op)-1]].op)
	}
	if indexed {
		p.emit(opSetIndex)
	} else {
		p.emit(opStore, int(lhs.a))
	}
}

func (p *parser) conditional() {
	var exits []int
	p.expect("if")
	for {
		p.expr(0)
		next := p.emit(opFalse)
		p.block()
		elif := p.take("elif")
		if !elif && !p.take("else") {
			p.patch(next)
			break
		}
		exits = append(exits, p.emit(opJump))
		p.patch(next)
		if !elif && !p.take("if") {
			p.block()
			break
		}
	}
	for _, pc := range exits {
		p.patch(pc)
	}
}

// For a three-clause loop, continue jumps to the post statement. The
// initial jump over that statement avoids copying or relocating bytecode.
func (p *parser) loop() {
	p.expect("for")
	n := 1
	if p.peek(1) == "," {
		n = 3
	}
	again, exit := len(p.code), -1
	switch {
	case p.peek(0) == "range" || p.peek(n) == "in" || (p.peek(n) == "=" || p.peek(n) == ":=") && p.peek(n+1) == "range":
		it := iteration{-1, -1}
		if !p.take("range") {
			it.key = p.variable()
			if p.take(",") {
				it.value = p.variable()
			}
			if p.take("in") {
				if n == 1 {
					it.key, it.value = -1, it.key
				}
			} else {
				if !p.take(":=") {
					p.expect("=")
				}
				p.expect("range")
			}
		}
		p.expr(0)
		i := len(p.loops)
		p.loops = append(p.loops, it)
		p.emit(opIter, i)
		again = len(p.code)
		exit = p.emit(opNext, 0, i)
	case p.peek(0) == "{":
	default:
		if p.peek(0) != ";" {
			p.simple()
		}
		if p.take(";") {
			cond := len(p.code)
			if p.peek(0) != ";" {
				p.expr(0)
				exit = p.emit(opFalse)
			}
			p.expect(";")
			skip := p.emit(opJump)
			again = len(p.code)
			if p.peek(0) != "{" {
				p.simple()
			}
			p.emit(opJump, cond)
			p.patch(skip)
		} else {
			exit = len(p.code) - 1
			if p.code[exit].op != opResult {
				p.fail("expected loop condition")
			}
			p.code[exit].op = opFalse
		}
	}
	p.begin(again)
	p.block()
	p.emit(opJump, again)
	if exit >= 0 {
		p.patch(exit)
	}
	p.end()
}

func (p *parser) variable() int {
	if p.take("_") {
		return -1
	}
	return p.slot(p.name())
}

func (p *parser) selection() {
	p.expect("switch")
	tag := p.slot("")
	if p.peek(0) == "{" {
		p.push(true)
	} else {
		p.expr(0)
	}
	p.emit(opStore, tag)
	p.expect("{")
	p.begin(-1)
	fallback := -1
	for !p.take("}") {
		var matches []int
		def := p.take("default")
		if def {
			if fallback >= 0 {
				p.fail("duplicate default case")
			}
		} else {
			p.expect("case")
			for {
				p.emit(opLoad, tag)
				p.expr(0)
				p.emit(opEq)
				matches = append(matches, p.emit(opTrue))
				if !p.take(",") {
					break
				}
			}
		}
		p.expect(":")
		next := p.emit(opJump)
		if def {
			fallback = len(p.code)
		}
		for _, pc := range matches {
			p.patch(pc)
		}
		p.statements(true)
		p.control.breaks = append(p.control.breaks, p.emit(opJump))
		p.patch(next)
	}
	if fallback >= 0 {
		p.emit(opJump, fallback)
	}
	p.end()
}
