package ruleexpr

// Keep the original instructions after each fused operation. A type miss
// executes them in place. The same PCs and instruction budget apply to either
// path, including continue targets and short-circuit branches.
type predicate struct {
	index int // -1 reads the length
	cmp   opcode
	rhs   int
	skip  int
}

type reduction struct {
	slot   int
	op     opcode
	mask   int
	stride int // Next, loop body and back edge
}

func (p *Program) optimize() {
	for _, v := range p.constants {
		if child, ok := v.(*Program); ok {
			child.optimize()
		}
	}
	// A jump into the middle of a candidate may supply a different operand.
	// Keep these joins as ordinary instructions.
	joins := make([]bool, len(p.code)+1)
	for _, ins := range p.code {
		switch ins.op {
		case opJump, opTrue, opFalse, opAnd, opOr, opNext:
			joins[ins.a] = true
		}
	}
	for pc, ins := range p.code {
		switch ins.op {
		case opIter:
			if r, ok := p.reductionAt(pc); ok {
				p.code[pc].op = opReduce
				p.code[pc].b = int32(len(p.reductions))
				p.reductions = append(p.reductions, r)
			}
		case opLoad:
			if test, ok := p.predicateAt(pc, joins); ok {
				p.code[pc].op = opTest
				p.code[pc].b = int32(len(p.predicates))
				p.predicates = append(p.predicates, test)
			}
		}
	}
}

func (p *Program) predicateAt(pc int, joins []bool) (predicate, bool) {
	code := p.code[pc:]
	if len(code) < 4 {
		return predicate{}, false
	}
	test := predicate{index: -1, skip: 3}
	switch code[1].op {
	case opLen:
	case opConst:
		if len(code) < 5 || code[2].op != opIndex {
			return predicate{}, false
		}
		index, ok := p.constants[code[1].a].(int)
		if !ok || index < 0 {
			return predicate{}, false
		}
		test.index = index
		test.skip++
	default:
		return predicate{}, false
	}
	for i := 1; i <= test.skip; i++ {
		if joins[pc+i] {
			return predicate{}, false
		}
	}
	c, cmp := code[test.skip-1], code[test.skip].op
	if c.op != opConst || cmp < opEq || cmp > opGe {
		return predicate{}, false
	}
	rhs, ok := p.constants[c.a].(int)
	test.cmp, test.rhs = cmp, rhs
	return test, ok
}

func (t predicate) match(data any) (bool, bool) {
	var x int
	switch d := data.(type) {
	case []byte:
		x = len(d)
		if t.index >= 0 {
			x = int(d[t.index])
		}
	case string:
		x = len(d)
		if t.index >= 0 {
			x = int(d[t.index])
		}
	default:
		return false, false
	}
	switch t.cmp {
	case opEq:
		return x == t.rhs, true
	case opNe:
		return x != t.rhs, true
	case opLt:
		return x < t.rhs, true
	case opLe:
		return x <= t.rhs, true
	case opGt:
		return x > t.rhs, true
	case opGe:
		return x >= t.rhs, true
	}
	return false, false
}

// Recognize a complete, side-effect-free range body of the form
// acc = (acc OP [int(]value[)]) [& mask]. The caller can still observe the
// final key and value. An empty range must leave all three slots untouched.
func (p *Program) reductionAt(pc int) (reduction, bool) {
	code := p.code
	binding := p.loops[code[pc].a]
	next := pc + 1
	if binding.value < 0 || next >= len(code) || code[next].op != opNext {
		return reduction{}, false
	}
	exit := int(code[next].a)
	if exit-next < 6 || code[exit-1].op != opJump || int(code[exit-1].a) != next {
		return reduction{}, false
	}
	body := code[next+1 : exit-1]
	first, last := body[0], body[len(body)-1]
	slot := int(first.a)
	if first.op != opLoad || last.op != opStore || first.a != last.a || slot == binding.value || slot == binding.key ||
		body[1].op != opLoad || int(body[1].a) != binding.value {
		return reduction{}, false
	}
	rest := body[2 : len(body)-1]
	if rest[0].op == opInt {
		rest = rest[1:]
	}
	if len(rest) != 1 && len(rest) != 3 {
		return reduction{}, false
	}
	r := reduction{slot: slot, op: rest[0].op, mask: -1, stride: exit - next}
	switch r.op {
	case opAdd, opSub, opBitAnd, opBitOr, opXor:
	default:
		return reduction{}, false
	}
	if len(rest) == 3 {
		if rest[1].op != opConst || rest[2].op != opBitAnd {
			return reduction{}, false
		}
		mask, ok := p.constants[rest[1].a].(int)
		if !ok {
			return reduction{}, false
		}
		r.mask = mask
	}
	return r, true
}

func (r reduction) run(data any, it iteration, slots []any, root *frame) bool {
	b, ok := data.([]byte)
	if !ok || len(b) == 0 || len(b) > (root.remaining-1)/r.stride {
		return false
	}
	acc, ok := slots[r.slot].(int)
	if !ok {
		return false
	}
	root.remaining -= len(b)*r.stride + 1 // include the final unsuccessful Next
	// Keep the accumulator in a register and dispatch once per range.
	switch r.op {
	case opAdd, opSub:
		// Reducing modulo a power of two (or the machine word) can
		// defer masking until the end. Sparse masks need every step.
		if r.mask&(r.mask+1) == 0 {
			total := byteSum(b)
			if r.op == opSub {
				total = -total
			}
			acc = (acc + total) & r.mask
		} else if r.op == opAdd {
			for _, v := range b {
				acc = (acc + int(v)) & r.mask
			}
		} else {
			for _, v := range b {
				acc = (acc - int(v)) & r.mask
			}
		}
	case opBitAnd:
		for _, v := range b {
			acc &= int(v)
		}
		acc &= r.mask
	case opBitOr:
		for _, v := range b {
			acc |= int(v)
		}
		acc &= r.mask
	case opXor:
		for _, v := range b {
			acc ^= int(v)
		}
		acc &= r.mask
	}
	if it.key >= 0 {
		slots[it.key] = boxed(len(b) - 1)
	}
	slots[it.value] = b[len(b)-1]
	slots[r.slot] = boxed(acc)
	return true
}

// Sum groups independently to shorten the dependency chain. The caller's
// instruction budget bounds the input, including on 32-bit platforms.
func byteSum(b []byte) int {
	var s0, s1, s2, s3 int
	for len(b) >= 4 {
		s0 += int(b[0])
		s1 += int(b[1])
		s2 += int(b[2])
		s3 += int(b[3])
		b = b[4:]
	}
	total := s0 + s1 + s2 + s3
	for _, v := range b {
		total += int(v)
	}
	return total
}
