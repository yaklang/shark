// Package ruleexpr compiles the expression language used in Shark's YAML
// rules. Source and host bindings must be trusted. Packet bytes are data.
package ruleexpr

import (
	"reflect"

	"github.com/yaklang/shark/internal/utils"
)

type opcode uint8

const (
	opConst opcode = iota
	opLoad
	opStore
	opResult
	opReturn
	opJump
	opFalse
	opTrue
	opAnd
	opOr
	opBool
	opNeg
	opPos
	opNot
	opComplement
	opAdd
	opSub
	opMul
	opDiv
	opRem
	opShl
	opShr
	opBitAnd
	opBitOr
	opXor
	opClear
	opEq
	opNe
	opLt
	opLe
	opGt
	opGe
	opIn
	opNotIn
	opMember
	opIndex
	opKeepIndex
	opSetIndex
	opSlice
	opConvert
	opLiteral
	opCall
	opAppend
	opNormalize
	opUnpack
	opClosure
	opIter
	opNext
	opLen
	opInt
	opString
	opByte
	opUint64
	opPanic
	opAssert
	opChoose
	opTest
	opReduce
)

// Operands address constant/slot tables or absolute instruction indices.
// No instruction contains a reference to a packet or a host function.
type instruction struct {
	op   opcode
	a, b int32
}

type iteration struct{ key, value int }

// Program is immutable after compilation. Independent runs do not share
// variables, temporary storage or instruction budgets.
type Program struct {
	code       []instruction
	constants  []any
	names      []string
	loops      []iteration
	predicates []predicate
	reductions []reduction
	params     int
	captures   bool
}

var cache = utils.NewLRUCache[*Program](2048)

// Prepare reuses compiled programs from the bounded cache used by YAML rules.
func Prepare(source string) (*Program, error) {
	return cache.GetOrLoad(source, func() (*Program, error) { return Compile(source) })
}

// Compile parses and emits bytecode in one pass, without accessing the cache.
func Compile(source string) (program *Program, err error) {
	tokens, err := lex(source)
	if err != nil {
		return nil, err
	}
	p := parser{src: source, tokens: tokens, compiler: newCompiler()}
	defer func() {
		if v := recover(); v != nil {
			if e, ok := v.(parseError); ok {
				err = e.err
				return
			}
			panic(v)
		}
	}()
	p.statements(false)
	p.expect("")
	p.Program.optimize()
	return p.Program, nil
}

type parseError struct{ err error }
type control struct {
	parent *control
	breaks []int
	again  int // continue target, or -1 for a switch
}

type compiler struct {
	*Program
	slots   map[string]int
	control *control
}

func newCompiler() *compiler { return &compiler{Program: &Program{}, slots: make(map[string]int)} }

func (c *compiler) slot(name string) int {
	if i, ok := c.slots[name]; ok {
		return i
	}
	i := len(c.names)
	c.names = append(c.names, name)
	if name != "" {
		c.slots[name] = i
	}
	return i
}

func (c *compiler) constant(value any) int {
	i := len(c.constants)
	c.constants = append(c.constants, value)
	return i
}

func (c *compiler) emit(op opcode, args ...int) int {
	pc := len(c.code)
	ins := instruction{op: op}
	if len(args) > 0 {
		ins.a = int32(args[0])
	}
	if len(args) > 1 {
		ins.b = int32(args[1])
	}
	c.code = append(c.code, ins)
	return pc
}

func (c *compiler) push(x any)       { c.emit(opConst, c.constant(x)) }
func (c *compiler) patch(pc int)     { c.code[pc].a = int32(len(c.code)) }
func (c *compiler) begin(target int) { c.control = &control{parent: c.control, again: target} }
func (c *compiler) end() {
	for _, pc := range c.control.breaks {
		c.patch(pc)
	}
	c.control = c.control.parent
}

var scalarTypes = map[string]reflect.Type{
	"byte": reflect.TypeFor[byte](), "bool": reflect.TypeFor[bool](), "int": reflect.TypeFor[int](),
	"string": reflect.TypeFor[string](), "any": reflect.TypeFor[any](),
}

var builtins = map[string]struct {
	op    opcode
	arity int
}{
	"len": {opLen, 1}, "int": {opInt, 1}, "string": {opString, 1}, "byte": {opByte, 1},
	"uint64": {opUint64, 1}, "panic": {opPanic, 1}, "assert": {opAssert, 2}, "choose": {opChoose, 3},
}

var infix = map[string]struct {
	op   opcode
	prec int
}{
	"||": {opOr, 1}, "&&": {opAnd, 2},
	"==": {opEq, 3}, "!=": {opNe, 3}, "<": {opLt, 3}, "<=": {opLe, 3}, ">": {opGt, 3}, ">=": {opGe, 3}, "in": {opIn, 3}, "not": {opNotIn, 3},
	"+": {opAdd, 4}, "-": {opSub, 4}, "|": {opBitOr, 4}, "^": {opXor, 4},
	"*": {opMul, 5}, "/": {opDiv, 5}, "%": {opRem, 5}, "<<": {opShl, 5}, ">>": {opShr, 5}, "&": {opBitAnd, 5}, "&^": {opClear, 5},
}
