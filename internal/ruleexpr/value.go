package ruleexpr

import (
	"fmt"
	"go/ast"
	"go/token"
	"reflect"
	"strconv"
	"strings"
)

func numeric(v any) bool {
	switch v.(type) {
	case int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64:
		return true
	}
	return false
}
func number(v any) int {
	switch x := v.(type) {
	case int:
		return x
	case uint8:
		return int(x)
	case uint16:
		return int(x)
	case uint32:
		return int(x)
	case uint64:
		return int(x)
	case uint:
		return int(x)
	case int8:
		return int(x)
	case int16:
		return int(x)
	case int32:
		return int(x)
	case int64:
		return int(x)
	case bool:
		if x {
			return 1
		}
		return 0
	}
	panic(fmt.Sprintf("expected integer, got %T", v))
}
func truth(v any) bool {
	if v == nil {
		return false
	}
	switch x := v.(type) {
	case bool:
		return x
	case string:
		return x != ""
	case []byte:
		return len(x) > 0
	}
	if numeric(v) {
		return number(v) != 0
	}
	return !reflect.ValueOf(v).IsZero()
}
func asString(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case []byte:
		return string(x)
	case nil:
		return ""
	}
	return fmt.Sprint(v)
}
func isNil(v any) bool {
	if v == nil {
		return true
	}
	switch r := reflect.ValueOf(v); r.Kind() {
	case reflect.Pointer, reflect.Map, reflect.Slice, reflect.Func, reflect.Interface:
		return r.IsNil()
	}
	return false
}
func Equal(a, b any) bool {
	if a == nil || b == nil {
		return isNil(a) && isNil(b)
	}
	if numeric(a) && numeric(b) {
		return number(a) == number(b)
	}
	switch a.(type) {
	case string, []byte:
		switch b.(type) {
		case string, []byte:
			return asString(a) == asString(b)
		}
	}
	return reflect.DeepEqual(a, b)
}
func contains(container, needle any) bool {
	if s, ok := container.(string); ok {
		return strings.Contains(s, asString(needle))
	}
	rv := reflect.ValueOf(container)
	if rv.Kind() == reflect.Map {
		return rv.MapIndex(convert(needle, rv.Type().Key())).IsValid()
	}
	for i := 0; i < rv.Len(); i++ {
		if Equal(rv.Index(i).Interface(), needle) {
			return true
		}
	}
	return false
}
func binary(op token.Token, a, b any) any {
	switch op {
	case token.EQL:
		return Equal(a, b)
	case token.NEQ:
		return !Equal(a, b)
	}
	if x, ok := a.(string); ok {
		y := asString(b)
		switch op {
		case token.ADD:
			return x + y
		case token.LSS:
			return x < y
		case token.LEQ:
			return x <= y
		case token.GTR:
			return x > y
		case token.GEQ:
			return x >= y
		}
	}
	x, y := number(a), number(b)
	switch op {
	case token.LSS:
		return x < y
	case token.LEQ:
		return x <= y
	case token.GTR:
		return x > y
	case token.GEQ:
		return x >= y
	case token.ADD:
		return x + y
	case token.SUB:
		return x - y
	case token.MUL:
		return x * y
	case token.QUO:
		return x / y
	case token.REM:
		return x % y
	case token.SHL:
		return x << y
	case token.SHR:
		return x >> y
	case token.AND:
		return x & y
	case token.OR:
		return x | y
	case token.XOR:
		return x ^ y
	case token.AND_NOT:
		return x &^ y
	}
	panic("unsupported operator " + op.String())
}
func member(obj any, key string) any {
	if obj == nil {
		panic("nil receiver for " + key)
	}
	if m, ok := obj.(map[string]any); ok {
		return m[key]
	}
	if str, ok := obj.(string); ok {
		switch key {
		case "HasPrefix":
			return func(x string) bool { return strings.HasPrefix(str, x) }
		case "HasSuffix":
			return func(x string) bool { return strings.HasSuffix(str, x) }
		case "Contains":
			return func(x string) bool { return strings.Contains(str, x) }
		case "Lower":
			return func() string { return strings.ToLower(str) }
		case "Trim":
			return func(chars string) string { return strings.Trim(str, chars) }
		case "SplitN":
			return func(sep string, n int) []string { return strings.SplitN(str, sep, n) }
		case "Split":
			return func(sep string) []string { return strings.Split(str, sep) }
		case "ReplaceAll":
			return func(old, new string) string { return strings.ReplaceAll(str, old, new) }
		}
	}
	rv := reflect.ValueOf(obj)
	if v := reflect.Indirect(rv); v.Kind() == reflect.Struct {
		if f := v.FieldByName(key); f.IsValid() && f.CanInterface() {
			return f.Interface()
		}
	}
	if m := rv.MethodByName(key); m.IsValid() {
		return m.Interface()
	}
	panic(fmt.Sprintf("unknown member %T.%s", obj, key))
}
func convert(v any, t reflect.Type) reflect.Value {
	if v == nil {
		return reflect.Zero(t)
	}
	rv := reflect.ValueOf(v)
	if rv.Type().AssignableTo(t) {
		return rv
	}
	if c, ok := v.(*closure); ok && t.Kind() == reflect.Func {
		return reflect.MakeFunc(t, func(args []reflect.Value) []reflect.Value {
			vs := make([]any, len(args))
			for i, x := range args {
				vs[i] = x.Interface()
			}
			c.invoke(vs)
			return nil
		})
	}
	if rv.Type().ConvertibleTo(t) {
		return rv.Convert(t)
	}
	panic(fmt.Sprintf("cannot use %T as %s", v, t))
}
func (c *closure) invoke(args []any) any {
	if c.env.limits.depth >= 64 {
		panic("rule call depth exceeded")
	}
	// Recursive calls share a lexical parent, so count dynamic calls separately.
	c.env.limits.depth++
	defer func() { c.env.limits.depth-- }()
	child := &scope{program: c.env.program, parent: c.env, vars: make(map[string]any), limits: c.env.limits}
	i := 0
	for _, field := range c.fn.Type.Params.List {
		for _, name := range field.Names {
			child.vars[name.Name] = args[i]
			i++
		}
	}
	return child.block(c.fn.Body.List).value
}
func (s *scope) call(n *ast.CallExpr) any {
	if id, ok := n.Fun.(*ast.Ident); ok && id.Name == "make" {
		return reflect.MakeMap(literalType(n.Args[0])).Interface()
	}
	args := make([]any, 0, len(n.Args))
	for _, a := range n.Args {
		args = append(args, s.expr(a))
	}
	if n.Ellipsis.IsValid() {
		last := reflect.ValueOf(args[len(args)-1])
		args = args[:len(args)-1]
		for i := 0; i < last.Len(); i++ {
			args = append(args, last.Index(i).Interface())
		}
	}
	switch x := n.Fun.(type) {
	case *ast.Ident:
		switch x.Name {
		case "newValue":
			if len(args) == 2 && numeric(args[1]) {
				args[1] = number(args[1])
			}
		case "panic":
			panic(fmt.Errorf("rule rejected: %v", args[0]))
		case "assert":
			if !truth(args[0]) {
				panic(fmt.Errorf("rule rejected: %v", args[1]))
			}
			return nil
		case "choose":
			if truth(args[0]) {
				return args[1]
			}
			return args[2]
		case "len":
			if args[0] == nil {
				return 0
			}
			return reflect.ValueOf(args[0]).Len()
		case "int":
			switch args[0].(type) {
			case string, []byte:
				value, err := strconv.Atoi(asString(args[0]))
				if err != nil {
					panic(err)
				}
				return value
			}
			return number(args[0])
		case "byte":
			return byte(number(args[0]))
		case "uint64":
			return uint64(number(args[0]))
		case "string":
			return asString(args[0])
		}
	case *ast.ArrayType:
		return convert(args[0], literalType(x)).Interface()
	case *ast.SelectorExpr:
		// Match the metadata representation shared by the native tree builders.
		if x.Sel.Name == "AddInfo" && len(args) == 2 && numeric(args[1]) {
			args[1] = number(args[1])
		}
		if x.Sel.Name == "Append" {
			rv := reflect.ValueOf(s.expr(x.X))
			for _, a := range args {
				rv = reflect.Append(rv, convert(a, rv.Type().Elem()))
			}
			s.set(x.X, rv.Interface())
			return rv.Interface()
		}
	}
	fn := s.expr(n.Fun)
	if c, ok := fn.(*closure); ok {
		return c.invoke(args)
	}
	rv := reflect.ValueOf(fn)
	if rv.Kind() != reflect.Func {
		panic(fmt.Sprintf("expected callable, got %T", fn))
	}
	t := rv.Type()
	in := make([]reflect.Value, len(args))
	for i, a := range args {
		var typ reflect.Type
		if t.IsVariadic() && i >= t.NumIn()-1 {
			typ = t.In(t.NumIn() - 1).Elem()
		} else {
			typ = t.In(i)
		}
		in[i] = convert(a, typ)
	}
	out := rv.Call(in)
	switch len(out) {
	case 0:
		return nil
	case 1:
		return out[0].Interface()
	}
	vs := make(tuple, len(out))
	for i, v := range out {
		vs[i] = v.Interface()
	}
	return vs
}
