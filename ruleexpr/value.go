package ruleexpr

import (
	"fmt"
	"reflect"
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

// Reuse boxed small integers for length/offset arithmetic and byte sums.
// Larger values remain ordinary Go ints with the same overflow semantics.
var small = func() [1024]any {
	var values [1024]any
	for i := range values {
		values[i] = i
	}
	return values
}()

func boxed(x int) any {
	if uint(x) < uint(len(small)) {
		return small[x]
	}
	return x
}

func binary(op opcode, a, b any) any {
	switch op {
	case opIn, opNotIn:
		return contains(b, a) != (op == opNotIn)
	case opEq:
		return Equal(a, b)
	case opNe:
		return !Equal(a, b)
	}
	if x, ok := a.(string); ok {
		y := asString(b)
		switch op {
		case opAdd:
			return x + y
		case opLt:
			return x < y
		case opLe:
			return x <= y
		case opGt:
			return x > y
		case opGe:
			return x >= y
		}
	}
	x, y := number(a), number(b)
	switch op {
	case opLt:
		return x < y
	case opLe:
		return x <= y
	case opGt:
		return x > y
	case opGe:
		return x >= y
	case opAdd:
		return boxed(x + y)
	case opSub:
		return boxed(x - y)
	case opMul:
		return x * y
	case opDiv:
		return x / y
	case opRem:
		return x % y
	case opShl:
		return x << y
	case opShr:
		return x >> y
	case opBitAnd:
		return x & y
	case opBitOr:
		return x | y
	case opXor:
		return x ^ y
	case opClear:
		return x &^ y
	}
	panic("unsupported operator")
}
func member(obj any, key string) any {
	if obj == nil {
		panic("nil receiver for " + key)
	}
	if obj, ok := obj.(MemberResolver); ok {
		if v, found := obj.RuleMember(key); found {
			return v
		}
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

// Function is a direct host call. Its arguments are borrowed until return.
// A non-nil error stops evaluation and is available through errors.Is/As.
type Function func(args []any) (any, error)

func call(fn any, args []any) any {
	switch f := fn.(type) {
	case Function:
		result, err := f(args)
		if err != nil {
			panic(err)
		}
		return result
	case *closure:
		return f.invoke(args)
	}
	switch len(args) {
	case 0:
		switch f := fn.(type) {
		case func():
			f()
			return nil
		case func() any:
			return f()
		case func() uint64:
			return f()
		case func() int:
			return f()
		case func() bool:
			return f()
		case func() string:
			return f()
		case func() error:
			return f()
		case func(...string) uint64:
			return f()
		}
	case 1:
		if f, ok := fn.(func(any) string); ok {
			return f(args[0])
		}
		if f, ok := fn.(func(uint64, ...string)); ok && numeric(args[0]) {
			f(uint64(number(args[0])))
			return nil
		}
		if arg, ok := args[0].(string); ok {
			switch f := fn.(type) {
			case func(string) any:
				return f(arg)
			case func(string) bool:
				return f(arg)
			case func(string) error:
				return f(arg)
			case func(string):
				f(arg)
				return nil
			}
		}
	case 2:
		if f, ok := fn.(func(string, any)); ok {
			if key, ok := args[0].(string); ok {
				f(key, args[1])
				return nil
			}
		}
	}
	rv := reflect.ValueOf(fn)
	if rv.Kind() != reflect.Func {
		panic(fmt.Sprintf("expected callable, got %T", fn))
	}
	t := rv.Type()
	if !t.IsVariadic() && len(args) != t.NumIn() || t.IsVariadic() && len(args) < t.NumIn()-1 {
		panic(fmt.Sprintf("wrong argument count for %s: got %d", t, len(args)))
	}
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
