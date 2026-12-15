package ruleexpr

import (
	"fmt"
	"go/ast"
	"go/token"
	"reflect"
	"strconv"
)

type limits struct{ steps, depth int }

type scope struct {
	*program
	vars   map[string]any
	parent *scope
	limits *limits
}
type closure struct {
	env *scope
	fn  *ast.FuncLit
}
type tuple []any
type flow struct {
	kind  token.Token
	value any
}

// Eval runs one transaction with private variables, a bounded operation count
// and bounded call depth. No data from the invocation enters the program cache.
func Eval(source string, bindings map[string]any) (result any, err error) {
	defer func() {
		if v := recover(); v != nil {
			err = fmt.Errorf("operator: %v", v)
		}
	}()
	p, err := compile(source)
	if err != nil {
		return nil, err
	}
	s := &scope{program: p, vars: bindings, limits: &limits{steps: 16 << 20}}
	if s.vars == nil {
		s.vars = make(map[string]any)
	}
	r := s.block(p.body)
	if r.kind != 0 && r.kind != token.RETURN {
		return nil, fmt.Errorf("unexpected %s outside loop", r.kind)
	}
	return r.value, nil
}
func (s *scope) tick() {
	s.limits.steps--
	if s.limits.steps < 0 {
		panic("rule operation budget exceeded")
	}
}
func (s *scope) lookup(name string) (any, bool) {
	for e := s; e != nil; e = e.parent {
		if v, ok := e.vars[name]; ok {
			return v, true
		}
	}
	return nil, false
}
func (s *scope) block(list []ast.Stmt) flow {
	var result flow
	for _, stmt := range list {
		result = s.stmt(stmt)
		if result.kind != 0 {
			break
		}
	}
	return result
}
func (s *scope) stmt(stmt ast.Stmt) flow {
	s.tick()
	switch n := stmt.(type) {
	case nil, *ast.EmptyStmt:
	case *ast.BlockStmt:
		return s.block(n.List)
	case *ast.ExprStmt:
		return flow{value: s.expr(n.X)}
	case *ast.ReturnStmt:
		var v any
		if len(n.Results) > 0 {
			v = s.expr(n.Results[0])
		}
		return flow{kind: token.RETURN, value: v}
	case *ast.BranchStmt:
		return flow{kind: n.Tok}
	case *ast.AssignStmt:
		if len(n.Lhs) == 1 && len(n.Rhs) == 1 {
			v := s.expr(n.Rhs[0])
			if n.Tok != token.ASSIGN && n.Tok != token.DEFINE {
				v = binary(n.Tok-token.ADD_ASSIGN+token.ADD, s.expr(n.Lhs[0]), v)
			}
			s.set(n.Lhs[0], v)
		} else {
			var vs []any
			for _, r := range n.Rhs {
				v := s.expr(r)
				if many, ok := v.(tuple); ok {
					vs = append(vs, many...)
				} else {
					vs = append(vs, v)
				}
			}
			if len(vs) != len(n.Lhs) {
				panic(fmt.Sprintf("assignment: got %d results, want %d", len(vs), len(n.Lhs)))
			}
			for i, l := range n.Lhs {
				s.set(l, vs[i])
			}
		}
	case *ast.IncDecStmt:
		op := token.ADD
		if n.Tok == token.DEC {
			op = token.SUB
		}
		s.set(n.X, binary(op, s.expr(n.X), 1))
	case *ast.IfStmt:
		s.stmt(n.Init)
		if truth(s.expr(n.Cond)) {
			return s.block(n.Body.List)
		}
		return s.stmt(n.Else)
	case *ast.ForStmt:
		for s.stmt(n.Init); n.Cond == nil || truth(s.expr(n.Cond)); s.stmt(n.Post) {
			s.tick()
			r := s.block(n.Body.List)
			if r.kind == token.RETURN {
				return r
			}
			if r.kind == token.BREAK {
				break
			}
		}
	case *ast.RangeStmt:
		item := func(k, v any) flow { s.tick(); s.set(n.Key, k); s.set(n.Value, v); return s.block(n.Body.List) }
		src := s.expr(n.X)
		rv := reflect.ValueOf(src)
		switch rv.Kind() {
		case reflect.Map:
			it := rv.MapRange()
			for it.Next() {
				r := item(it.Key().Interface(), it.Value().Interface())
				if r.kind == token.RETURN {
					return r
				}
				if r.kind == token.BREAK {
					break
				}
			}
		case reflect.Slice, reflect.Array, reflect.String:
			for i := 0; i < rv.Len(); i++ {
				r := item(i, rv.Index(i).Interface())
				if r.kind == token.RETURN {
					return r
				}
				if r.kind == token.BREAK {
					break
				}
			}
		default:
			for i, limit := 0, number(src); i < limit; i++ {
				r := item(i, i)
				if r.kind == token.RETURN {
					return r
				}
				if r.kind == token.BREAK {
					break
				}
			}
		}
	case *ast.SwitchStmt:
		s.stmt(n.Init)
		var tag any = true
		if n.Tag != nil {
			tag = s.expr(n.Tag)
		}
		var selected []ast.Stmt
	outer:
		for _, stmt := range n.Body.List {
			c := stmt.(*ast.CaseClause)
			if c.List == nil {
				selected = c.Body
			}
			for _, x := range c.List {
				if Equal(tag, s.expr(x)) {
					selected = c.Body
					break outer
				}
			}
		}
		if r := s.block(selected); r.kind != token.BREAK {
			return r
		}
	default:
		panic(fmt.Sprintf("unsupported statement %T", stmt))
	}
	return flow{}
}
func (s *scope) set(lhs ast.Expr, value any) {
	switch l := lhs.(type) {
	case nil:
	case *ast.Ident:
		if l.Name != "_" {
			s.vars[l.Name] = value
		}
	case *ast.IndexExpr:
		x := reflect.ValueOf(s.expr(l.X))
		k := s.expr(l.Index)
		if x.Kind() == reflect.Map {
			x.SetMapIndex(convert(k, x.Type().Key()), convert(value, x.Type().Elem()))
			return
		}
		x.Index(number(k)).Set(convert(value, x.Type().Elem()))
	default:
		panic(fmt.Sprintf("invalid assignment to %T", lhs))
	}
}
func (s *scope) expr(x ast.Expr) any {
	s.tick()
	switch n := x.(type) {
	case *ast.Ident:
		switch n.Name {
		case "true":
			return true
		case "false":
			return false
		case "nil", "undefined":
			return nil
		}
		if v, ok := s.lookup(n.Name); ok {
			return v
		}
		panic("unknown rule binding " + n.Name)
	case *ast.BasicLit:
		switch n.Kind {
		case token.INT:
			v, err := strconv.ParseUint(n.Value, 0, 64)
			if err != nil {
				panic(err)
			}
			return int(v)
		case token.CHAR, token.STRING:
			v, err := strconv.Unquote(n.Value)
			if err != nil {
				panic(err)
			}
			if n.Kind == token.CHAR && len(v) == 1 {
				return v[0]
			}
			return v
		}
	case *ast.ParenExpr:
		return s.expr(n.X)
	case *ast.SelectorExpr:
		return member(s.expr(n.X), n.Sel.Name)
	case *ast.IndexExpr:
		v := reflect.ValueOf(s.expr(n.X))
		k := s.expr(n.Index)
		if v.Kind() == reflect.Map {
			a := v.MapIndex(convert(k, v.Type().Key()))
			if a.IsValid() {
				return a.Interface()
			}
			return reflect.Zero(v.Type().Elem()).Interface()
		}
		i := number(k)
		if i < 0 {
			i += v.Len()
		}
		return v.Index(i).Interface()
	case *ast.SliceExpr:
		v := reflect.ValueOf(s.expr(n.X))
		lo, hi := 0, v.Len()
		if n.Low != nil {
			lo = number(s.expr(n.Low))
			if lo < 0 {
				lo += v.Len()
			}
		}
		if n.High != nil {
			hi = number(s.expr(n.High))
			if hi < 0 {
				hi += v.Len()
			}
		}
		if hi > v.Len() {
			panic("slice exceeds input")
		}
		return v.Slice(lo, hi).Interface()
	case *ast.BinaryExpr:
		a := s.expr(n.X)
		if n.Op == token.LAND {
			return truth(a) && truth(s.expr(n.Y))
		}
		if n.Op == token.LOR {
			return truth(a) || truth(s.expr(n.Y))
		}
		b := s.expr(n.Y)
		if negate, ok := s.membership[n.OpPos]; ok {
			return contains(b, a) != negate
		}
		return binary(n.Op, a, b)
	case *ast.UnaryExpr:
		v := s.expr(n.X)
		switch n.Op {
		case token.NOT:
			return !truth(v)
		case token.SUB:
			return -number(v)
		case token.ADD:
			return number(v)
		case token.XOR:
			return ^number(v)
		}
	case *ast.CallExpr:
		return s.call(n)
	case *ast.FuncLit:
		return &closure{s, n}
	case *ast.CompositeLit:
		t := literalType(n.Type)
		if t.Kind() == reflect.Map {
			m := reflect.MakeMap(t)
			for _, e := range n.Elts {
				kv := e.(*ast.KeyValueExpr)
				m.SetMapIndex(convert(s.expr(kv.Key), t.Key()), convert(s.expr(kv.Value), t.Elem()))
			}
			return m.Interface()
		}
		v := reflect.MakeSlice(t, len(n.Elts), len(n.Elts))
		for i, a := range n.Elts {
			v.Index(i).Set(convert(s.expr(a), t.Elem()))
		}
		return v.Interface()
	}
	panic(fmt.Sprintf("unsupported expression %T", x))
}
func literalType(e ast.Expr) reflect.Type {
	switch t := e.(type) {
	case *ast.ArrayType:
		return reflect.SliceOf(literalType(t.Elt))
	case *ast.MapType:
		return reflect.MapOf(literalType(t.Key), literalType(t.Value))
	case *ast.Ident:
		switch t.Name {
		case "byte":
			return reflect.TypeFor[byte]()
		case "any":
			return reflect.TypeFor[any]()
		case "string":
			return reflect.TypeFor[string]()
		case "int":
			return reflect.TypeFor[int]()
		case "bool":
			return reflect.TypeFor[bool]()
		}
	}
	panic("unsupported literal type")
}
