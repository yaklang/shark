package ruleexpr

import (
	"fmt"
	"reflect"
	"testing"
)

// Revert only the optimized entry points. Both interpreters then see the
// identical operands, forward branches and back edges emitted by the compiler.
func unfused(p *Program) *Program {
	slow := *p
	slow.code = append([]instruction(nil), p.code...)
	for i, ins := range slow.code {
		switch ins.op {
		case opReduce:
			slow.code[i].op = opIter
		case opTest:
			slow.code[i].op = opLoad
		}
	}
	return &slow
}

func checkProgram(t *testing.T, p *Program, env map[string]any) {
	t.Helper()
	got, err := p.Run(env)
	want, refErr := unfused(p).Run(env)
	if !reflect.DeepEqual(got, want) || fmt.Sprint(err) != fmt.Sprint(refErr) {
		t.Fatalf("optimized %v (%v), ordinary %v (%v)", got, err, want, refErr)
	}
}

func TestReductionParity(t *testing.T) {
	for _, op := range []string{"+", "-", "&", "|", "^"} {
		for _, mask := range []string{"", " & 0x7f", " & 0x55"} {
			src := "acc=seed; i=-1; x=9; for i,x = range data {acc=(acc " + op + " int(x))" + mask + "}; return [acc,i,x]"
			p, err := Compile(src)
			if err != nil || len(p.reductions) != 1 {
				t.Fatalf("%v: %s", err, src)
			}
			for _, data := range []any{[]byte(nil), []byte{1}, []byte{0, 255, 4, 0x81}, []byte{1, 2, 3, 4, 5, 6, 7}, []int{7, 9}, "test", []any{1, "no"}} {
				for _, seed := range []any{-10, 0, 9999, uint32(12), int(^uint(0) >> 1)} {
					checkProgram(t, p, map[string]any{"data": data, "seed": seed})
				}
			}
		}
	}
	for _, src := range []string{
		"for x in data {x+=x}", "for i,x=range data {i+=x}",
		"for x in data {total+=x; hit()}", "for x in data {total=total+f(x)}",
		"for x in data {total+=x;break}", "for x in data {total=total+x & mask}",
	} {
		p, err := Compile(src)
		if err != nil || len(p.reductions) != 0 {
			t.Fatalf("unsafe optimization: %q %v", src, err)
		}
	}
}

func TestPredicateParity(t *testing.T) {
	for _, op := range []string{"==", "!=", "<", ">", "<=", ">="} {
		p, err := Compile("return len(data) >= 2 && data[1] " + op + " 65")
		if err != nil || len(p.predicates) != 2 {
			t.Fatal(op, err)
		}
		for _, data := range []any{nil, []byte{1}, []byte{0, 65}, "abc", []uint16{9, 65}, []any{0, "A"}, map[int]byte{1: 65, 2: 9}} {
			checkProgram(t, p, map[string]any{"data": data})
		}
	}
	for _, src := range []string{
		"return len(true ? a : b) == 1",
		"return (true ? a : b)[0] == 42",
		"return (true && b[0]) == 1",
		"return a[0] > 1",
	} {
		p, err := Compile(src)
		if err != nil {
			t.Fatal(err)
		}
		checkProgram(t, p, map[string]any{"a": []byte{}, "b": []byte{42}})
	}
}

func TestOptimizedBudget(t *testing.T) {
	p, err := Compile("n=0; for v in data {n+=v}; return len(data)>1 && n==6")
	if err != nil || len(p.reductions) != 1 || len(p.predicates) != 1 {
		t.Fatal(err)
	}
	run := func(p *Program, budget int) (result any, left int) {
		f := &frame{remaining: budget, host: bindings{"data": []byte{1, 2, 3}}}
		f.init(p)
		defer func() {
			if v := recover(); v != nil {
				result = fmt.Sprint(v)
			}
			left = f.remaining
		}()
		return f.run(f), 0
	}
	for budget := 0; budget < 55; budget++ {
		got, left := run(p, budget)
		want, slowLeft := run(unfused(p), budget)
		if got != want || left != slowLeft {
			t.Fatalf("budget %d: got %v/%d, want %v/%d", budget, got, left, want, slowLeft)
		}
	}
}
