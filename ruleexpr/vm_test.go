package ruleexpr_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/yaklang/shark/ruleexpr"
)

func TestInstructions(t *testing.T) {
	tests := []struct {
		source string
		want   any
	}{
		{`return 1 + 2*3 + 4<<1`, 15},
		{`return false && missing() || (true ? 3 in [2,3] : panic("no"))`, true},
		{`return "key" in {"key": nil} && 9 not in [1,2]`, true},
		{`raw=b"abcd"; raw[-1] -= 2; return string(raw[1:-1])+string(raw[3:])`, "bcb"},
		{`m=make(map[int]bool); m[7]=true; return m[7] && !m[8]`, true},
		{`m=map[int]any{1:11,2:22}; n=0; for k,v in m { n+=k+v }; return n`, 36},
		{`s=0; for i=0; i<8; i++ {
            switch i { default: s+=i; case 0,1:continue; case 5:break }
            if s>=15 {break}
        };return s`, 15},
		{`s=0; for i=range 5 { for j in [1,2] { if i==3 {continue}; s+=i*j } }; return s`, 21},
		{`n=0; for n<5 {n++}; if n>5 {return 0} elif n==5 {return n} else {return 2}`, 5},
		{`a,b=pair(11); a,b=b,a; return a*100+b`, 1211},
		{`values=[]; values.Append(1); values.Append(2); return sum(values...)`, 3},
		{`x=4; f=(a)=>{return func(b){return a+b+x}}; return f(2)(3)`, 9},
		{`var x; assert x==undefined, "nil"; return byte(258)`, byte(2)},
		{`# data is not syntax
          标记 = "/* true */ // ? :" // x
          return 标记`, "/* true */ // ? :"},
	}
	env := map[string]any{
		"pair": func(x int) (int, int) { return x, x + 1 },
		"sum": func(xs ...int) int {
			v := 0
			for _, x := range xs {
				v += x
			}
			return v
		},
	}
	for _, tc := range tests {
		t.Run(tc.source, func(t *testing.T) {
			p, err := ruleexpr.Compile(tc.source)
			require.NoError(t, err)
			for range 2 {
				v, err := p.Run(env)
				require.NoError(t, err)
				require.Equal(t, tc.want, v)
			}
		})
	}
	require.Len(t, env, 2)
}

type lookup func(string) (any, bool)

func (l lookup) Lookup(name string) (any, bool) { return l(name) }

func TestRunBindings(t *testing.T) {
	p, err := ruleexpr.Prepare(`if skip {return nil}; return check(data)+check(data)`)
	require.NoError(t, err)
	failure := errors.New("bad field")
	for _, fail := range []bool{true, false} {
		calls := map[string]int{}
		result, err := p.RunWithResolver(lookup(func(name string) (any, bool) {
			calls[name]++
			switch name {
			case "skip":
				return false, true
			case "data":
				return []byte{7}, true
			case "check":
				return ruleexpr.Function(func(args []any) (any, error) {
					if fail {
						return nil, failure
					}
					return args[0].([]byte)[0], nil
				}), true
			}
			return nil, false
		}))
		require.Equal(t, map[string]int{"skip": 1, "data": 1, "check": 1}, calls)
		if fail {
			require.ErrorIs(t, err, failure)
		} else {
			require.NoError(t, err)
			require.Equal(t, 14, result)
		}
	}
	v, err := p.Run(map[string]any{"skip": true})
	require.NoError(t, err)
	require.Nil(t, v)
}

func TestCompileErrors(t *testing.T) {
	for _, source := range []string{
		"continue", "break", "return (", "return 0xZZ", "a = b\"x", "/*oops", "a[1] =",
		"true ? a : x[1] = 3", "x+y=2", "1 2", "for {", "switch a {default:default:}",
		"func(x,x){}", "return len(1,2)", strings.Repeat("(", 300) + "1" + strings.Repeat(")", 300),
	} {
		_, err := ruleexpr.Compile(source)
		require.ErrorContains(t, err, "rule:1:", source)
	}
	_, err := ruleexpr.Compile("a=42\nreturn @")
	require.ErrorContains(t, err, "rule:2:8:")
	_, err = ruleexpr.Compile(strings.Repeat(" ", (256<<10)+1))
	require.ErrorContains(t, err, "256 KiB")
	require.Empty(t, ruleexpr.Tokens("run(); /*"))
	require.Equal(t, []string{"x", "=", "\"#\"", "x", "++"}, ruleexpr.Tokens("x = \"#\" # comment\nx++"))
}

func TestRunLimits(t *testing.T) {
	for src, want := range map[string]string{
		"for {}":                           "budget exceeded",
		"f=func(){return f()}; return f()": "depth exceeded",
		"return 1/0":                       "divide by zero",
		"a,b=1":                            "got 1 results",
		"return b\"abc\"[1:4]":             "slice exceeds input",
	} {
		_, err := ruleexpr.Eval(src, nil)
		require.ErrorContains(t, err, want)
	}
}

func TestClosuresKeepBindings(t *testing.T) {
	p, err := ruleexpr.Compile(`save(func(x){record(x+id)})`)
	require.NoError(t, err)
	var callbacks []func(int)
	var got []int
	for i := range 4 {
		_, err = p.Run(map[string]any{"id": i, "record": func(x int) { got = append(got, x) }, "save": func(f func(int)) { callbacks = append(callbacks, f) }})
		require.NoError(t, err)
	}
	for _, fn := range callbacks {
		fn(10)
	}
	require.Equal(t, []int{10, 11, 12, 13}, got)
}

func TestEviction(t *testing.T) {
	for i := range 2050 {
		result, err := ruleexpr.Eval(fmt.Sprintf("return value+%d", i), map[string]any{"value": 1})
		require.NoError(t, err)
		require.Equal(t, i+1, result)
	}
	result, err := ruleexpr.Eval("return value+0", map[string]any{"value": 42})
	require.NoError(t, err)
	require.Equal(t, 42, result)
}

func FuzzCompile(f *testing.F) {
	for _, s := range []string{guard, scan, `this.ForEachChild(func(n){n.Process()})`, "return (", "for {", "/*", "a=>>", "switch {}"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, source string) { _, _ = ruleexpr.Compile(source) })
}
