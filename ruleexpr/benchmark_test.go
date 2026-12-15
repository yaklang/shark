package ruleexpr_test

import (
	"testing"

	"github.com/yaklang/shark/ruleexpr"
)

const scan = `sum = 0
for _, octet = range data { sum = (sum + int(octet)) & 255 }
return sum`
const guard = `return len(data) >= 4 && data[0] == 0 && data[3] == 3`

func input() map[string]any {
	buf := make([]byte, 64)
	for i := range buf {
		buf[i] = byte(i)
	}
	return map[string]any{"data": buf}
}

func BenchmarkEval(b *testing.B) {
	for _, tc := range []struct {
		name, source string
		want         any
	}{{"Guard", guard, true}, {"Scan64", scan, 224}} {
		b.Run(tc.name, func(b *testing.B) {
			env := input()
			if got, err := ruleexpr.Eval(tc.source, env); err != nil || got != tc.want {
				b.Fatal(got, err)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if got, err := ruleexpr.Eval(tc.source, env); err != nil || got != tc.want {
					b.Fatal(got, err)
				}
			}
		})
	}
}

func BenchmarkCompile(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := ruleexpr.Compile(scan); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkProgram(b *testing.B) {
	for _, tc := range []struct {
		name, source string
		want         any
	}{{"Guard", guard, true}, {"Scan64", scan, 224}} {
		b.Run(tc.name, func(b *testing.B) {
			env := input()
			p, err := ruleexpr.Compile(tc.source)
			if err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if got, err := p.Run(env); err != nil || got != tc.want {
					b.Fatal(got, err)
				}
			}
		})
	}
}
