package shark_test

import (
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/yaklang/shark"
	"github.com/yaklang/shark/ruleexpr"
)

const custom = `Package:
  Message:
    operator: |
      raw = this.ProcessSubNode("Payload").Value
      ext.check(raw)
    Payload: raw,4
    out: |
      return ext.label(data.Child("Payload").Value)
`

func TestCustomRule(t *testing.T) {
	r, err := shark.CompileRule([]byte(custom))
	require.NoError(t, err)
	_, err = r.Parse([]byte("test"), nil)
	require.ErrorContains(t, err, "check")
	_, err = r.Parse([]byte("test"), map[string]ruleexpr.Function{"check": func(args []any) (any, error) { return nil, errors.New("invalid payload") }})
	require.ErrorContains(t, err, "invalid payload")
	_, err = shark.CompileRule([]byte("Package:\n  out: 'return (1 +'\n"))
	require.ErrorContains(t, err, "rule:1:")
	for i := range 8 {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			t.Parallel()
			funcs := map[string]ruleexpr.Function{
				"check": func(args []any) (any, error) {
					if len(args) != 1 || string(args[0].([]byte)) != "test" {
						return nil, errors.New("wrong bytes")
					}
					return nil, nil
				},
				"label": func(args []any) (any, error) { return fmt.Sprintf("%d:%s", i, args[0]), nil },
			}
			tree, err := r.Parse([]byte("test"), funcs)
			require.NoError(t, err)
			clear(funcs)
			msg, err := tree.Children[0].Children[0].Result()
			require.NoError(t, err)
			require.Equal(t, fmt.Sprintf("%d:test", i), msg.Value)
		})
	}
}

func BenchmarkCustomRule(b *testing.B) {
	r, err := shark.CompileRule([]byte(custom))
	require.NoError(b, err)
	data := []byte("test")
	funcs := map[string]ruleexpr.Function{
		"check": func(args []any) (any, error) { return nil, nil },
		"label": func(args []any) (any, error) { return string(args[0].([]byte)), nil },
	}
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		tree, err := r.Parse(data, funcs)
		if err != nil {
			b.Fatal(err)
		}
		msg, err := tree.Children[0].Children[0].Result()
		if err != nil || msg.Value != "test" {
			b.Fatal(msg, err)
		}
	}
}
