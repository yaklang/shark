package ruleexpr_test

import (
	"bytes"
	"fmt"
	"io/fs"
	"strings"
	"testing"

	"github.com/yaklang/shark/bin-parser/rules"
	yaml "github.com/yaklang/shark/internal/orderedyaml"
	"github.com/yaklang/shark/internal/ruleexpr"
)

func TestBundledPrograms(t *testing.T) {
	count := 0
	err := fs.WalkDir(rules.RuleFS, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".yaml") {
			return err
		}
		data, err := rules.RuleFS.ReadFile(path)
		if err != nil {
			return err
		}
		var document yaml.MapSlice
		if err = yaml.Unmarshal(data, &document); err != nil {
			return err
		}
		var walk func(any)
		walk = func(x any) {
			switch v := x.(type) {
			case yaml.MapSlice:
				for _, it := range v {
					switch it.Key {
					case "operator", "input", "out":
						if src, ok := it.Value.(string); ok {
							count++
							if err := ruleexpr.Compile(src); err != nil {
								t.Errorf("%s %s: %v %.90q", path, it.Key, err, src)
							}
						}
					}
					walk(it.Value)
				}
			case []any:
				for _, y := range v {
					walk(y)
				}
			}
		}
		walk(document)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if count < 1400 {
		t.Fatalf("only found %d expressions", count)
	}
	t.Logf("compiled %d expressions", count)
}

func TestEvalConcurrent(t *testing.T) {
	const source = `raw = b"abc"
raw[0] = id
return raw`
	for i := 0; i < 32; i++ {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			t.Parallel()
			for n := 0; n < 30; n++ {
				data, err := ruleexpr.Eval(source, map[string]any{"id": i})
				if err != nil || !bytes.Equal(data.([]byte), []byte{byte(i), 'b', 'c'}) {
					t.Fatalf("unexpected result %v, %v", data, err)
				}
			}
		})
	}
}
func TestRuleBoundaries(t *testing.T) {
	tests := []struct {
		source string
		want   any
	}{
		{`return 3 in [1,3]`, true},
		{`return 4 not in [1,3]`, true},
		{`return int("0012")`, 12},
		{`return int("x")`, nil},
		{`return "hello"[1:4]`, "ell"},
		{`return "hello"[1:8]`, nil},
		{`return missing()`, nil},
		{`f = func(x){return f(x)}; return f(0)`, nil},
	}
	for _, tc := range tests {
		got, err := ruleexpr.Eval(tc.source, nil)
		if tc.want == nil && err == nil || tc.want != nil && (err != nil || got != tc.want) {
			t.Errorf("%s got %v, %v", tc.source, got, err)
		}
	}
}
