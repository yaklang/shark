package stream_parser

import (
	"io/fs"
	"strings"
	"sync"

	"github.com/yaklang/shark/bin-parser/rules"
	yaml "github.com/yaklang/shark/internal/orderedyaml"
)

var embeddedOperatorSources = sync.OnceValue(func() map[string]bool {
	sources := make(map[string]bool)
	var visit func(any)
	visit = func(v any) {
		switch v := v.(type) {
		case yaml.MapSlice:
			for _, item := range v {
				if item.Key == "operator" {
					if source, ok := item.Value.(string); ok {
						sources[source] = true
					}
				}
				visit(item.Value)
			}
		case []any:
			for _, item := range v {
				visit(item)
			}
		}
	}
	_ = fs.WalkDir(rules.RuleFS, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".yaml") {
			return nil
		}
		data, err := rules.RuleFS.ReadFile(path)
		if err != nil {
			return nil
		}
		var document yaml.MapSlice
		if yaml.Unmarshal(data, &document) == nil {
			visit(document)
		}
		return nil
	})
	return sources
})
