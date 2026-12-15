// Package match provides optional multi-pattern matching on framed payloads.
// Compile one set and reuse it across events. It does not assign protocol names.
package match

import (
	"errors"

	"github.com/yaklang/minirehs"
)

// Set holds the compiled patterns in the order supplied to Compile.
type Set struct{ group *minirehs.Group }

// Compile builds one minirehs database for PCRE2-compatible patterns.
func Compile(patterns ...string) (*Set, error) {
	if len(patterns) == 0 {
		return nil, errors.New("match: expected at least one pattern")
	}
	group, err := minirehs.BuildGroup(patterns)
	if err != nil {
		return nil, err
	}
	return &Set{group: group}, nil
}

// Indexes returns the zero-based indices of matching patterns, once each.
func (s *Set) Indexes(payload []byte) ([]int, error) { return s.group.MatchedIndexesErr(payload) }

// Close releases the compiled database after all callers finish.
func (s *Set) Close() error { return s.group.Close() }
