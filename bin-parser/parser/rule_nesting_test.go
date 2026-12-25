package parser

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/yaklang/shark/bin-parser/parser/base"
)

// nestedBER wraps one INTEGER in the given number of SEQUENCE elements.
func nestedBER(levels int) []byte {
	wire := []byte{0x02, 0x01, 0x07}
	for range levels {
		if n := len(wire); n < 0x80 {
			wire = append([]byte{0x30, byte(n)}, wire...)
		} else {
			wire = append([]byte{0x30, 0x81, byte(n)}, wire...)
		}
	}
	return wire
}

func TestReferencedRuleNestingIsBounded(t *testing.T) {
	for _, entry := range [][2]string{
		{"application-layer.ber", "BER Element"},
		{"application-layer.ldap", "Message"}, // imports the BER rule
	} {
		t.Run(entry[0], func(t *testing.T) {
			_, err := ParseStructured(nestedBER(70), entry[0], entry[1])
			require.ErrorContains(t, err, "rule nesting exceeds")
		})
	}

	result, err := ParseStructured(nestedBER(24), "application-layer.ber", "BER Element")
	require.NoError(t, err)
	element := result["fields"].(map[string]any)
	for range 24 {
		element = element["Children"].([]any)[0].(map[string]any)
	}
	require.Equal(t, []byte{7}, element["Integer"])
}

func TestRuleNestingCountsOnlyOpenNodes(t *testing.T) {
	const source = `
Nested:
  operator: |
    this.ProcessSubNode("Tag")
    if getNodeResult("Tag").Value != 0 { this.ProcessByType("Nested") }
  Tag: uint8
Package:
  Items:
    list: true
    Item:
      operator: this.ProcessByType("Nested")
`
	rule, err := base.CompileRule([]byte(source))
	require.NoError(t, err)

	// Consecutive elements do not add up, however many there are.
	_, err = rule.Parse([]byte(strings.Repeat("\x01\x01\x01\x00", 200)), nil)
	require.NoError(t, err)

	_, err = rule.Parse([]byte(strings.Repeat("\x01", 200)+"\x00"), nil)
	require.ErrorContains(t, err, "rule nesting exceeds")
}
