package parser

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/yaklang/shark/bin-parser/parser/base"
	"github.com/yaklang/shark/bin-parser/parser/stream_parser"
	yaml "github.com/yaklang/shark/internal/orderedyaml"
)

func TestParseBinaryPlainReaderWithTrailingField(t *testing.T) {
	for _, tc := range []struct{ rule, key, wire string }{
		{"application-layer.beanstalkd", "BeanstalkMessage", "OK 3\r\nabc\r\n"},
		{"application-layer.nats", "NATSPayloadFrame", "PUB a 3\r\nabc\r\n"},
		{"application-layer.nats", "NATSPayloadFrame", "PUB a 0\r\n"},
	} {
		t.Run(tc.rule, func(t *testing.T) {
			want, err := ParseStructured([]byte(tc.wire), tc.rule, tc.key)
			require.NoError(t, err)

			node, err := ParseBinary(bytes.NewReader([]byte(tc.wire)), tc.rule, tc.key)
			require.NoError(t, err)
			require.Equal(t, want["fields"], stream_parser.NodeToMap(node))

			node, err = ParseBinaryWithConfig(bytes.NewReader([]byte(tc.wire)), tc.rule, nil, tc.key)
			require.NoError(t, err)
			require.Equal(t, want["fields"], stream_parser.NodeToMap(node))
		})
	}
}

func parseUnbounded(t *testing.T, source string, wire []byte) (*base.Node, error) {
	t.Helper()
	var document yaml.MapSlice
	require.NoError(t, yaml.Unmarshal([]byte(source), &document))
	root, err := base.NewNodeTree(document)
	require.NoError(t, err)
	return root, root.Parse(base.NewBitReader(bytes.NewReader(wire)))
}

func TestUnboundedFieldAfterPartialOctet(t *testing.T) {
	root, err := parseUnbounded(t, `
Package:
  Flags: uint8,4bit
  Body: raw
`, []byte{0xab, 0xcd})
	require.NoError(t, err)
	body := root.Children[0].Children[1]
	require.Equal(t, [2]uint64{4, 16}, stream_parser.GetNodeResultPos(body))
}

// Without a boundary or remaining input, repeating the field cannot progress.
func TestRepeatedUnboundedFieldTerminates(t *testing.T) {
	for name, source := range map[string]string{
		"list": `
Package:
  Items:
    list: true
    Item: raw
`,
		"counted list": `
Package:
  Count: uint32
  Items:
    list: true
    list-length-from-field: ../Count
    Item: raw
`,
		"operator loop": `
Package:
  Items:
    list: true
    operator: |
      for this.GetRemainingSpace() > 0 { this.NewElement().Process() }
    Item: raw
`,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := parseUnbounded(t, source, []byte{0xff, 0xff, 0xff, 0xff, 1, 2})
			require.ErrorContains(t, err, "EOF")
		})
	}
}

func TestDeclaredLengthBeyondPlainReader(t *testing.T) {
	_, err := parseUnbounded(t, `
Package:
  Size: uint64
  Body:
    type: raw
    length-from-field: ../Size
`, []byte{0x10, 0, 0, 0, 0, 0, 0, 0, 1, 2})
	require.ErrorContains(t, err, "EOF")
}
