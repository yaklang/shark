package parser

import (
	"bytes"
	"fmt"
	"io"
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

// A plain reader must give the same result as input of known length.
func TestUnboundedInputMatchesBoundedInput(t *testing.T) {
	for _, tc := range []struct{ name, source string }{
		{"optional trailing fields", `
Package:
  Body: raw
  Trailer: raw
  Comment: string
`},
		{"list of fields", `
Package:
  Items:
    list: true
    Item: raw
`},
		{"list of structures with optional fields", `
Package:
  Items:
    list: true
    Item:
      Body: raw
      Trailer: raw
`},
		{"list of sized structures", `
Package:
  Items:
    list: true
    Item:
      Size: uint8
      Body:
        type: raw
        length-from-field: ../Size
`},
		{"counted list", `
Package:
  Count: uint8
  Items:
    list: true
    list-length-from-field: ../Count
    Item:
      Size: uint8
      Body:
        type: raw
        length-from-field: ../Size
`},
		{"list before a trailing field", `
Package:
  Items:
    list: true
    exception-plan: stopList
    Item:
      Size: uint8
      Body:
        type: raw
        length-from-field: ../Size
  Trailer: raw
`},
	} {
		for _, wire := range []string{"", "\x01", "\x01a", "\x01\x01a", "\x02\x01a\x02bc", "\x03\x01a\x02bc", "\x01a\x09b"} {
			t.Run(fmt.Sprintf("%s/%q", tc.name, wire), func(t *testing.T) {
				rule, err := base.CompileRule([]byte(tc.source))
				require.NoError(t, err)
				bounded, boundedErr := rule.Parse([]byte(wire), nil)
				root, err := parseUnbounded(t, tc.source, []byte(wire))
				if boundedErr != nil {
					require.Error(t, err)
					return
				}
				require.NoError(t, err)
				require.Equal(t, stream_parser.NodeToMap(bounded), stream_parser.NodeToMap(root))
			})
		}
	}
}

func TestUnboundedCountedListEndsEarly(t *testing.T) {
	_, err := parseUnbounded(t, `
Package:
  Count: uint32
  Items:
    list: true
    list-length-from-field: ../Count
    Item: raw
`, []byte{0xff, 0xff, 0xff, 0xff, 1, 2})
	require.ErrorIs(t, err, io.ErrUnexpectedEOF)
	require.ErrorContains(t, err, "list ended after 1 of")
}

// Rule code asks for the remaining space, which a plain reader cannot know. An
// element without any input ends the loop.
func TestUnboundedOperatorLoopTerminates(t *testing.T) {
	for name, item := range map[string]string{"field": " raw", "structure": "\n      Body: raw", "computed result": "\n      out: \"1\"\n      Body: raw"} {
		t.Run(name, func(t *testing.T) {
			_, err := parseUnbounded(t, `
Package:
  Items:
    list: true
    operator: |
      for this.GetRemainingSpace() > 0 { this.NewElement().Process() }
    Item:`+item+"\n", []byte{1, 2})
			require.ErrorContains(t, err, "no result")
		})
	}
}

// A rolled back probe must not leave its end-of-input state behind.
func TestUnboundedFieldAfterRolledBackProbe(t *testing.T) {
	for name, probe := range map[string]string{
		"by type": `res, op = this.TryProcessByType("Probe")`,
		"by name": `res, op = this.TryProcessSubNode("Inline")`,
	} {
		for _, wire := range [][]byte{{0x42}, {0x42, 0x99}} {
			t.Run(fmt.Sprintf("%s/%d", name, len(wire)), func(t *testing.T) {
				root, err := parseUnbounded(t, fmt.Sprintf(`
Probe:
  Head: uint8
  Body: raw
  Required: uint8
Actual:
  Head: "raw,%dbit"
  Body: raw
Package:
  operator: |
    %s
    if op.OK { panic("probe matched") }
    op.Recovery()
    this.ProcessByType("Actual")
  Inline:
    Head: uint8
    Body: raw
    Required: uint8
`, len(wire)*8, probe), wire)
				require.NoError(t, err)
				children := root.Children[len(root.Children)-1].Children
				actual := children[len(children)-1]
				require.Equal(t, "Actual", actual.Name)
				require.Equal(t, [2]uint64{0, uint64(len(wire)) * 8}, stream_parser.GetNodeResultPos(actual.Children[0]))
			})
		}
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
