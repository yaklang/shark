package stream_parser

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/yaklang/shark/bin-parser/parser/base"
	"github.com/yaklang/shark/ruleexpr"
)

// Exercise the fallback path with a real node, independent of native plans.
func BenchmarkOperatorBindings(b *testing.B) {
	node, err := base.NewNodeTree(nil)
	require.NoError(b, err)
	node.Ctx.SetItem("flags", 0x83)
	const src = `flags = getCtx("flags"); this.AddInfo("version", (flags >> 6) & 3)`
	require.NoError(b, ExecOperator(node, src, nil, ParserMode))
	require.Equal(b, 2, node.Cfg.GetItem("additionInfo").(map[string]any)["version"])
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := ExecOperator(node, src, nil, ParserMode); err != nil {
			b.Fatal(err)
		}
	}
}

func TestRealSVBytecode(t *testing.T) {
	fixtures := outProgramSVFixtures(t)
	empty := fixtures[1]
	empty.data = &base.NodeValue{Value: []*base.NodeValue{{Value: uint8(0x87)}, {Value: uint8(0)}}}
	empty.want = ""
	short := fixtures[2]
	short.data = &base.NodeValue{ListValue: true, Value: []*base.NodeValue{{Value: uint8(127)}}}
	short.want = uint8(127)
	long := fixtures[2]
	long.data = &base.NodeValue{ListValue: true, Value: []*base.NodeValue{
		{Value: uint8(0x84)}, {Value: uint8(0xff)}, {Value: uint8(0xff)}, {Value: uint8(0xff)}, {Value: uint8(0xff)},
	}}
	long.want = uint64(0xffffffff)
	for _, tc := range append(fixtures, empty, short, long) {
		p, err := ruleexpr.Compile(tc.source)
		require.NoError(t, err)
		for range 2 {
			got, err := p.Run(map[string]any{"data": tc.data})
			require.NoError(t, err, tc.name)
			require.EqualValues(t, tc.want, got, tc.name)
		}
	}
}
