package stream_parser_test

import (
	"bytes"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/yaklang/shark/bin-parser/parser/base"
)

// Every element records the lengths it observes, so a stale running total
// shows up as a difference from the reference traversal.
func TestListProgressMatchesReferenceTraversal(t *testing.T) {
	const observe = `
        this.AddInfo("remaining", this.GetMaxLength("bit"))
        this.AddInfo("list", this.GetParent().Length("bit"))
        this.ProcessSubNode("Size")
        this.GetSubNode("Body").SetMaxLength(getNodeResult("Size").Value)
        this.ProcessSubNode("Body")
        n = len(this.GetParent().GetChildren())
        first = this.GetParent().GetChildren()[0]
`
	for _, tc := range []struct{ name, loop, element string }{
		{"declared list", "", ""},
		{"operator loop", `
      operator: |
        for this.Length() < this.GetMaxLength() { this.NewElement().Process() }`, ""},
		{"operator loop with rolled back probe", `
      operator: |
        for this.Length() < this.GetMaxLength() {
          res, op = this.TryProcessByType("Probe")
          op.Recovery()
          this.NewElement().Process()
        }`, ""},
		{"earlier element consumption overridden", "", `
        if n == 25 { first.SetCfg("consumed bits", uint64(0)); first.SetCfg("node result", getNode("Size").GetCfg("node result")) }`},
		{"earlier element children replaced", "", `
        if n == 25 { first.SetChildren(first.GetChildren()[0:1]) }`},
		{"earlier element processed again", "", `
        if n == 25 { body = first.GetSubNode("Body"); body.SetMaxLength(3); body.Process() }`},
		{"earlier element grows", "", `
        if n == 25 { extra = first.NewUnknownNode("Extra"); extra.SetMaxLength(2); extra.Process() }`},
		{"list element replaced", "", `
        if n == 25 { kids = this.GetParent().GetChildren(); kids[0] = kids[2]; this.GetParent().SetChildren(kids) }`},
		{"write through the parent node", "", `
        if n == 25 { this.GetCfg("parent").Children[0].Children[1].Cfg.DeleteItem("node result") }`},
		{"write through a result origin", "", `
        if n == 25 { first.Result().Origin.Children[1].Cfg.DeleteItem("node result") }`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := fmt.Sprintf(`
Probe: uint8
Package:
  Message:
    Items:
      list: true%s
      Item:
        operator: |%s%s
        Size: uint8
        Body: raw
`, tc.loop, indentRule(observe), indentRule(tc.element))
			var wire []byte
			for i := 0; i < 40; i++ {
				wire = append(wire, byte(i%3+1))
				wire = append(wire, bytes.Repeat([]byte{byte(i)}, i%3+1)...)
			}
			fast := consumedLengthParse(t, source, wire, false, nil)
			reference := consumedLengthParse(t, source, wire, true, nil)
			consumedLengthCompare(t, fast, reference)
			items := base.GetNodeByPath(fast.root, "@Message.Items")
			require.Greater(t, len(items.Children), 25)
			if tc.element == "" {
				require.NoError(t, fast.err)
				require.Len(t, items.Children, 40)
			}
		})
	}
}

// An adopted child still names its previous parent, so a later change to it
// cannot be traced to the list that now contains it.
func TestListProgressWithAdoptedChildren(t *testing.T) {
	const source = `
Package:
  Message:
    Spare:
      Value: uint8
    Items:
      list: true
      Item:
        operator: |
          this.ProcessSubNode("Value")
          list = this.GetParent()
          spare = list.GetParent().GetSubNode("Spare")
          n = len(list.GetChildren())
          if n == 25 { this.SetChildren(spare.GetChildren()) }
          if n == 28 { spare.GetSubNode("Value").SetCfg("consumed bits", uint64(32)) }
          this.AddInfo("list", list.Length("bit"))
        Value: uint8
`
	observed := func(legacy bool) (lengths []any) {
		run := consumedLengthParse(t, source, make([]byte, 41), legacy, nil)
		require.NoError(t, run.err)
		for _, item := range base.GetNodeByPath(run.root, "@Message.Items").Children {
			lengths = append(lengths, item.Cfg.GetItem("additionInfo").(map[string]any)["list"])
		}
		return lengths
	}
	reference := observed(true)
	// The adopted child grows from 8 to 32 bits while element 28 is parsed.
	require.EqualValues(t, 28*8+24, reference[27])
	require.Equal(t, reference, observed(false))
}

func indentRule(code string) string {
	return string(bytes.ReplaceAll([]byte(code), []byte("\n"), []byte("\n  ")))
}

func TestLongListsParseInLinearTime(t *testing.T) {
	for _, tc := range []struct{ name, source string }{
		{"declared", `
Package:
  Message:
    Items:
      list: true
      Item:
        Value: uint8
`},
		{"operator loop", `
Package:
  Message:
    Items:
      list: true
      operator: |
        for this.Length() < this.GetMaxLength() { this.NewElement().Process() }
      Item: uint8
`},
		{"after another list", `
Package:
  Message:
    First:
      list: true
      list-length: 15000
      Item: uint8
    Second:
      list: true
      Item:
        Value: uint8
`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Quadratic accounting needs tens of seconds for this input.
			start := time.Now()
			run := consumedLengthParse(t, tc.source, make([]byte, 30000), false, nil)
			require.NoError(t, run.err)
			require.Zero(t, run.input.Len())
			require.Less(t, time.Since(start), 5*time.Second)
		})
	}
}
