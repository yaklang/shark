package parser

import (
	"github.com/yaklang/shark/bin-parser/parser/base"
	"github.com/yaklang/shark/bin-parser/parser/stream_parser"
)

var defaultParserRegistration base.Parser

func init() {
	base.RegisterParserFactory("default", func() base.Parser {
		return &stream_parser.DefParser{}
	})
	defaultParserRegistration = base.ParserRegistration("default")
}
