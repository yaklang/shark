package rule

import (
	"fmt"
	"strings"

	"github.com/yaklang/antlr/v4"
)

// BailErrorStrategy aborts parsing on the first syntax error by panicking with
// antlr.ParseCancellationException, matching antlr4util.NewBailErrorStrategy.
type BailErrorStrategy struct {
	*antlr.DefaultErrorStrategy
}

var _ antlr.ErrorStrategy = &BailErrorStrategy{}

func NewBailErrorStrategy() *BailErrorStrategy {
	return &BailErrorStrategy{DefaultErrorStrategy: antlr.NewDefaultErrorStrategy()}
}

func (*BailErrorStrategy) BailsOnSyntaxError() bool { return true }

func (b *BailErrorStrategy) Recover(recognizer antlr.Parser, e antlr.RecognitionException) {
	context := recognizer.GetParserRuleContext()
	for context != nil {
		context.SetException(e)
		if parent, ok := context.GetParent().(antlr.ParserRuleContext); ok {
			context = parent
		} else {
			context = nil
		}
	}
	panic(antlr.NewParseCancellationException())
}

func (b *BailErrorStrategy) RecoverInline(recognizer antlr.Parser) antlr.Token {
	b.Recover(recognizer, antlr.NewInputMisMatchException(recognizer))
	return nil
}

func (b *BailErrorStrategy) Sync(_ antlr.Parser) {}

// ErrorListener collects syntax error messages during rule lexing/parsing.
type ErrorListener struct {
	*antlr.DefaultErrorListener
	err []string
}

func (*ErrorListener) IgnoresPredictionReports() bool { return true }

func NewErrorListener() *ErrorListener {
	return &ErrorListener{DefaultErrorListener: antlr.NewDefaultErrorListener()}
}

func (el *ErrorListener) SyntaxError(_ antlr.Recognizer, offendingSymbol interface{}, line, column int, msg string, _ antlr.RecognitionException) {
	el.err = append(el.err, fmt.Sprintf("line:%v:%v symbol: %v, reason: %v", line, column, offendingSymbol, msg))
}

func (el *ErrorListener) GetErrorString() string { return strings.Join(el.err, "\n") }

func (el *ErrorListener) Error() error {
	if len(el.err) == 0 {
		return nil
	}
	return fmt.Errorf("syntax errors found:\n%s", el.GetErrorString())
}

func (el *ErrorListener) GetErrors() []string { return el.err }
