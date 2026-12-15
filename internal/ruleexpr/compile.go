// Package ruleexpr evaluates the expression subset used by Shark's YAML rules.
// It uses Go's syntax parser, never executes Go source or loads external code.
// Rule definitions and their Go bindings are trusted. Packet bytes are data.
package ruleexpr

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/scanner"
	"go/token"
	"strings"

	"github.com/yaklang/shark/internal/utils"
)

type program struct {
	body       []ast.Stmt
	membership map[token.Pos]bool
}

var programs = utils.NewLRUCache[*program](2048)

func lex(source string) []string {
	lines := strings.Split(source, "\n")
	for i, l := range lines {
		if strings.HasPrefix(strings.TrimSpace(l), "#") {
			lines[i] = ""
		}
	}
	source = strings.Join(lines, "\n")
	set := token.NewFileSet()
	file := set.AddFile("", -1, len(source))
	var s scanner.Scanner
	s.Init(file, []byte(source), func(token.Position, string) {}, 0)
	var out []string
	for {
		_, tok, lit := s.Scan()
		if tok == token.EOF {
			break
		}
		if lit == "" {
			lit = tok.String()
		}
		out = append(out, lit)
	}
	return out
}

// Tokens gives native plan matchers the complete non-trivia token stream.
func Tokens(source string) []string {
	words := lex(source)
	out := words[:0]
	for _, w := range words {
		if w != ";" && w != "\n" {
			out = append(out, w)
		}
	}
	return out
}

func Compile(source string) error { _, err := compile(source); return err }
func compile(source string) (*program, error) {
	if len(source) > 256<<10 {
		return nil, fmt.Errorf("rule expression exceeds 256 KiB")
	}
	return programs.GetOrLoad(source, func() (*program, error) {
		p := &program{membership: make(map[token.Pos]bool)}
		text, err := p.normalize(lex(source))
		if err != nil {
			return nil, err
		}
		f, err := parser.ParseFile(token.NewFileSet(), "rule", text, parser.SkipObjectResolution)
		if err != nil {
			return nil, err
		}
		if len(f.Decls) != 1 {
			return nil, fmt.Errorf("expected one rule body")
		}
		fn, ok := f.Decls[0].(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			return nil, fmt.Errorf("invalid rule body")
		}
		p.body = fn.Body.List
		return p, nil
	})
}

// Translate only tokens, preserving string literals and comments as data.
// Membership has comparison precedence. Mark its synthetic comparison in
// the immutable program so it cannot be confused with ordinary equality.
func (p *program) normalize(words []string) (string, error) {
	var b strings.Builder
	b.WriteString("package rule; func run(){ ")
	n := len(words)
	at := func(i int) string {
		if i < 0 || i >= n {
			return ""
		}
		return words[i]
	}
	var list []bool
	for i := 0; i < n; i++ {
		w := words[i]
		prev, next := at(i-1), at(i+1)
		switch w {
		case "\n":
			if next == ")" || next == "]" || next == "else" || next == "elif" {
				continue
			}
		case "type", "select", "defaultVar", "chan", "interface", "package", "map", "range", "go", "defer", "const", "import", "struct", "fallthrough":
			if w == "map" && next == "[" || w == "range" && (prev == "=" || prev == ":=" || prev == "for") {
				break
			}
			w = "__" + w
		case "b":
			if strings.HasPrefix(next, "\"") {
				w = "[]byte(" + next + ")"
				i++
			}
		case "assert":
			j := i + 1
			for j < n && at(j) != "\n" && at(j) != ";" {
				j++
			}
			w = "assert(" + strings.Join(words[i+1:j], " ") + ")"
			i = j - 1
		case "elif":
			w = "else if"
		case "for":
			if at(i+2) == "in" {
				w = "for _ , " + next + " = range"
				i += 2
			} else if at(i+2) == "," && at(i+4) == "in" {
				w = "for " + next + " , " + at(i+3) + " = range"
				i += 4
			}
		case "in", "not":
			if w == "not" && next != "in" {
				w = "!"
				break
			}
			p.membership[token.Pos(b.Len()+1)] = w == "not"
			if w == "not" {
				i++
			}
			w = "=="
		case "var":
			if at(i+2) == "\n" || at(i+2) == ";" || at(i+2) == "}" {
				w = next + " = nil"
				i++
			} else {
				continue
			}
		case "(":
			// The rules use untyped function parameters and arrow closures.
			j := i + 1
			for j < n && isParameter(at(j)) {
				j++
			}
			if at(j) == ")" && at(j+1) == "=" && at(j+2) == ">" {
				w = "func ( " + strings.Join(words[i+1:j], " ") + " any )"
				i = j + 2
			} else if prev == "func" && at(j) == ")" && j > i+1 {
				w = "( " + strings.Join(words[i+1:j], " ") + " any )"
				i = j
			}
		case "[":
			literal := prev == "=" || prev == ":=" || prev == "in" || prev == "range" || prev == "," || prev == "(" || prev == "return" || prev == ":"
			if next == "]" && (at(i+2) == "byte" || at(i+2) == "string" || at(i+2) == "any") {
				literal = false
			}
			list = append(list, literal)
			if literal {
				w = "[]any{"
			}
		case "]":
			if len(list) == 0 {
				return "", fmt.Errorf("unmatched ]")
			}
			if list[len(list)-1] {
				w = "}"
			}
			list = list[:len(list)-1]
		case "{":
			if prev == "=" || prev == ":=" || prev == "," || prev == ":" && strings.HasPrefix(next, "\"") {
				w = "map[string]any{"
			}
		case "?":
			// The two scalar choices used by the bundled rules are side-effect free.
			return "", fmt.Errorf("unexpected conditional expression")
		}
		if at(i+3) == "?" && at(i+5) == ":" {
			w = "choose(" + w + " " + next + " " + at(i+2) + "," + at(i+4) + "," + at(i+6) + ")"
			i += 6
		}
		b.WriteString(w)
		b.WriteByte(' ')
	}
	b.WriteString("\n}")
	return b.String(), nil
}
func isParameter(s string) bool { return s == "," || token.IsIdentifier(s) }
