package ruleexpr

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

type kind byte

const (
	punctuation kind = iota
	identifier
	integer
	quoted
)

type token struct {
	text string
	pos  int
	kind kind
}

func syntax(src string, pos int, format string, args ...any) error {
	before := src[:pos]
	return fmt.Errorf("rule:%d:%d: %s", 1+strings.Count(before, "\n"), pos-strings.LastIndexByte(before, '\n'), fmt.Sprintf(format, args...))
}

func identWidth(s string, first bool) int {
	c := s[0]
	if c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || !first && c >= '0' && c <= '9' {
		return 1
	}
	if c >= utf8.RuneSelf {
		r, n := utf8.DecodeRuneInString(s)
		if unicode.IsLetter(r) || !first && unicode.IsDigit(r) {
			return n
		}
	}
	return 0
}

func lex(src string) ([]token, error) {
	if len(src) > 256<<10 {
		return nil, fmt.Errorf("rule expression exceeds 256 KiB")
	}
	out := make([]token, 0, len(src)/4+1)
	newline := -1
	for i := 0; i < len(src); {
		start, c := i, src[i]
		k := punctuation
		switch {
		case c == ' ' || c == '\t' || c == '\r' || c == '\n':
			if c == '\n' {
				newline = i
			}
			i++
			continue
		case c == '#' || strings.HasPrefix(src[i:], "//"):
			for i < len(src) && src[i] != '\n' {
				i++
			}
			continue
		case strings.HasPrefix(src[i:], "/*"):
			end := strings.Index(src[i+2:], "*/")
			if end < 0 {
				return nil, syntax(src, i, "unterminated comment")
			}
			i += end + 4
			if strings.Contains(src[start:i], "\n") {
				newline = start
			}
			continue
		case c == '"' || c == '\'' || c == '`':
			k = quoted
			i++
			for i < len(src) && src[i] != c {
				if c != '`' && src[i] == '\\' {
					i++
				}
				i++
			}
			if i >= len(src) {
				return nil, syntax(src, start, "unterminated string")
			}
			i++
		case c >= '0' && c <= '9':
			k = integer
			i++
			for i < len(src) && identWidth(src[i:], false) == 1 {
				i++
			}
		case identWidth(src[i:], true) > 0:
			k = identifier
			for i < len(src) {
				n := identWidth(src[i:], false)
				if n == 0 {
					break
				}
				i += n
			}
		default:
			if !strings.ContainsRune("()[]{};:,.+-*/%&|^!=<>?", rune(c)) {
				return nil, syntax(src, start, "unexpected byte %q", c)
			}
			i++
			if i+1 < len(src) {
				switch src[start : i+2] {
				case "...", "<<=", ">>=", "&^=":
					i += 2
				}
			}
			if i == start+1 && i < len(src) {
				switch src[start : i+1] {
				case "==", "!=", "<=", ">=", "&&", "||", "::", ":=", "=>", "++", "--", "<<", ">>", "&^", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=":
					i++
				}
			}
		}
		word := src[start:i]
		if newline >= 0 && len(out) > 0 && word != ")" && word != "]" && word != "else" && word != "elif" {
			prev := out[len(out)-1]
			if prev.kind != punctuation || prev.text == ")" || prev.text == "]" || prev.text == "}" || prev.text == "++" || prev.text == "--" {
				out = append(out, token{";", newline, punctuation})
			}
		}
		newline = -1
		out = append(out, token{word, start, k})
	}
	return append(out, token{pos: len(src)}), nil
}

// Tokens gives native plan matchers the complete non-trivia token stream.
// A lexical error never yields a matchable prefix.
func Tokens(source string) []string {
	ts, err := lex(source)
	if err != nil {
		return nil
	}
	words := make([]string, 0, len(ts))
	for _, t := range ts {
		if t.text != "" && t.text != ";" {
			words = append(words, t.text)
		}
	}
	return words
}
