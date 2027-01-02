package pcaputil

import (
	"bytes"
	"fmt"
	"math"
	"strconv"
	"strings"
)

func probeRedis(w []byte, limit int) ProbeResult {
	if len(w) < 1 {
		return ProbeResult{Verdict: ProbeReject}
	}
	// POP3 greetings are "+OK " with a banner. IMAP untagged lines are "* ".
	if bytes.HasPrefix(w, []byte("+OK ")) || len(w) >= 2 && w[0] == '*' && w[1] == ' ' {
		return ProbeResult{Verdict: ProbeReject}
	}
	if w[0] == '#' && len(w) >= 2 && w[1] != 't' && w[1] != 'f' {
		return ProbeResult{Verdict: ProbeReject}
	}
	if !redisPrefix(w[0]) {
		return ProbeResult{Verdict: ProbeReject}
	}
	n, err := redisFrameLength(w, 0)
	if err != nil {
		return ProbeResult{Verdict: ProbeReject}
	}
	if n == 0 && !bytes.Contains(w, []byte("\r\n")) {
		return probeNeed("redis", redisVersion(w[0]), len(w), min(limit, len(w)+16))
	}
	return probeAccept("redis", redisVersion(w[0]), 80)
}

func redisPrefix(b byte) bool {
	switch b {
	case '*', '$', '+', '-', ':', '_', '#', ',', '(', '!', '=', '%', '~', '>', '|':
		return true
	}
	return false
}

func redisVersion(b byte) string {
	switch b {
	case '_', '#', ',', '(', '!', '=', '%', '~', '>', '|':
		return "RESP3"
	default:
		return "RESP2"
	}
}

type redisFrameCursor struct {
	active        bool
	baseDepth     int
	pos           int
	lineScan      int
	used          int
	bulkEnd       int
	bulkHeaderEnd int
	bulkCount     uint64
	bulkKind      byte
	stack         []uint64
}

func (c *redisFrameCursor) reset() {
	stack := c.stack
	if cap(stack) <= 64 {
		stack = stack[:0]
	} else {
		stack = nil
	}
	*c = redisFrameCursor{stack: stack}
}

func (c *redisFrameCursor) release() {
	*c = redisFrameCursor{}
}

func (c *redisFrameCursor) finishElement() {
	for len(c.stack) > 0 {
		top := len(c.stack) - 1
		c.stack[top]--
		if c.stack[top] > 0 {
			return
		}
		c.stack = c.stack[:top]
	}
}

func redisFrameLength(w []byte, depth int) (int, error) {
	used := 0
	return redisFrameLengthBudget(w, depth, DefaultParserBudget(), &used)
}

func redisFrameLengthBudget(w []byte, depth int, budget ParserBudget, used *int) (int, error) {
	var c redisFrameCursor
	return c.frameLength(w, depth, budget, used)
}

func (c *redisFrameCursor) frameLength(w []byte, depth int, budget ParserBudget, used *int) (int, error) {
	if c.active && (c.pos > len(w) || c.lineScan > len(w)) {
		c.reset()
	}
	if !c.active {
		c.active = true
		c.baseDepth = depth
		c.pos = 0
		c.lineScan = 0
		c.bulkEnd = 0
		c.used = 0
		if used != nil {
			c.used = *used
		}
		c.stack = append(c.stack[:0], 1)
	}
	for len(c.stack) > 0 {
		if c.baseDepth+len(c.stack)-1 >= budget.MaxRecursionDepth {
			if used != nil {
				*used = c.used
			}
			c.reset()
			return 0, protocolError(ErrResourceExceeded, "Redis nesting exceeds limit")
		}
		if c.bulkEnd > 0 {
			if len(w) < c.bulkEnd {
				if used != nil {
					*used = c.used
				}
				return 0, nil
			}
			end := c.bulkEnd
			kind := c.bulkKind
			count := c.bulkCount
			headerEnd := c.bulkHeaderEnd
			c.bulkEnd = 0
			if !bytes.Equal(w[end-2:end], []byte("\r\n")) {
				if used != nil {
					*used = c.used
				}
				c.reset()
				return 0, fmt.Errorf("redis: missing bulk terminator")
			}
			if kind == '=' && (count < 4 || w[headerEnd+3] != ':') {
				if used != nil {
					*used = c.used
				}
				c.reset()
				return 0, fmt.Errorf("redis: invalid verbatim format")
			}
			c.pos = end
			c.lineScan = end
			c.finishElement()
			continue
		}
		if c.pos >= len(w) {
			if used != nil {
				*used = c.used
			}
			return 0, nil
		}
		kind := w[c.pos]
		if !redisPrefix(kind) {
			if used != nil {
				*used = c.used
			}
			c.reset()
			return 0, fmt.Errorf("redis: invalid RESP prefix")
		}
		scan := c.pos
		if c.lineScan > c.pos {
			scan = c.lineScan - 1
		}
		rel := bytes.Index(w[scan:], []byte("\r\n"))
		if rel < 0 {
			switch kind {
			case ':', '(':
				start := c.pos + 1
				if start < len(w) && (w[start] == '+' || w[start] == '-') {
					start++
				}
				check := start
				if c.lineScan-1 > check {
					check = c.lineScan - 1
				}
				if check < len(w) {
					if err := redisUnsignedPrefix(w[check:]); err != nil {
						if used != nil {
							*used = c.used
						}
						c.reset()
						return 0, err
					}
				}
			case '$', '!', '=', '*', '%', '~', '>', '|':
				start := c.pos + 1
				if start < len(w) && w[start] == '-' {
					start++
				}
				check := start
				if c.lineScan-1 > check {
					check = c.lineScan - 1
				}
				if check < len(w) {
					if err := redisUnsignedPrefix(w[check:]); err != nil {
						if used != nil {
							*used = c.used
						}
						c.reset()
						return 0, err
					}
				}
			}
			c.lineScan = len(w)
			if used != nil {
				*used = c.used
			}
			return 0, nil
		}
		nl := scan + rel
		lineLen := nl - c.pos
		value := string(w[c.pos+1 : nl])
		if strings.ContainsAny(value, "\r\n") {
			if used != nil {
				*used = c.used
			}
			c.reset()
			return 0, fmt.Errorf("redis: invalid line")
		}
		switch kind {
		case '+', '-':
			c.pos = nl + 2
			c.lineScan = c.pos
			c.finishElement()
			continue
		case '_':
			if value != "" {
				if used != nil {
					*used = c.used
				}
				c.reset()
				return 0, fmt.Errorf("redis: invalid null")
			}
			c.pos = nl + 2
			c.lineScan = c.pos
			c.finishElement()
			continue
		case '#':
			if value != "t" && value != "f" {
				if used != nil {
					*used = c.used
				}
				c.reset()
				return 0, fmt.Errorf("redis: invalid boolean")
			}
			c.pos = nl + 2
			c.lineScan = c.pos
			c.finishElement()
			continue
		case ':', '(':
			digits := value
			if len(digits) > 0 && (digits[0] == '-' || digits[0] == '+') {
				digits = digits[1:]
			}
			if digits == "" || strings.Trim(digits, "0123456789") != "" {
				if used != nil {
					*used = c.used
				}
				c.reset()
				return 0, fmt.Errorf("redis: invalid integer")
			}
			if kind == ':' {
				if _, err := strconv.ParseInt(value, 10, 64); err != nil {
					if used != nil {
						*used = c.used
					}
					c.reset()
					return 0, fmt.Errorf("redis: integer overflow")
				}
			}
			c.pos = nl + 2
			c.lineScan = c.pos
			c.finishElement()
			continue
		case ',':
			if value != "inf" && value != "-inf" && value != "nan" {
				n, err := strconv.ParseFloat(value, 64)
				if err != nil || math.IsInf(n, 0) || math.IsNaN(n) {
					if used != nil {
						*used = c.used
					}
					c.reset()
					return 0, fmt.Errorf("redis: invalid double")
				}
			}
			c.pos = nl + 2
			c.lineScan = c.pos
			c.finishElement()
			continue
		}
		if value == "-1" && (kind == '$' || kind == '*') {
			c.pos = nl + 2
			c.lineScan = c.pos
			c.finishElement()
			continue
		}
		if value == "" || strings.Trim(value, "0123456789") != "" {
			if used != nil {
				*used = c.used
			}
			c.reset()
			return 0, fmt.Errorf("redis: invalid unsigned length")
		}
		count, err := strconv.ParseUint(value, 10, 64)
		if err != nil {
			if used != nil {
				*used = c.used
			}
			c.reset()
			return 0, fmt.Errorf("redis: length overflow")
		}
		if kind == '$' || kind == '!' || kind == '=' {
			if count > uint64(budget.MaxMessageBytes) || count+uint64(lineLen)+4 > uint64(budget.MaxMessageBytes) {
				if used != nil {
					*used = c.used
				}
				c.reset()
				return 0, protocolError(ErrResourceExceeded, "Redis bulk exceeds message limit")
			}
			c.bulkEnd = nl + 4 + int(count)
			c.bulkHeaderEnd = nl + 2
			c.bulkCount = count
			c.bulkKind = kind
			c.lineScan = nl + 2
			continue
		}
		multiplier := uint64(1)
		if kind == '%' || kind == '|' {
			multiplier = 2
		}
		if count > uint64(budget.MaxCollectionElements)/multiplier {
			if used != nil {
				*used = c.used
			}
			c.reset()
			return 0, protocolError(ErrResourceExceeded, "Redis aggregate exceeds limit")
		}
		count *= multiplier
		if int(count) > budget.MaxCollectionElements-c.used {
			if used != nil {
				*used = c.used
			}
			c.reset()
			return 0, protocolError(ErrResourceExceeded, "Redis total elements exceed limit")
		}
		c.used += int(count)
		c.pos = nl + 2
		c.lineScan = c.pos
		if count == 0 {
			c.finishElement()
		} else {
			c.stack = append(c.stack, count)
		}
	}
	total := c.pos
	if used != nil {
		*used = c.used
	}
	c.reset()
	return total, nil
}

func (f *binFlow) frameRedis(dir int, w []byte) (int, *binSpec, error) {
	if f.redis == nil {
		return 0, nil, sessionContext("Redis session was not observed")
	}
	if err := f.reserveSession(f.redis.storage()); err != nil {
		return 0, nil, err
	}
	n, err := f.redis.framing[dir].frameLength(w, 0, f.a.budget, nil)
	if err != nil {
		return 0, nil, err
	}
	if n == 0 {
		return 0, nil, nil
	}
	if n > f.a.config.MaxMessageBytes {
		return f.a.config.MaxMessageBytes + 1, nil, nil
	}
	return n, f.spec("redis", "Redis"), nil
}

func redisTypeName(b byte) string {
	switch b {
	case '*':
		return "Array"
	case '$':
		return "Bulk"
	case '+':
		return "Simple"
	case '-':
		return "Error"
	case ':':
		return "Integer"
	case '_':
		return "Null"
	case '#':
		return "Boolean"
	case ',':
		return "Double"
	case '(':
		return "BigNumber"
	case '!':
		return "BlobError"
	case '=':
		return "Verbatim"
	case '%':
		return "Map"
	case '~':
		return "Set"
	case '>':
		return "Push"
	case '|':
		return "Attribute"
	}
	return "Unknown"
}

func redisUnsignedPrefix(w []byte) error {
	for i, b := range w {
		if b == '\r' && i == len(w)-1 {
			return nil
		}
		if b < '0' || b > '9' {
			return fmt.Errorf("redis: invalid numeric prefix")
		}
	}
	return nil
}
