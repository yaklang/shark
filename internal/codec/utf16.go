package codec

import (
	"encoding/binary"
	"fmt"
	"unicode"
	"unicode/utf16"
)

// DecodeUTF16 decodes complete UTF-16 text. Unpaired surrogates are refused
// rather than silently replaced by U+FFFD.
func DecodeUTF16(order binary.ByteOrder, b []byte) (string, error) {
	if len(b)%2 != 0 {
		return "", fmt.Errorf("UTF-16 text has an odd byte length %d", len(b))
	}
	units := make([]uint16, len(b)/2)
	for i := range units {
		units[i] = order.Uint16(b[2*i:])
	}
	for i := 0; i < len(units); i++ {
		if !utf16.IsSurrogate(rune(units[i])) {
			continue
		}
		if i+1 == len(units) || utf16.DecodeRune(rune(units[i]), rune(units[i+1])) == unicode.ReplacementChar {
			return "", fmt.Errorf("UTF-16 text has an unpaired surrogate at byte %d", 2*i)
		}
		i++
	}
	return string(utf16.Decode(units)), nil
}
