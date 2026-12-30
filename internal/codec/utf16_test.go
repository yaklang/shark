package codec

import (
	"encoding/binary"
	"testing"
	"unicode/utf16"

	"github.com/stretchr/testify/require"
)

func TestDecodeUTF16(t *testing.T) {
	for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
		encode := func(units ...uint16) []byte {
			b := make([]byte, 2*len(units))
			for i, u := range units {
				order.PutUint16(b[2*i:], u)
			}
			return b
		}
		// A literal U+FFFD is text, not a decoding error.
		for _, want := range []string{"", "PC", "Jé工控", "a\U0001f600b", "\ufffd", "a\x00"} {
			got, err := DecodeUTF16(order, encode(utf16.Encode([]rune(want))...))
			require.NoError(t, err)
			require.Equal(t, want, got)
		}
		for _, bad := range [][]uint16{{0xd800}, {0xdc00}, {'a', 0xd83d}, {0xd83d, 'a'}, {0xd83d, 0xd83d}, {0xde00, 0xd83d}, {0xd83d, 0xde00, 0xde00}} {
			_, err := DecodeUTF16(order, encode(bad...))
			require.Error(t, err, "%x", bad)
		}
		_, err := DecodeUTF16(order, []byte{'a', 0, 'b'})
		require.Error(t, err)
	}
}
