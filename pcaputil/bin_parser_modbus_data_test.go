package pcaputil

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestModbusDataFields(t *testing.T) {
	s := &binModbus{}
	// Write Multiple Registers: address 0x0010, two registers 0x000a and 0x0102.
	out, err := s.consume(0, []byte{0, 7, 0, 0, 0, 11, 1, 16, 0, 0x10, 0, 2, 4, 0, 0x0a, 1, 2})
	require.NoError(t, err)
	require.Equal(t, 16, out["Address"])
	require.Equal(t, 2, out["Quantity"])
	require.Equal(t, 4, out["Byte Count"])
	require.Equal(t, []int{10, 258}, out["Register Values"])

	out, err = s.consume(1, []byte{0, 7, 0, 0, 0, 6, 1, 16, 0, 0x10, 0, 2})
	require.NoError(t, err)
	require.Equal(t, "response", out["Role"])
	require.Equal(t, 16, out["Address"])
	require.Equal(t, 2, out["Quantity"])
	require.NotContains(t, out, "Register Values")
	require.NotContains(t, out, "Byte Count")

	// Write Multiple Coils carries a byte count but no register values.
	out, err = s.consume(0, []byte{0, 9, 0, 0, 0, 9, 1, 15, 0, 0, 0, 9, 2, 0xff, 1})
	require.NoError(t, err)
	require.Equal(t, 2, out["Byte Count"])
	require.NotContains(t, out, "Register Values")

	// Read Coils keeps the bitmap in Function Data.
	_, err = s.consume(0, []byte{0, 8, 0, 0, 0, 6, 1, 1, 0, 0, 0, 9})
	require.NoError(t, err)
	out, err = s.consume(1, []byte{0, 8, 0, 0, 0, 5, 1, 1, 2, 0xff, 1})
	require.NoError(t, err)
	require.Equal(t, 2, out["Byte Count"])
	require.NotContains(t, out, "Register Values")
}
