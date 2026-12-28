package base

import (
	"bytes"
	"errors"
	"io"
	"math"
	"testing"
	"testing/iotest"

	"github.com/stretchr/testify/require"
)

func TestReadBitsDoesNotTrustRequestedLength(t *testing.T) {
	for _, length := range []uint64{1 << 50, math.MaxUint64 - 7, math.MaxUint64} {
		reader := NewBitReader(bytes.NewReader([]byte{1, 2, 3}))
		_, err := reader.ReadBits(length)
		require.ErrorIs(t, err, io.EOF)

		reader = NewBitReader(bytes.NewReader([]byte{1, 2, 3}))
		_, err = reader.ReadBits(3)
		require.NoError(t, err)
		_, err = reader.ReadBits(length)
		require.ErrorIs(t, err, io.EOF)

		reader = NewBitReader(bytes.NewReader([]byte{1, 2, 3}))
		require.NoError(t, reader.Backup())
		_, err = reader.ReadBits(8)
		require.NoError(t, err)
		require.NoError(t, reader.Recovery())
		_, err = reader.ReadBits(length)
		require.ErrorIs(t, err, io.EOF)
	}
}

func TestReadBitsAcrossGrowthSteps(t *testing.T) {
	for _, size := range []int{readChunkBytes - 1, readChunkBytes, readChunkBytes + 1, 5*readChunkBytes + 3} {
		wire := make([]byte, size+1)
		for i := range wire {
			wire[i] = byte(i * 7)
		}
		for _, source := range []io.Reader{bytes.NewReader(wire), iotest.HalfReader(bytes.NewReader(wire))} {
			reader := NewBitReader(source)
			data, err := reader.ReadBits(uint64(size) * 8)
			require.NoError(t, err)
			require.True(t, bytes.Equal(wire[:size], data))
			next, err := reader.ReadByte()
			require.NoError(t, err)
			require.Equal(t, wire[size], next)
		}

		// The same bytes, displaced by four bits.
		reader := NewBitReader(bytes.NewReader(wire))
		_, err := reader.ReadBits(4)
		require.NoError(t, err)
		data, err := reader.ReadBits(uint64(size) * 8)
		require.NoError(t, err)
		require.Len(t, data, size)
		for i := range data {
			if want := wire[i]<<4 | wire[i+1]>>4; data[i] != want {
				t.Fatalf("size %d byte %d = %#x, want %#x", size, i, data[i], want)
			}
		}
	}
}

func TestAtEndKeepsPosition(t *testing.T) {
	reader := NewBitReader(iotest.OneByteReader(bytes.NewReader([]byte{0xab, 0xcd, 0xef})))
	for _, want := range []struct {
		bits uint64
		data byte
	}{{4, 0xa}, {8, 0xbc}, {8, 0xde}, {4, 0xf}} {
		for range 2 {
			end, err := reader.AtEnd()
			require.NoError(t, err)
			require.False(t, end)
		}
		data, err := reader.ReadBits(want.bits)
		require.NoError(t, err)
		require.Equal(t, []byte{want.data}, data)
	}
	end, err := reader.AtEnd()
	require.NoError(t, err)
	require.True(t, end)

	failure := errors.New("source failed")
	_, err = NewBitReader(iotest.ErrReader(failure)).AtEnd()
	require.ErrorIs(t, err, failure)
}

func TestReadRemaining(t *testing.T) {
	reader := NewBitReader(bytes.NewReader([]byte{0xab, 0xcd}))
	require.NoError(t, reader.Backup())
	_, err := reader.ReadBits(4)
	require.NoError(t, err)
	data, length, err := reader.ReadRemaining()
	require.NoError(t, err)
	require.Equal(t, uint64(12), length)
	require.Equal(t, []byte{0xbc, 0x0d}, data)
	data, length, err = reader.ReadRemaining()
	require.NoError(t, err)
	require.Zero(t, length)
	require.Empty(t, data)

	require.NoError(t, reader.Recovery())
	data, length, err = reader.ReadRemaining()
	require.NoError(t, err)
	require.Equal(t, uint64(16), length)
	require.Equal(t, []byte{0xab, 0xcd}, data)

	failure := errors.New("source failed")
	reader = NewBitReader(io.MultiReader(bytes.NewReader([]byte{1}), iotest.ErrReader(failure)))
	_, _, err = reader.ReadRemaining()
	require.ErrorIs(t, err, failure)
}
