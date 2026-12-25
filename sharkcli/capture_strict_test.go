package sharkcli

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestOfflineTrailingUnexpectedEOFAndStrictMode(t *testing.T) {
	const query = "123401000001000000000000076578616d706c6503636f6d0000010001"
	const ethernet = "060708090a0b000102030405080045000039000000004011f6b0c0000201c0000202afc8003500250000"
	const header = "d4c3b2a1020004000000000000000000ffff0000010000002a000000000000004700000047000000"
	baseCapture, err := hex.DecodeString(header + ethernet + query)
	require.NoError(t, err)

	// Append an 8-byte truncated PCAP packet header after the valid DNS packet.
	truncated := append(bytes.Clone(baseCapture), 0x2b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
	path := filepath.Join(t.TempDir(), "trailing-eof.pcap")
	require.NoError(t, os.WriteFile(path, truncated, 0600))

	// Default offline mode tolerates trailing unexpected EOF after valid packets.
	var out bytes.Buffer
	require.NoError(t, invoke(&out, "-r", path, "--json"))
	require.Contains(t, out.String(), "example.com")

	// --strict fails on the trailing unexpected EOF.
	out.Reset()
	require.Error(t, invoke(&out, "-r", path, "--json", "--strict"))

	// First packet truncated (0 valid packets captured) must still fail even without --strict.
	firstTruncated := append(bytes.Clone(baseCapture[:24]), 0x2a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
	firstPath := filepath.Join(t.TempDir(), "first-eof.pcap")
	require.NoError(t, os.WriteFile(firstPath, firstTruncated, 0600))
	out.Reset()
	require.Error(t, invoke(&out, "-r", firstPath, "--json"))
}
