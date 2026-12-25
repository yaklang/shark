package pcaputil

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/yaklang/shark/bin-parser/parser"
)

func TestSMB2ReadErrorResponseAcceptsZeroDataStructureSize17(t *testing.T) {
	// Exact 84-byte Direct TCP payloads captured from OISF suricata-verify sv-dcerpc-smb.pcap (#101 async, #102 sync).
	asyncErrHex := "00000050fe534d4240000100b00000c0080000000b00000000000000280000000000000011000400000000004500000400240000ca361f764e0f2dd9e1427933c65bd4cb11005000000000000000000000000000"
	syncErrHex := "00000050fe534d4240000100b00000c00800010009000000000000002c00000000000000fffe0000010000004500000400240000933d62163d861688aa67a4c480d798db11005000000000000000000000000000"

	asyncWire, err := hex.DecodeString(asyncErrHex)
	require.NoError(t, err)
	syncWire, err := hex.DecodeString(syncErrHex)
	require.NoError(t, err)

	const sid = uint64(0x0000240004000045)
	const tid = uint32(1)
	const asyncID = uint64(0x0000000000040011)
	fid := bytes.Repeat([]byte{0x42}, 16)

	state := &binSMB2{client: 0}
	_, err = state.consumeFrom(0, smb2Create(39, sid, tid, "svcctl"), 64)
	require.NoError(t, err)
	_, err = state.consumeFrom(1, smb2CreateResp(39, sid, tid, fid), 64)
	require.NoError(t, err)

	// 1) Async READ: request (MID=40) -> STATUS_PENDING interim -> final STATUS_PIPE_DISCONNECTED with StructureSize=17.
	_, err = state.consumeFrom(0, smb2Read(40, sid, tid, fid, 1024), 64)
	require.NoError(t, err)
	interim := smb2AsyncWire(smb2ErrorResponse(8, 40, sid, 0, 0x00000103, nil), asyncID)
	_, err = state.consumeFrom(1, interim, 64)
	require.NoError(t, err)
	require.Len(t, state.async, 1)

	infoAsync, err := state.consumeFrom(1, asyncWire, 64)
	require.NoError(t, err)
	require.Equal(t, uint32(0xc00000b0), infoAsync["Status"])
	require.Equal(t, true, infoAsync["Error Response"])
	require.Equal(t, "read-empty", infoAsync["Error Body Layout"])
	require.Equal(t, "matched", infoAsync["Association Status"])
	require.Equal(t, hex.EncodeToString(fid), infoAsync["Request File ID"])
	require.Empty(t, state.async, "final async READ error must retire async table entry")
	require.Empty(t, state.pending, "final async READ error must retire pending request")

	// 2) Sync READ: request (MID=44) -> final STATUS_PIPE_DISCONNECTED with StructureSize=17.
	_, err = state.consumeFrom(0, smb2Read(44, sid, tid, fid, 1024), 64)
	require.NoError(t, err)
	infoSync, err := state.consumeFrom(1, syncWire, 64)
	require.NoError(t, err)
	require.Equal(t, true, infoSync["Error Response"])
	require.Equal(t, "read-empty", infoSync["Error Body Layout"])
	require.Equal(t, "matched", infoSync["Association Status"])
	body := infoSync["Body"].(map[string]any)
	require.Equal(t, uint16(17), body["Structure Size"])
	require.Equal(t, uint32(0), body["Data Length"])
	smb2LayoutSpan(t, body, "Structure Size", 68, 70)
	smb2LayoutSpan(t, body, "Data Length", 72, 76)
	// Context-derived error markers must never fabricate wire byte spans.
	if topRanges, ok := infoSync["Wire Field Ranges"].(map[string]any); ok {
		require.NotContains(t, topRanges, "Error Response")
		require.NotContains(t, topRanges, "Error Body Layout")
	}
	require.Empty(t, state.pending)

	// 3) Stateless bin-parser parity check on both frames.
	for _, w := range [][]byte{asyncWire[4:], syncWire[4:]} {
		_, err := parser.ParseBinary(&liveBoundedReader{Reader: bytes.NewReader(w), bits: uint64(len(w)) * 8}, "application-layer.smb2", "SMB2")
		require.NoError(t, err)
		_, err = parser.ParseStructured(w, "application-layer.smb2", "SMB2")
		require.NoError(t, err)
	}

	// 4) Negative guards: failed READ with StructureSize=17 MUST NOT carry nonzero DataLength or trailing bytes.
	badWithData := append(bytes.Clone(syncWire), []byte("leak")...)
	binary.BigEndian.PutUint32(badWithData[0:4], uint32(len(badWithData)-4))
	binary.LittleEndian.PutUint32(badWithData[72:76], 4) // DataLength = 4 on error status
	_, err = (&binSMB2{client: 0}).consumeFrom(1, badWithData, 64)
	require.Error(t, err)
	_, err = parser.ParseStructured(badWithData[4:], "application-layer.smb2", "SMB2")
	require.Error(t, err)

	badFixedNonZero := bytes.Clone(syncWire)
	binary.LittleEndian.PutUint32(badFixedNonZero[72:76], 4) // DataLength = 4 inside 16-byte body
	_, err = (&binSMB2{client: 0}).consumeFrom(1, badFixedNonZero, 64)
	require.Error(t, err)
	require.Contains(t, err.Error(), "cannot carry nonzero data")
	_, err = parser.ParseStructured(badFixedNonZero[4:], "application-layer.smb2", "SMB2")
	require.Error(t, err)

	badTrailing := append(bytes.Clone(syncWire), []byte("pad!")...)
	binary.BigEndian.PutUint32(badTrailing[0:4], uint32(len(badTrailing)-4))
	_, err = (&binSMB2{client: 0}).consumeFrom(1, badTrailing, 64)
	require.Error(t, err)
	_, err = parser.ParseStructured(badTrailing[4:], "application-layer.smb2", "SMB2")
	require.Error(t, err)
}
