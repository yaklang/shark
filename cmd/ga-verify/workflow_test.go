package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/yaklang/shark"
)

type syntheticIPv4TCPPacket struct {
	srcIP   string
	srcPort uint16
	dstIP   string
	dstPort uint16
	payload []byte
}

func buildSyntheticClassicPCAP(t *testing.T, pkts []syntheticIPv4TCPPacket) []byte {
	t.Helper()
	var buf bytes.Buffer
	var ghdr [24]byte
	binary.LittleEndian.PutUint32(ghdr[0:4], 0xa1b2c3d4)
	binary.LittleEndian.PutUint16(ghdr[4:6], 2)
	binary.LittleEndian.PutUint16(ghdr[6:8], 4)
	binary.LittleEndian.PutUint32(ghdr[16:20], 65535)
	binary.LittleEndian.PutUint32(ghdr[20:24], 1) // LINKTYPE_ETHERNET
	buf.Write(ghdr[:])

	eth := []byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0x08, 0x00}
	for idx, p := range pkts {
		seqIdx := idx + 1
		sIP := net.ParseIP(p.srcIP).To4()
		dIP := net.ParseIP(p.dstIP).To4()
		require.NotNil(t, sIP)
		require.NotNil(t, dIP)

		tcpLen := 20 + len(p.payload)
		ipLen := 20 + tcpLen
		var ipHdr [20]byte
		ipHdr[0] = 0x45
		binary.BigEndian.PutUint16(ipHdr[2:4], uint16(ipLen))
		binary.BigEndian.PutUint16(ipHdr[4:6], uint16(seqIdx))
		ipHdr[8] = 64
		ipHdr[9] = 6
		copy(ipHdr[12:16], sIP)
		copy(ipHdr[16:20], dIP)
		binary.BigEndian.PutUint16(ipHdr[10:12], onesComplementChecksum(ipHdr[:]))

		var tcpHdr [20]byte
		binary.BigEndian.PutUint16(tcpHdr[0:2], p.srcPort)
		binary.BigEndian.PutUint16(tcpHdr[2:4], p.dstPort)
		binary.BigEndian.PutUint32(tcpHdr[4:8], uint32(seqIdx*100))
		tcpHdr[12] = 0x50
		tcpHdr[13] = 0x18 // PSH|ACK
		binary.BigEndian.PutUint16(tcpHdr[14:16], 8192)

		var frame bytes.Buffer
		frame.Write(eth)
		frame.Write(ipHdr[:])
		frame.Write(tcpHdr[:])
		frame.Write(p.payload)
		rawFrame := frame.Bytes()

		var rhdr [16]byte
		binary.LittleEndian.PutUint32(rhdr[0:4], uint32(1700000000+seqIdx))
		binary.LittleEndian.PutUint32(rhdr[8:12], uint32(len(rawFrame)))
		binary.LittleEndian.PutUint32(rhdr[12:16], uint32(len(rawFrame)))
		buf.Write(rhdr[:])
		buf.Write(rawFrame)
	}
	return buf.Bytes()
}

func TestGAVerifyCatalogEmbeddedAndFiltered(t *testing.T) {
	var stdout, stderr bytes.Buffer
	err := execute(context.Background(), []string{"catalog", "--batch", "batch-1-enterprise-contracts"}, &stdout, &stderr)
	require.NoError(t, err)
	out := stdout.String()
	require.Contains(t, out, "[batch-1-enterprise-contracts]")
	require.Contains(t, out, "unit42-wireshark-tutorials")
	require.NotContains(t, out, "[batch-2-engine-edge-cases]")
}

func TestGAVerifyZeekTSVAndJSONLCommunityIDReconcile(t *testing.T) {
	tmp := t.TempDir()
	zeekTSV := strings.Join([]string{
		"#separator \\x09",
		"#fields\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tconn_state\torig_pkts\tresp_pkts\tcommunity_id",
		"C1\t192.168.1.10\t51234\t192.168.1.1\t53\tudp\tdns\tSF\t1\t1\t1:dnsCid==",
		"C2\t192.168.1.10\t51235\t192.168.1.20\t445\ttcp\tsmb,dce_rpc\tSF\t12\t10\t1:smbCid==",
		"C3\t192.168.1.10\t51236\t93.184.216.34\t8080\ttcp\thttp\tSF\t5\t4\t-",
		`{"uid":"C4","id.orig_h":"192.168.1.10","id.orig_p":51237,"id.resp_h":"93.184.216.34","id.resp_p":443,"proto":"tcp","service":"ssl","community_id":"1:tlsHttp=="}`,
	}, "\n") + "\n"

	connFile := filepath.Join(tmp, "conn.log")
	require.NoError(t, os.WriteFile(connFile, []byte(zeekTSV), 0600))

	sharkEntries := []FlowLedgerEntry{
		{
			CaptureName:         "sample.pcap",
			CommunityID:         "1:dnsCid==",
			Transport:           "udp",
			SrcIP:               "192.168.1.10",
			SrcPort:             51234,
			DstIP:               "192.168.1.1",
			DstPort:             53,
			ApplicationProtocol: "dns",
			DecodedEvents:       map[string]uint64{"dns": 2},
		},
		{
			CaptureName:      "sample.pcap",
			CommunityID:      "1:smbCid==",
			Transport:        "tcp",
			SrcIP:            "192.168.1.10",
			SrcPort:          51235,
			DstIP:            "192.168.1.20",
			DstPort:          445,
			DiagnosticEvents: map[string]uint64{"smb2:incomplete": 1},
		},
		{
			CaptureName:         "sample.pcap",
			CommunityID:         "1:httpCid==",
			Transport:           "tcp",
			SrcIP:               "192.168.1.10",
			SrcPort:             51236,
			DstIP:               "93.184.216.34",
			DstPort:             8080,
			ApplicationProtocol: "http",
			DecodedEvents:       map[string]uint64{"http": 2},
		},
		{
			CaptureName:         "sample.pcap",
			CommunityID:         "1:tlsHttp==",
			Transport:           "tcp",
			SrcIP:               "192.168.1.10",
			SrcPort:             51237,
			DstIP:               "93.184.216.34",
			DstPort:             443,
			ApplicationProtocol: "http2",
			DecodedEvents:       map[string]uint64{"http2": 4},
		},
	}

	var flowsBuf bytes.Buffer
	enc := json.NewEncoder(&flowsBuf)
	for _, entry := range sharkEntries {
		require.NoError(t, enc.Encode(entry))
	}
	flowsFile := filepath.Join(tmp, "flows.jsonl")
	require.NoError(t, os.WriteFile(flowsFile, flowsBuf.Bytes(), 0600))

	outFile := filepath.Join(tmp, "triage.json")
	var stdout, stderr bytes.Buffer
	err := execute(context.Background(), []string{
		"reconcile",
		"--shark-flows", flowsFile,
		"--zeek-conn", connFile,
		"--output", outFile,
	}, &stdout, &stderr)
	require.NoError(t, err)

	rawReport, err := os.ReadFile(outFile)
	require.NoError(t, err)
	var report ReconcileReport
	require.NoError(t, json.Unmarshal(rawReport, &report))
	require.Equal(t, 4, report.MatchedFlows)
	require.Equal(t, 3, report.ProtocolAlignedFlows)
	require.Equal(t, 1, report.TicketCount)
	require.Equal(t, "ADMISSION_DRIFT_MISSED_BY_SHARK", report.Tickets[0].Category)
	require.Equal(t, "P0", report.Tickets[0].Severity)
	require.Equal(t, "C2", report.Tickets[0].ZeekUID)
}

func TestGAVerifyPCAPSliceByTupleAndAnonymize(t *testing.T) {
	tmp := t.TempDir()
	srcPCAP := filepath.Join(tmp, "mixed.pcap")
	dstPCAP := filepath.Join(tmp, "sliced.pcap")
	raw := buildSyntheticClassicPCAP(t, []syntheticIPv4TCPPacket{
		{"172.16.5.9", 40001, "172.16.5.1", 80, []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")},
		{"192.168.99.2", 55555, "192.168.99.1", 445, []byte("\xfeSMBtest")},
		{"172.16.5.1", 80, "172.16.5.9", 40001, []byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")},
	})
	require.NoError(t, os.WriteFile(srcPCAP, raw, 0600))

	var stdout, stderr bytes.Buffer
	err := execute(context.Background(), []string{
		"slice",
		"--input", srcPCAP,
		"--output", dstPCAP,
		"--transport", "tcp",
		"--endpoint", "192.168.99.2:55555",
		"--peer", "192.168.99.1:445",
		"--anonymize-ipv4",
	}, &stdout, &stderr)
	require.NoError(t, err)

	slicedBytes, err := os.ReadFile(dstPCAP)
	require.NoError(t, err)
	require.False(t, bytes.Contains(slicedBytes, []byte{192, 168, 99, 2}))
	require.False(t, bytes.Contains(slicedBytes, []byte{192, 168, 99, 1}))
	require.True(t, bytes.Contains(slicedBytes, []byte{10, 0, 0, 1}))
	require.True(t, bytes.Contains(slicedBytes, []byte{10, 0, 0, 2}))
	require.True(t, bytes.Contains(slicedBytes, []byte("\xfeSMBtest")))

	// Verify the sliced & anonymized PCAP replays cleanly through shark.Analyze.
	_, err = shark.Analyze(context.Background(), bytes.NewReader(slicedBytes), func(*shark.Event) error { return nil })
	require.NoError(t, err)
}

func TestGAVerifyIntakeGitIsolationAndExternalIndexing(t *testing.T) {
	extStaging := t.TempDir()
	raw := buildSyntheticClassicPCAP(t, []syntheticIPv4TCPPacket{
		{"10.1.1.2", 12345, "10.1.1.1", 80, []byte("HEAD / HTTP/1.0\r\n\r\n")},
	})
	require.NoError(t, os.WriteFile(filepath.Join(extStaging, "demo.pcap"), raw, 0600))
	require.NoError(t, os.WriteFile(filepath.Join(extStaging, "demo.keys"), []byte("# keylog\n"), 0600))

	var stdout, stderr bytes.Buffer
	err := execute(context.Background(), []string{
		"intake",
		"--staging-dir", extStaging,
		"--source-tag", "unit-test",
	}, &stdout, &stderr)
	require.NoError(t, err)

	manifestRaw, err := os.ReadFile(filepath.Join(extStaging, "staging_manifest.json"))
	require.NoError(t, err)
	var manifest StagingManifest
	require.NoError(t, json.Unmarshal(manifestRaw, &manifest))
	require.Equal(t, 1, manifest.TotalCaptures)
	require.NotNil(t, manifest.Captures[0].CompanionKeylog)
	require.Equal(t, "demo.keys", *manifest.Captures[0].CompanionKeylog)

	// Verify unignored directory inside a Git worktree is blocked with exit code 2.
	cwd, err := os.Getwd()
	require.NoError(t, err)
	unignoredDir, err := os.MkdirTemp(cwd, "unignored-staging-*")
	require.NoError(t, err)
	defer os.RemoveAll(unignoredDir)

	err = execute(context.Background(), []string{
		"intake",
		"--staging-dir", unignoredDir,
		"--repo-root", filepath.Dir(filepath.Dir(cwd)),
	}, &stdout, &stderr)
	require.Error(t, err)
	require.Equal(t, 2, exitCodeOf(err), "expected exit code 2 for unignored git worktree subdir: %s", strconv.Itoa(exitCodeOf(err)))
}
