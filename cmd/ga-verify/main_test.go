package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/yaklang/shark/internal/trafficfixture"
)

func TestGAVerifyEnterpriseMultiProtocolSuite(t *testing.T) {
	repoRoot, err := trafficfixture.RepositoryRoot()
	require.NoError(t, err)

	staging := t.TempDir()
	outDir := filepath.Join(t.TempDir(), "out")
	baselinePath := filepath.Join(t.TempDir(), "golden_digest.json")

	fixtures := []struct {
		alias  string
		target string
	}{
		{"testdata/enterprise-traffic-analysis/http-dga-c2/capture.pcapng", "http-dga-c2.pcapng"},
		{"testdata/enterprise-traffic-analysis/dns-tunnel-c2/capture.pcap", "dns-tunnel-c2.pcap"},
		{"testdata/enterprise-traffic-analysis/lateral-movement-psexec/capture.pcapng", "lateral-psexec.pcapng"},
		{"testdata/enterprise-traffic-analysis/https-keylog-dridex/capture.pcap", "https-dridex.pcap"},
		{"testdata/enterprise-traffic-analysis/https-keylog-dridex/capture.keys", "https-dridex.keys"},
	}

	for _, fx := range fixtures {
		raw, err := trafficfixture.ReadFile(filepath.Join(repoRoot, fx.alias))
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(staging, fx.target), raw, 0600))
	}

	var stdout, stderr bytes.Buffer
	err = execute(context.Background(), []string{
		"-input", staging,
		"-out-dir", outDir,
		"-baseline", baselinePath,
		"-update-baseline",
		"-parity=true",
	}, &stdout, &stderr)
	require.NoError(t, err, "stderr: %s", stderr.String())

	summaryRaw, err := os.ReadFile(filepath.Join(outDir, "summary_report.json"))
	require.NoError(t, err)
	var summary SuiteSummary
	require.NoError(t, json.Unmarshal(summaryRaw, &summary))
	require.True(t, summary.OverallPassed)
	require.Equal(t, 4, summary.TotalFiles)
	require.Equal(t, 4, summary.PassedFiles)

	// Verify keylog auto-association decrypted HTTP inside https-dridex.pcap.
	foundDecryptedHTTP := false
	for _, r := range summary.Results {
		require.True(t, r.Parity.Passed, "parity failed on %s: %v", r.Profile.Name, r.Parity.Mismatches)
		require.Equal(t, "l7-full-payload", r.Profile.Eligibility)
		if r.Profile.Name == "https-dridex.pcap" {
			require.Equal(t, "https-dridex.keys", r.Profile.KeyLogUsed)
			if r.Digest.DecodedByProtocol["http"] > 0 {
				foundDecryptedHTTP = true
			}
		}
	}
	require.True(t, foundDecryptedHTTP, "expected decrypted HTTP messages when companion .keys is present")

	// Verify flows.jsonl exported valid CommunityID v1 records.
	flowsRaw, err := os.ReadFile(filepath.Join(outDir, "flows.jsonl"))
	require.NoError(t, err)
	lines := bytes.Split(bytes.TrimSpace(flowsRaw), []byte("\n"))
	require.NotEmpty(t, lines)
	var sampleFlow FlowLedgerEntry
	require.NoError(t, json.Unmarshal(lines[0], &sampleFlow))
	require.Contains(t, sampleFlow.CommunityID, "1:")

	// Re-run against locked baseline and verify clean pass.
	err = execute(context.Background(), []string{
		"-input", staging,
		"-out-dir", outDir,
		"-baseline", baselinePath,
	}, &stdout, &stderr)
	require.NoError(t, err)

	// Tamper baseline to simulate a protocol drop and verify regression gate blocks!
	baseRaw, err := os.ReadFile(baselinePath)
	require.NoError(t, err)
	var base GoldenBaseline
	require.NoError(t, json.Unmarshal(baseRaw, &base))
	for sha, dig := range base.FilesBySHA256 {
		if dig.Name == "http-dga-c2.pcapng" {
			dig.DecodedByProtocol["http"] += 5
			base.FilesBySHA256[sha] = dig
		}
	}
	require.NoError(t, writeJSONAtomic(baselinePath, base))

	err = execute(context.Background(), []string{
		"-input", staging,
		"-out-dir", outDir,
		"-baseline", baselinePath,
	}, &stdout, &stderr)
	require.Error(t, err)
	require.Contains(t, err.Error(), "ga-verify failed")
}

func TestGAVerifyDecouplesWireTruncationFromEngineParityUnlessStrict(t *testing.T) {
	// Build a 2-packet classic PCAP in pure Go where packet #1 is valid HTTP/TCP
	// and packet #2 has incl_len=58 < orig_len=62 (reproducing sv-enip-cip.pcap truncation).
	validPkts := buildSyntheticClassicPCAP(t, []syntheticIPv4TCPPacket{
		{srcIP: "10.0.0.1", srcPort: 50123, dstIP: "10.0.0.2", dstPort: 80, payload: []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")},
	})
	var raw bytes.Buffer
	raw.Write(validPkts)

	// Append one truncated Ethernet+IPv4+TCP frame record: incl_len=58, orig_len=62.
	truncFrame := make([]byte, 62)
	copy(truncFrame, validPkts[24+16:24+16+54]) // copy valid L2/L3/L4 header prefix
	var recHdr [16]byte
	recHdr[0] = 2 // ts_sec = 2
	recHdr[8] = 58
	recHdr[12] = 62
	raw.Write(recHdr[:])
	raw.Write(truncFrame[:58])

	dir := t.TempDir()
	pcapPath := filepath.Join(dir, "truncated-tail.pcap")
	require.NoError(t, os.WriteFile(pcapPath, raw.Bytes(), 0600))

	// 1) Default mode (-strict-wire=false): 4-way parity passes and wire_warnings records truncation.
	outDefault := filepath.Join(t.TempDir(), "out-default")
	var stdout, stderr bytes.Buffer
	err := execute(context.Background(), []string{
		"verify", "-input", pcapPath, "-out-dir", outDefault, "-parity=true",
	}, &stdout, &stderr)
	require.NoError(t, err, "default verify must pass when 4-way parity holds: %s", stderr.String())

	sumRaw, err := os.ReadFile(filepath.Join(outDefault, "summary_report.json"))
	require.NoError(t, err)
	var sum SuiteSummary
	require.NoError(t, json.Unmarshal(sumRaw, &sum))
	require.True(t, sum.OverallPassed)
	require.Len(t, sum.Results, 1)
	require.True(t, sum.Results[0].Parity.Passed)
	require.Empty(t, sum.Results[0].ReplayError)
	require.NotEmpty(t, sum.Results[0].WireWarnings, "truncation must still be surfaced in wire_warnings")

	// 2) Strict wire mode (-strict-wire=true): truncation must fail verification.
	outStrict := filepath.Join(t.TempDir(), "out-strict")
	err = execute(context.Background(), []string{
		"verify", "-input", pcapPath, "-out-dir", outStrict, "-parity=true", "-strict-wire=true",
	}, &stdout, &stderr)
	require.Error(t, err)

	// 3) Corrupt / Git LFS pointer file MUST always fail even when -strict-wire=false.
	lfsPath := filepath.Join(t.TempDir(), "pointer.pcap")
	require.NoError(t, os.WriteFile(lfsPath, []byte("version https://git-lfs.github.com/spec/v1\noid sha256:deadbeef\nsize 1024\n"), 0600))
	err = execute(context.Background(), []string{
		"verify", "-input", lfsPath, "-parity=true",
	}, &stdout, &stderr)
	require.Error(t, err)
}

func TestGAVerifyTrailingEOFAndHTTPExactParity(t *testing.T) {
	// Build a multi-flow classic PCAP covering:
	// - Status line without trailing space ("HTTP/1.1 200\r\n")
	// - Single-byte LF header terminator ("Set-Cookie: ...\n")
	// - Empty header name (": \r\n") uniformly rejected across Eager/Deferred/Scan
	// - Trailing mid-record unexpected EOF at file end
	pkts := buildSyntheticClassicPCAP(t, []syntheticIPv4TCPPacket{
		{srcIP: "10.0.1.1", srcPort: 50001, dstIP: "10.0.1.2", dstPort: 80, payload: []byte("GET /ats HTTP/1.1\r\nHost: ats.example\r\n\r\n")},
		{srcIP: "10.0.1.2", srcPort: 80, dstIP: "10.0.1.1", dstPort: 50001, payload: []byte("HTTP/1.1 200\r\nSet-Cookie: sid=1; path=/\nContent-Length: 2\r\n\r\nOK")},
		{srcIP: "10.0.2.1", srcPort: 50002, dstIP: "10.0.2.2", dstPort: 80, payload: []byte("GET /bad HTTP/1.1\r\nHost: bad.example\r\n\r\n")},
		{srcIP: "10.0.2.2", srcPort: 80, dstIP: "10.0.2.1", dstPort: 50002, payload: []byte("HTTP/1.1 200 OK\r\n: \r\nContent-Length: 0\r\n\r\n")},
	})

	// Append a trailing incomplete PCAP record header (8 bytes instead of 16) to trigger io.ErrUnexpectedEOF.
	truncated := append(bytes.Clone(pkts), []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}...)

	// 1) Default -strict-wire=false: 4-way parity passes and wire_warnings records truncated_captures=1.
	resRelaxed, _ := verifyCapture(context.Background(), "http-exact-trailing-eof.pcap", truncated, "", nil, true, false)
	require.True(t, resRelaxed.Parity.Passed, "mismatches: %v replayErr=%q", resRelaxed.Parity.Mismatches, resRelaxed.ReplayError)
	require.Empty(t, resRelaxed.ReplayError)
	require.True(t, resRelaxed.Parity.EagerVsDeferredMatch)
	require.True(t, resRelaxed.Parity.BorrowedLifetimeSafe)
	require.True(t, resRelaxed.Parity.ScanParityMatch)
	require.True(t, resRelaxed.Parity.MultiWorkerCountMatch)
	require.True(t, resRelaxed.Parity.MultiWorkerFlowMatch)
	require.Contains(t, resRelaxed.WireWarnings, "truncated_captures=1")
	require.Equal(t, uint64(3), resRelaxed.Digest.DecodedByProtocol["http"])
	require.Equal(t, uint64(1), resRelaxed.Digest.DiagnosticsByKind["http:malformed"])

	// 2) Strict -strict-wire=true: trailing io.ErrUnexpectedEOF fails verification.
	resStrict, _ := verifyCapture(context.Background(), "http-exact-trailing-eof.pcap", truncated, "", nil, true, true)
	require.False(t, resStrict.Parity.Passed)
	require.NotEmpty(t, resStrict.ReplayError)
}

func TestGAVerifyEmbeddedDSBWithSidecarKeylogAndFlag(t *testing.T) {
	baseClassic := buildSyntheticClassicPCAP(t, []syntheticIPv4TCPPacket{
		{srcIP: "10.0.0.1", srcPort: 51000, dstIP: "10.0.0.2", dstPort: 80, payload: []byte("GET / HTTP/1.1\r\nHost: dsb.example\r\n\r\n")},
	})
	pkt := baseClassic[40:]

	var ng bytes.Buffer
	writeU32 := func(v uint32) {
		var b [4]byte
		b[0], b[1], b[2], b[3] = byte(v), byte(v>>8), byte(v>>16), byte(v>>24)
		ng.Write(b[:])
	}
	writeU32(0x0a0d0d0a)
	writeU32(28)
	writeU32(0x1a2b3c4d)
	writeU32(0x00000001)
	writeU32(0xffffffff)
	writeU32(0xffffffff)
	writeU32(28)
	writeU32(0x0000000a) // DSB
	writeU32(24)
	writeU32(0x544c534b)
	writeU32(4)
	ng.WriteString("test")
	writeU32(24)
	writeU32(0x00000001) // IDB
	writeU32(20)
	writeU32(0x00000001)
	writeU32(65535)
	writeU32(20)
	padLen := (4 - (len(pkt) % 4)) % 4
	epbLen := uint32(32 + len(pkt) + padLen)
	writeU32(0x00000006) // EPB
	writeU32(epbLen)
	writeU32(0)
	writeU32(0)
	writeU32(1)
	writeU32(uint32(len(pkt)))
	writeU32(uint32(len(pkt)))
	ng.Write(pkt)
	ng.Write(make([]byte, padLen))
	writeU32(epbLen)

	dir := t.TempDir()
	ngPath := filepath.Join(dir, "sample.pcapng")
	require.NoError(t, os.WriteFile(ngPath, ng.Bytes(), 0600))

	var stdout, stderr bytes.Buffer
	err := execute(context.Background(), []string{"verify", "-input", ngPath}, &stdout, &stderr)
	require.Error(t, err)

	stdout.Reset()
	stderr.Reset()
	err = execute(context.Background(), []string{"verify", "-input", ngPath, "-ignore-embedded-secrets"}, &stdout, &stderr)
	require.NoError(t, err, stderr.String())

	keyPath := filepath.Join(dir, "sample.keys")
	keyText := "CLIENT_RANDOM " + string(bytes.Repeat([]byte("aa"), 32)) + " " + string(bytes.Repeat([]byte("bb"), 48)) + "\\\n"
	require.NoError(t, os.WriteFile(keyPath, []byte(keyText), 0600))
	stdout.Reset()
	stderr.Reset()
	err = execute(context.Background(), []string{"verify", "-input", ngPath}, &stdout, &stderr)
	require.NoError(t, err, stderr.String())
}
