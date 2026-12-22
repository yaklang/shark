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
