// Command ga-verify profiles candidate PCAP/PCAPNG datasets, runs Shark's
// 4-way internal self-parity and borrowed-memory safety checks, exports
// CommunityID flow ledgers for Zeek/tshark reconciliation, and enforces
// Golden Digest baseline regression gates for GA iterations.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/pcapgo"
	"github.com/yaklang/shark"
	"github.com/yaklang/shark/pcaputil"
)

type cliOptions struct {
	input          string
	outDir         string
	tlsKeyLog      string
	baseline       string
	updateBaseline bool
	parity         bool
	strictWire     bool
	ignoreEmbedded bool
	maxFileBytes   int64
}

// DatasetProfile captures pre-analysis hygiene and coverage metrics of a capture.
type DatasetProfile struct {
	Path               string  `json:"path"`
	Name               string  `json:"name"`
	SHA256             string  `json:"sha256"`
	SizeBytes          int64   `json:"size_bytes"`
	Format             string  `json:"format"`
	LinkType           string  `json:"link_type"`
	SnapLen            uint32  `json:"snap_len"`
	PacketCount        uint64  `json:"packet_count"`
	CapturedFrameBytes uint64  `json:"captured_frame_bytes"`
	WireFrameBytes     uint64  `json:"wire_frame_bytes"`
	TruncatedPackets   uint64  `json:"truncated_packets"`
	TruncationRatio    float64 `json:"truncation_ratio"`
	ClockReversals     uint64  `json:"clock_reversals"`
	Eligibility        string  `json:"eligibility"` // "l7-full-payload", "l2-l4-truncated-headers", "corrupt-or-empty"
	KeyLogUsed         string  `json:"keylog_used,omitempty"`
	ProfileWarning     string  `json:"profile_warning,omitempty"`
}

// ParityReport records 4-way self-parity and memory-lifetime verification results.
type ParityReport struct {
	Checked               bool     `json:"checked"`
	Passed                bool     `json:"passed"`
	EagerVsDeferredMatch  bool     `json:"eager_vs_deferred_match"`
	BorrowedLifetimeSafe  bool     `json:"borrowed_lifetime_safe"`
	ScanParityMatch       bool     `json:"scan_parity_match"`
	MultiWorkerCountMatch bool     `json:"multi_worker_count_match"`
	MultiWorkerFlowMatch  bool     `json:"multi_worker_flow_match"`
	Mismatches            []string `json:"mismatches,omitempty"`
}

// FileDigest is the deterministic regression snapshot for one capture file.
type FileDigest struct {
	Name              string            `json:"name"`
	SHA256            string            `json:"sha256"`
	SizeBytes         int64             `json:"size_bytes"`
	Eligibility       string            `json:"eligibility"`
	CapturedPackets   uint64            `json:"captured_packets"`
	CapturedBytes     uint64            `json:"captured_bytes"`
	InputBytes        uint64            `json:"input_bytes"`
	DecodedMessages   uint64            `json:"decoded_messages"`
	DecodedBytes      uint64            `json:"decoded_bytes"`
	TotalEvents       uint64            `json:"total_events"`
	TotalFlows        int               `json:"total_flows"`
	DecodedByProtocol map[string]uint64 `json:"decoded_by_protocol"`
	DiagnosticsByKind map[string]uint64 `json:"diagnostics_by_kind"`
	FlowCloseReasons  map[string]int    `json:"flow_close_reasons"`
	CallbackPanics    uint64            `json:"callback_panics"`
}

// FileRunResult holds complete metrics, profile, parity, and digest for one capture.
type FileRunResult struct {
	Profile          DatasetProfile              `json:"profile"`
	Parity           ParityReport                `json:"parity"`
	Digest           FileDigest                  `json:"digest"`
	ElapsedSeconds   float64                     `json:"elapsed_seconds"`
	CapturedMbps     float64                     `json:"captured_mbps"`
	DeliveredMbps    float64                     `json:"delivered_mbps"`
	DecodedMbps      float64                     `json:"decoded_mbps"`
	AllocBytesPerPkt float64                     `json:"alloc_bytes_per_pkt"`
	AllocsPerPkt     float64                     `json:"allocs_per_pkt"`
	ProtocolStats    shark.Stats                 `json:"protocol_stats"`
	ReassemblyStats  pcaputil.TCPReassemblyStats `json:"reassembly_stats"`
	WireWarnings     []string                    `json:"wire_warnings,omitempty"`
	ReplayError      string                      `json:"replay_error,omitempty"`
}

// FlowLedgerEntry exports Shark's per-flow view keyed by CommunityID for Zeek/tshark reconciliation.
type FlowLedgerEntry struct {
	CaptureName         string            `json:"capture_name"`
	CaptureSHA256       string            `json:"capture_sha256"`
	CommunityID         string            `json:"community_id"`
	Transport           string            `json:"transport"`
	SrcIP               string            `json:"src_ip"`
	SrcPort             uint16            `json:"src_port"`
	DstIP               string            `json:"dst_ip"`
	DstPort             uint16            `json:"dst_port"`
	VLAN                uint16            `json:"vlan"`
	Packets             [2]uint64         `json:"packets"`
	Bytes               [2]uint64         `json:"bytes"`
	CloseReason         string            `json:"close_reason"`
	ApplicationProtocol string            `json:"application_protocol"`
	DecodedEvents       map[string]uint64 `json:"decoded_events,omitempty"`
	DiagnosticEvents    map[string]uint64 `json:"diagnostic_events,omitempty"`
}

// GoldenBaseline is persisted to golden_digest.json to detect regressions across iterations.
type GoldenBaseline struct {
	SchemaVersion int                   `json:"schema_version"`
	GeneratedAt   string                `json:"generated_at"`
	GoVersion     string                `json:"go_version"`
	FilesBySHA256 map[string]FileDigest `json:"files_by_sha256"`
}

// BaselineDiff describes regressions and positive gains relative to a locked GoldenBaseline.
type BaselineDiff struct {
	BaselinePath  string   `json:"baseline_path"`
	Passed        bool     `json:"passed"`
	NewFiles      []string `json:"new_files,omitempty"`
	PositiveGains []string `json:"positive_gains,omitempty"`
	Regressions   []string `json:"regressions,omitempty"`
}

// SuiteSummary is the top-level JSON report written by ga-verify.
type SuiteSummary struct {
	GeneratedAt   string          `json:"generated_at"`
	GoVersion     string          `json:"go_version"`
	TotalFiles    int             `json:"total_files"`
	PassedFiles   int             `json:"passed_files"`
	FailedFiles   int             `json:"failed_files"`
	OverallPassed bool            `json:"overall_passed"`
	Results       []FileRunResult `json:"results"`
	BaselineCheck *BaselineDiff   `json:"baseline_check,omitempty"`
}

func parseFlags(args []string, stderr io.Writer) (cliOptions, error) {
	var o cliOptions
	fs := flag.NewFlagSet("ga-verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&o.input, "input", "", "PCAP/PCAPNG file or staging directory to verify (required)")
	fs.StringVar(&o.outDir, "out-dir", "", "Output directory for summary_report.json, flows.jsonl, and golden_digest.json")
	fs.StringVar(&o.tlsKeyLog, "tls-keylog", "", "Optional NSS TLS keylog file (if unset, auto-detects <capture>.keys)")
	fs.StringVar(&o.baseline, "baseline", "", "Optional path to locked golden_digest.json for regression diffing")
	fs.BoolVar(&o.updateBaseline, "update-baseline", false, "Write/overwrite -baseline with current Golden Digest when verification passes")
	fs.BoolVar(&o.parity, "parity", true, "Run 4-way internal self-parity and borrowed-memory safety checks")
	fs.BoolVar(&o.strictWire, "strict-wire", false, "Fail verification on wire-level capture truncation, TCP sequence gaps, or invalid segments")
	fs.BoolVar(&o.ignoreEmbedded, "ignore-embedded-secrets", false, "Validate and discard PCAPNG embedded secret blocks (auto-enabled when a keylog is resolved)")
	fs.Int64Var(&o.maxFileBytes, "max-file-mib", 2048, "Maximum single capture size in MiB to load in-memory")
	if err := fs.Parse(args); err != nil {
		return o, err
	}
	if fs.NArg() != 0 {
		return o, fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}
	if o.input == "" {
		return o, errors.New("-input is required (file or directory)")
	}
	if o.maxFileBytes <= 0 {
		return o, errors.New("-max-file-mib must be positive")
	}
	return o, nil
}

func isCaptureExt(path string) bool {
	ext := strings.ToLower(filepath.Ext(path))
	return ext == ".pcap" || ext == ".pcapng" || ext == ".cap"
}

func discoverCaptures(input string) ([]string, error) {
	info, err := os.Stat(input)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return []string{input}, nil
	}
	var files []string
	err = filepath.WalkDir(input, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if !d.IsDir() && isCaptureExt(path) {
			files = append(files, path)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(files)
	if len(files) == 0 {
		return nil, fmt.Errorf("no .pcap/.pcapng/.cap files found under %s", input)
	}
	return files, nil
}

func profileCaptureBytes(path string, raw []byte) DatasetProfile {
	sum := sha256.Sum256(raw)
	p := DatasetProfile{
		Path:        path,
		Name:        filepath.Base(path),
		SHA256:      hex.EncodeToString(sum[:]),
		SizeBytes:   int64(len(raw)),
		Format:      "unknown",
		Eligibility: "corrupt-or-empty",
	}
	if len(raw) < 24 {
		p.ProfileWarning = "file shorter than 24-byte capture header"
		return p
	}
	magic := binary.BigEndian.Uint32(raw[:4])
	var readNext func() (gopacket.CaptureInfo, error)
	switch magic {
	case 0xa1b2c3d4, 0xd4c3b2a1, 0xa1b23c4d, 0x4d3cb2a1:
		p.Format = "pcap"
		if magic == 0xa1b2c3d4 || magic == 0xa1b23c4d {
			p.SnapLen = binary.BigEndian.Uint32(raw[16:20])
		} else {
			p.SnapLen = binary.LittleEndian.Uint32(raw[16:20])
		}
		r, err := pcapgo.NewReader(bytes.NewReader(raw))
		if err != nil {
			p.ProfileWarning = fmt.Sprintf("pcap header error: %v", err)
			return p
		}
		p.LinkType = r.LinkType().String()
		readNext = func() (gopacket.CaptureInfo, error) {
			_, ci, err := r.ZeroCopyReadPacketData()
			return ci, err
		}
	case 0x0a0d0d0a:
		p.Format = "pcapng"
		ng, err := pcapgo.NewNgReader(bytes.NewReader(raw), pcapgo.NgReaderOptions{WantMixedLinkType: true})
		if err != nil {
			p.ProfileWarning = fmt.Sprintf("pcapng header warning: %v", err)
			p.Eligibility = "l7-full-payload"
			return p
		}
		p.LinkType = ng.LinkType().String()
		readNext = func() (gopacket.CaptureInfo, error) {
			_, ci, err := ng.ZeroCopyReadPacketData()
			return ci, err
		}
	default:
		p.ProfileWarning = fmt.Sprintf("unrecognized magic 0x%08x", magic)
		return p
	}

	var prevTS time.Time
	for {
		ci, err := readNext()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			p.ProfileWarning = fmt.Sprintf("packet %d read error: %v", p.PacketCount+1, err)
			break
		}
		p.PacketCount++
		p.CapturedFrameBytes += uint64(ci.CaptureLength)
		p.WireFrameBytes += uint64(ci.Length)
		if ci.CaptureLength < ci.Length {
			p.TruncatedPackets++
		}
		if !prevTS.IsZero() && !ci.Timestamp.IsZero() && ci.Timestamp.Before(prevTS) {
			p.ClockReversals++
		}
		if !ci.Timestamp.IsZero() {
			prevTS = ci.Timestamp
		}
	}
	if p.PacketCount == 0 {
		p.Eligibility = "corrupt-or-empty"
		return p
	}
	p.TruncationRatio = float64(p.TruncatedPackets) / float64(p.PacketCount)
	if p.TruncationRatio > 0.50 {
		p.Eligibility = "l2-l4-truncated-headers"
	} else {
		p.Eligibility = "l7-full-payload"
	}
	return p
}

func resolveKeyLog(capturePath, explicitKeyLog string) (string, pcaputil.CaptureOption, error) {
	candidate := explicitKeyLog
	if candidate == "" {
		ext := filepath.Ext(capturePath)
		stem := strings.TrimSuffix(capturePath, ext)
		for _, try := range []string{stem + ".keys", stem + ".keylog", capturePath + ".keys"} {
			if st, err := os.Stat(try); err == nil && !st.IsDir() {
				candidate = try
				break
			}
		}
	}
	if candidate == "" {
		return "", nil, nil
	}
	f, err := os.Open(candidate)
	if err != nil {
		return "", nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, (2<<20)+1))
	if err != nil {
		return "", nil, err
	}
	if len(data) > 2<<20 {
		return "", nil, fmt.Errorf("keylog %s exceeds 2 MiB limit", candidate)
	}
	secrets, err := pcaputil.ParseTLSKeyLog(string(data))
	if err != nil {
		return "", nil, fmt.Errorf("parse keylog %s: %w", candidate, err)
	}
	return candidate, pcaputil.WithTLSSecrets(secrets), nil
}

func canonicalTupleKey(transport, src, dst string) string {
	t := strings.ToLower(strings.TrimSpace(transport))
	a, b := normalizeEndpoint(src), normalizeEndpoint(dst)
	if a > b {
		a, b = b, a
	}
	return t + "|" + a + "|" + b
}

func normalizeEndpoint(ep string) string {
	host, port, err := net.SplitHostPort(ep)
	if err != nil {
		return strings.TrimSpace(ep)
	}
	return net.JoinHostPort(strings.Trim(host, "[]"), port)
}

func flowTupleKey(f *shark.FlowRecord) string {
	src := f.SrcIP
	dst := f.DstIP
	if f.Transport == "tcp" || f.Transport == "udp" || f.Transport == "sctp" {
		src = fmt.Sprintf("%s:%d", f.SrcIP, f.SrcPort)
		dst = fmt.Sprintf("%s:%d", f.DstIP, f.DstPort)
	}
	return canonicalTupleKey(f.Transport, src, dst)
}

func flowMultisetSignature(f *shark.FlowRecord) string {
	return fmt.Sprintf("%s|%s|%s:%d->%s:%d|pkts=%d/%d|bytes=%d/%d|app=%s",
		f.CommunityID, f.Transport, f.SrcIP, f.SrcPort, f.DstIP, f.DstPort,
		f.Packets[0], f.Packets[1], f.Bytes[0], f.Bytes[1], f.ApplicationProtocol)
}

func collectWireWarnings(prof DatasetProfile, stats pcaputil.TCPReassemblyStats) []string {
	var warnings []string
	if prof.TruncatedPackets > 0 {
		warnings = append(warnings, fmt.Sprintf("truncated_packets=%d", prof.TruncatedPackets))
	}
	if stats.TruncatedCaptures > 0 {
		warnings = append(warnings, fmt.Sprintf("truncated_captures=%d", stats.TruncatedCaptures))
	}
	if stats.InvalidSegments > 0 {
		warnings = append(warnings, fmt.Sprintf("invalid_tcp_segments=%d", stats.InvalidSegments))
	}
	if stats.DecodeErrors > 0 {
		warnings = append(warnings, fmt.Sprintf("decode_errors=%d", stats.DecodeErrors))
	}
	if stats.UnreassembledSegments > 0 {
		warnings = append(warnings, fmt.Sprintf("unreassembled_tcp_segments=%d", stats.UnreassembledSegments))
	}
	if stats.ResourceLimitEvents > 0 {
		warnings = append(warnings, fmt.Sprintf("resource_limit_events=%d", stats.ResourceLimitEvents))
	}
	return warnings
}

// verifyCapture executes primary analysis, flow extraction, memory measurement,
// and optional 4-way self-parity checks on one capture byte slice.
func verifyCapture(ctx context.Context, path string, raw []byte, keyLogPath string, keyOpt pcaputil.CaptureOption, runParity, strictWire bool, extraOpts ...shark.CaptureOption) (FileRunResult, []FlowLedgerEntry) {
	prof := profileCaptureBytes(path, raw)
	if keyLogPath != "" {
		prof.KeyLogUsed = filepath.Base(keyLogPath)
	}
	var res FileRunResult
	res.Profile = prof

	baseOpts := func(workers int) []shark.CaptureOption {
		opts := []shark.CaptureOption{
			pcaputil.WithTCPReassemblyOptions(pcaputil.TCPReassemblyOptions{
				Workers:         workers,
				AllowIncomplete: !strictWire,
			}),
		}
		if keyOpt != nil {
			opts = append(opts, pcaputil.WithIgnoreEmbeddedSecrets(true), keyOpt)
		}
		opts = append(opts, extraOpts...)
		return opts
	}

	// Path 1: Primary Eager Analyze (workers=1) + FlowRecords + ReassemblyStats + MemStats.
	var eagerEvents []*shark.Event
	var flows1 []*shark.FlowRecord
	var reasmStats pcaputil.TCPReassemblyStats

	var memBefore, memAfter runtime.MemStats
	runtime.ReadMemStats(&memBefore)
	start := time.Now()

	opts1 := append(baseOpts(1),
		pcaputil.WithTCPReassemblyStats(func(s pcaputil.TCPReassemblyStats) { reasmStats = s }),
		pcaputil.WithOnFlowRecord(func(f *shark.FlowRecord) {
			cp := *f
			flows1 = append(flows1, &cp)
		}),
	)
	pStats1, err1 := shark.Analyze(ctx, bytes.NewReader(raw), func(e *shark.Event) error {
		eagerEvents = append(eagerEvents, e)
		return nil
	}, opts1...)

	elapsed := time.Since(start).Seconds()
	runtime.ReadMemStats(&memAfter)

	res.ElapsedSeconds = elapsed
	res.ProtocolStats = pStats1
	res.ReassemblyStats = reasmStats
	res.WireWarnings = collectWireWarnings(prof, reasmStats)
	if err1 != nil {
		res.ReplayError = err1.Error()
	}
	corruptOrEmpty := prof.Eligibility == "corrupt-or-empty"
	if corruptOrEmpty && res.ReplayError == "" {
		if prof.ProfileWarning != "" {
			res.ReplayError = prof.ProfileWarning
		} else {
			res.ReplayError = "corrupt or empty capture"
		}
	}

	pktDenom := reasmStats.CapturedPackets
	if pktDenom == 0 {
		pktDenom = prof.PacketCount
	}
	if pktDenom > 0 {
		res.AllocBytesPerPkt = float64(memAfter.TotalAlloc-memBefore.TotalAlloc) / float64(pktDenom)
		res.AllocsPerPkt = float64(memAfter.Mallocs-memBefore.Mallocs) / float64(pktDenom)
	}
	if elapsed > 0 {
		capBytes := reasmStats.CapturedBytes
		if capBytes == 0 {
			capBytes = prof.CapturedFrameBytes
		}
		res.CapturedMbps = float64(capBytes) * 8 / elapsed / 1e6
		res.DeliveredMbps = float64(pStats1.InputBytes) * 8 / elapsed / 1e6
	}

	decodedByProto := make(map[string]uint64)
	diagByKind := make(map[string]uint64)
	tupleDecoded := make(map[string]map[string]uint64)
	tupleDiag := make(map[string]map[string]uint64)
	var decodedBytes uint64

	for _, e := range eagerEvents {
		tKey := canonicalTupleKey(e.Transport, e.Source, e.Destination)
		if e.Status == "decoded" {
			decodedByProto[e.Protocol]++
			decodedBytes += uint64(e.Length)
			if tupleDecoded[tKey] == nil {
				tupleDecoded[tKey] = make(map[string]uint64)
			}
			tupleDecoded[tKey][e.Protocol]++
		} else {
			key := e.Protocol + ":" + e.Status
			diagByKind[key]++
			if tupleDiag[tKey] == nil {
				tupleDiag[tKey] = make(map[string]uint64)
			}
			tupleDiag[tKey][key]++
		}
	}
	if elapsed > 0 {
		res.DecodedMbps = float64(decodedBytes) * 8 / elapsed / 1e6
	}

	closeReasons := make(map[string]int)
	ledger := make([]FlowLedgerEntry, 0, len(flows1))
	for _, f := range flows1 {
		closeReasons[f.CloseReason]++
		tKey := flowTupleKey(f)
		entry := FlowLedgerEntry{
			CaptureName:         prof.Name,
			CaptureSHA256:       prof.SHA256,
			CommunityID:         f.CommunityID,
			Transport:           f.Transport,
			SrcIP:               f.SrcIP,
			SrcPort:             f.SrcPort,
			DstIP:               f.DstIP,
			DstPort:             f.DstPort,
			VLAN:                f.VLAN,
			Packets:             f.Packets,
			Bytes:               f.Bytes,
			CloseReason:         f.CloseReason,
			ApplicationProtocol: f.ApplicationProtocol,
			DecodedEvents:       tupleDecoded[tKey],
			DiagnosticEvents:    tupleDiag[tKey],
		}
		ledger = append(ledger, entry)
	}

	res.Digest = FileDigest{
		Name:              prof.Name,
		SHA256:            prof.SHA256,
		SizeBytes:         prof.SizeBytes,
		Eligibility:       prof.Eligibility,
		CapturedPackets:   pktDenom,
		CapturedBytes:     reasmStats.CapturedBytes,
		InputBytes:        pStats1.InputBytes,
		DecodedMessages:   pStats1.Decoded,
		DecodedBytes:      decodedBytes,
		TotalEvents:       uint64(len(eagerEvents)),
		TotalFlows:        len(flows1),
		DecodedByProtocol: decodedByProto,
		DiagnosticsByKind: diagByKind,
		FlowCloseReasons:  closeReasons,
		CallbackPanics:    pStats1.CallbackPanics + reasmStats.CallbackPanics,
	}

	if !runParity {
		res.Parity = ParityReport{Checked: false, Passed: !corruptOrEmpty && err1 == nil && res.Digest.CallbackPanics == 0}
		return res, ledger
	}

	// Execute 4-Way Self-Parity & Borrowed-Fields Lifetime Check.
	parity := ParityReport{
		Checked:               true,
		EagerVsDeferredMatch:  true,
		BorrowedLifetimeSafe:  true,
		ScanParityMatch:       true,
		MultiWorkerCountMatch: true,
		MultiWorkerFlowMatch:  true,
	}
	addMismatch := func(flag *bool, msg string) {
		*flag = false
		if len(parity.Mismatches) < 16 {
			parity.Mismatches = append(parity.Mismatches, msg)
		}
	}

	// Path 2: Deferred Analyze on a disposable scratch copy, then zero scratch to verify lifetime safety.
	scratch := bytes.Clone(raw)
	var defEvents []*shark.Event
	optsDef := append(baseOpts(1), pcaputil.WithProtocolDeferred(true))
	pStatsDef, errDef := shark.Analyze(ctx, bytes.NewReader(scratch), func(e *shark.Event) error {
		defEvents = append(defEvents, e)
		return nil
	}, optsDef...)
	clear(scratch) // Wipe input bytes before calling GetFields/VisitFields!

	if (err1 == nil) != (errDef == nil) {
		addMismatch(&parity.EagerVsDeferredMatch, fmt.Sprintf("analyze error mismatch: eager=%v deferred=%v", err1, errDef))
	}
	if len(eagerEvents) != len(defEvents) {
		addMismatch(&parity.EagerVsDeferredMatch, fmt.Sprintf("event count mismatch: eager=%d deferred=%d", len(eagerEvents), len(defEvents)))
	}

	defFields := make([]map[string]any, len(defEvents))
	limit := min(len(eagerEvents), len(defEvents))
	for i := 0; i < limit; i++ {
		eg, df := eagerEvents[i], defEvents[i]
		if eg.Protocol != df.Protocol || eg.ID != df.ID || eg.FlowID != df.FlowID || eg.TransactionID != df.TransactionID || eg.ResponseTo != df.ResponseTo || eg.Length != df.Length || eg.Offset != df.Offset || eg.Direction != df.Direction {
			addMismatch(&parity.EagerVsDeferredMatch, fmt.Sprintf("event %d metadata drift: %s/%d vs %s/%d", i, eg.Protocol, eg.ID, df.Protocol, df.ID))
			continue
		}
		egOK := eg.Status == "decoded"
		dfOK := df.Status == "decoded" || df.Status == "deferred"
		if egOK != dfOK || (!egOK && (eg.Status != df.Status || eg.Error != df.Error)) {
			addMismatch(&parity.EagerVsDeferredMatch, fmt.Sprintf("event %d (%s) status drift: eager=%s(%s) deferred=%s(%s)", i, eg.Protocol, eg.Status, eg.Error, df.Status, df.Error))
			continue
		}
		if df.Status == "decoded" || df.Status == "deferred" {
			fOwned, fErr := df.GetFields()
			if fErr != nil {
				addMismatch(&parity.BorrowedLifetimeSafe, fmt.Sprintf("event %d (%s) GetFields after buffer wipe failed: %v", i, df.Protocol, fErr))
				continue
			}
			defFields[i] = fOwned
			vErr := df.VisitFields(func(borrowed map[string]any) error {
				if !reflect.DeepEqual(fOwned, borrowed) {
					return errors.New("VisitFields != GetFields")
				}
				return nil
			})
			if vErr != nil {
				addMismatch(&parity.BorrowedLifetimeSafe, fmt.Sprintf("event %d (%s) VisitFields mismatch: %v", i, df.Protocol, vErr))
			}
			egFields, egErr := eg.GetFields()
			if egErr != nil || !reflect.DeepEqual(egFields, fOwned) {
				addMismatch(&parity.EagerVsDeferredMatch, fmt.Sprintf("event %d (%s) eager vs deferred fields mismatch (err=%v)", i, eg.Protocol, egErr))
			}
		}
	}

	// Path 3: Lightweight Scan parity against Deferred Analyze.
	scanIdx := 0
	pStatsScan, errScan := shark.Scan(ctx, bytes.NewReader(raw), func(v shark.View) error {
		if scanIdx >= len(defEvents) {
			addMismatch(&parity.ScanParityMatch, fmt.Sprintf("scan emitted extra event at index %d (%s)", scanIdx, v.Protocol()))
			scanIdx++
			return nil
		}
		df := defEvents[scanIdx]
		if df.Protocol != v.Protocol() || df.ID != v.ID() || df.Status != v.Status() || df.FlowID != v.FlowID() || df.TransactionID != v.TransactionID() || df.ResponseTo != v.ResponseTo() || df.Direction != v.Direction() || df.Offset != v.Offset() || df.Length != v.Length() || df.Error != v.Error() || !bytes.Equal(df.Raw, v.Raw()) {
			addMismatch(&parity.ScanParityMatch, fmt.Sprintf("scan event %d header/raw mismatch: %s/%s vs %s/%s", scanIdx, df.Protocol, df.Status, v.Protocol(), v.Status()))
		}
		vf, vfErr := v.Fields()
		if df.Status == "decoded" || df.Status == "deferred" {
			if vfErr != nil {
				addMismatch(&parity.ScanParityMatch, fmt.Sprintf("scan event %d (%s) Fields error: %v", scanIdx, v.Protocol(), vfErr))
			} else if defFields[scanIdx] != nil && !reflect.DeepEqual(defFields[scanIdx], vf) {
				addMismatch(&parity.ScanParityMatch, fmt.Sprintf("scan event %d (%s) Fields != Analyze GetFields", scanIdx, v.Protocol()))
			}
		} else if vfErr == nil || vf != nil {
			addMismatch(&parity.ScanParityMatch, fmt.Sprintf("scan diagnostic event %d (%s) unexpectedly returned fields", scanIdx, v.Protocol()))
		}
		scanIdx++
		return nil
	}, baseOpts(1)...)

	if (errDef == nil) != (errScan == nil) || scanIdx != len(defEvents) || pStatsDef != pStatsScan {
		addMismatch(&parity.ScanParityMatch, fmt.Sprintf("scan summary drift: idx=%d/%d statsMatch=%v err=%v", scanIdx, len(defEvents), pStatsDef == pStatsScan, errScan))
	}

	// Path 4: Multi-worker concurrency check (workers=4 vs workers=1 aggregate parity).
	w4Decoded := make(map[string]uint64)
	w4Diag := make(map[string]uint64)
	var w4Bytes uint64
	var w4Total uint64
	var flows4 []*shark.FlowRecord
	opts4 := append(baseOpts(4), pcaputil.WithOnFlowRecord(func(f *shark.FlowRecord) {
		cp := *f
		flows4 = append(flows4, &cp)
	}))
	pStats4, err4 := shark.Analyze(ctx, bytes.NewReader(raw), func(e *shark.Event) error {
		w4Total++
		if e.Status == "decoded" {
			w4Decoded[e.Protocol]++
			w4Bytes += uint64(e.Length)
		} else {
			w4Diag[e.Protocol+":"+e.Status]++
		}
		return nil
	}, opts4...)

	if (err1 == nil) != (err4 == nil) || w4Total != uint64(len(eagerEvents)) || w4Bytes != decodedBytes || pStats4.CallbackPanics > 0 || !reflect.DeepEqual(decodedByProto, w4Decoded) || !reflect.DeepEqual(diagByKind, w4Diag) {
		addMismatch(&parity.MultiWorkerCountMatch, fmt.Sprintf("workers=4 vs workers=1 aggregate mismatch: events=%d/%d bytes=%d/%d err4=%v", w4Total, len(eagerEvents), w4Bytes, decodedBytes, err4))
	}

	sigs1 := make([]string, 0, len(flows1))
	for _, f := range flows1 {
		sigs1 = append(sigs1, flowMultisetSignature(f))
	}
	sigs4 := make([]string, 0, len(flows4))
	for _, f := range flows4 {
		sigs4 = append(sigs4, flowMultisetSignature(f))
	}
	slices.Sort(sigs1)
	slices.Sort(sigs4)
	if !slices.Equal(sigs1, sigs4) {
		addMismatch(&parity.MultiWorkerFlowMatch, fmt.Sprintf("workers=4 vs workers=1 FlowRecord multiset mismatch: %d vs %d flows", len(sigs4), len(sigs1)))
	}

	parity.Passed = !corruptOrEmpty &&
		err1 == nil &&
		res.Digest.CallbackPanics == 0 &&
		parity.EagerVsDeferredMatch &&
		parity.BorrowedLifetimeSafe &&
		parity.ScanParityMatch &&
		parity.MultiWorkerCountMatch &&
		parity.MultiWorkerFlowMatch
	res.Parity = parity
	return res, ledger
}

func compareBaseline(baselinePath string, base GoldenBaseline, results []FileRunResult) BaselineDiff {
	diff := BaselineDiff{
		BaselinePath: baselinePath,
		Passed:       true,
	}
	for _, r := range results {
		cur := r.Digest
		prev, ok := base.FilesBySHA256[cur.SHA256]
		if !ok {
			diff.NewFiles = append(diff.NewFiles, fmt.Sprintf("%s (%s)", cur.Name, cur.SHA256[:12]))
			continue
		}
		if cur.CallbackPanics > prev.CallbackPanics {
			diff.Passed = false
			diff.Regressions = append(diff.Regressions, fmt.Sprintf("%s: callback panics %d -> %d", cur.Name, prev.CallbackPanics, cur.CallbackPanics))
		}
		if cur.TotalFlows != prev.TotalFlows {
			diff.Passed = false
			diff.Regressions = append(diff.Regressions, fmt.Sprintf("%s: closed flow count changed %d -> %d", cur.Name, prev.TotalFlows, cur.TotalFlows))
		}
		for proto, prevCount := range prev.DecodedByProtocol {
			curCount := cur.DecodedByProtocol[proto]
			if curCount < prevCount {
				diff.Passed = false
				diff.Regressions = append(diff.Regressions, fmt.Sprintf("%s: protocol %q decoded count dropped %d -> %d", cur.Name, proto, prevCount, curCount))
			} else if curCount > prevCount {
				diff.PositiveGains = append(diff.PositiveGains, fmt.Sprintf("%s: protocol %q decoded count increased %d -> %d", cur.Name, proto, prevCount, curCount))
			}
		}
		for proto, curCount := range cur.DecodedByProtocol {
			if _, existed := prev.DecodedByProtocol[proto]; !existed && curCount > 0 {
				diff.PositiveGains = append(diff.PositiveGains, fmt.Sprintf("%s: newly recognized protocol %q (%d messages)", cur.Name, proto, curCount))
			}
		}
		for kind, curDiag := range cur.DiagnosticsByKind {
			prevDiag := prev.DiagnosticsByKind[kind]
			if curDiag > prevDiag {
				diff.Passed = false
				diff.Regressions = append(diff.Regressions, fmt.Sprintf("%s: diagnostic %q increased %d -> %d", cur.Name, kind, prevDiag, curDiag))
			}
		}
	}
	return diff
}

func buildBaseline(results []FileRunResult) GoldenBaseline {
	m := make(map[string]FileDigest, len(results))
	for _, r := range results {
		m[r.Digest.SHA256] = r.Digest
	}
	return GoldenBaseline{
		SchemaVersion: 1,
		GeneratedAt:   time.Now().UTC().Format(time.RFC3339),
		GoVersion:     runtime.Version(),
		FilesBySHA256: m,
	}
}

func writeJSONAtomic(path string, v any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return os.WriteFile(path, data, 0644)
}

func execute(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if len(args) > 0 {
		switch args[0] {
		case "verify":
			return executeVerify(ctx, args[1:], stdout, stderr)
		case "catalog":
			return executeCatalog(args[1:], stdout, stderr)
		case "intake":
			return executeIntake(ctx, args[1:], stdout, stderr)
		case "reconcile":
			return executeReconcile(args[1:], stdout, stderr)
		case "slice":
			return executeSlice(args[1:], stdout, stderr)
		}
	}
	return executeVerify(ctx, args, stdout, stderr)
}

func executeVerify(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	opts, err := parseFlags(args, stderr)
	if errors.Is(err, flag.ErrHelp) {
		return nil
	}
	if err != nil {
		return err
	}
	files, err := discoverCaptures(opts.input)
	if err != nil {
		return err
	}
	maxBytes := opts.maxFileBytes << 20

	var results []FileRunResult
	var allFlows []FlowLedgerEntry
	passedCount := 0

	for _, path := range files {
		st, err := os.Stat(path)
		if err != nil {
			return err
		}
		if st.Size() > maxBytes {
			return fmt.Errorf("%s (%d MiB) exceeds -max-file-mib=%d", path, st.Size()>>20, opts.maxFileBytes)
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		explicitKey := ""
		if len(files) == 1 {
			explicitKey = opts.tlsKeyLog
		}
		keyPath, keyOpt, err := resolveKeyLog(path, explicitKey)
		if err != nil {
			return err
		}
		var extraOpts []shark.CaptureOption
		if opts.ignoreEmbedded {
			extraOpts = append(extraOpts, pcaputil.WithIgnoreEmbeddedSecrets(true))
		}
		res, flows := verifyCapture(ctx, path, raw, keyPath, keyOpt, opts.parity, opts.strictWire, extraOpts...)
		if res.Parity.Passed && res.ReplayError == "" && res.Digest.CallbackPanics == 0 {
			passedCount++
		}
		results = append(results, res)
		allFlows = append(allFlows, flows...)
		fmt.Fprintf(stderr, "[ga-verify] %s | fmt=%s pkts=%d flows=%d decoded=%d parity=%v rate=%.1f Mbps alloc=%.0f B/pkt wire_warn=%d\n",
			res.Profile.Name, res.Profile.Format, res.Digest.CapturedPackets, res.Digest.TotalFlows,
			res.Digest.DecodedMessages, res.Parity.Passed, res.CapturedMbps, res.AllocBytesPerPkt, len(res.WireWarnings))
	}

	summary := SuiteSummary{
		GeneratedAt:   time.Now().UTC().Format(time.RFC3339),
		GoVersion:     runtime.Version(),
		TotalFiles:    len(results),
		PassedFiles:   passedCount,
		FailedFiles:   len(results) - passedCount,
		OverallPassed: passedCount == len(results),
		Results:       results,
	}

	currentGolden := buildBaseline(results)

	if opts.baseline != "" {
		if opts.updateBaseline {
			if !summary.OverallPassed {
				return errors.New("refusing to -update-baseline while verification has failing files")
			}
			if err := writeJSONAtomic(opts.baseline, currentGolden); err != nil {
				return err
			}
			fmt.Fprintf(stderr, "[ga-verify] updated golden baseline: %s\n", opts.baseline)
		} else if rawBase, err := os.ReadFile(opts.baseline); err == nil {
			var locked GoldenBaseline
			if err := json.Unmarshal(rawBase, &locked); err != nil {
				return fmt.Errorf("parse baseline %s: %w", opts.baseline, err)
			}
			bDiff := compareBaseline(opts.baseline, locked, results)
			summary.BaselineCheck = &bDiff
			if !bDiff.Passed {
				summary.OverallPassed = false
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		} else {
			return fmt.Errorf("baseline %s does not exist (pass -update-baseline to initialize it)", opts.baseline)
		}
	}

	if opts.outDir != "" {
		if err := os.MkdirAll(opts.outDir, 0755); err != nil {
			return err
		}
		if err := writeJSONAtomic(filepath.Join(opts.outDir, "summary_report.json"), summary); err != nil {
			return err
		}
		if err := writeJSONAtomic(filepath.Join(opts.outDir, "golden_digest.json"), currentGolden); err != nil {
			return err
		}
		flowsPath := filepath.Join(opts.outDir, "flows.jsonl")
		fOut, err := os.Create(flowsPath)
		if err != nil {
			return err
		}
		enc := json.NewEncoder(fOut)
		for _, fl := range allFlows {
			if err := enc.Encode(fl); err != nil {
				fOut.Close()
				return err
			}
		}
		if err := fOut.Close(); err != nil {
			return err
		}
	} else {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(summary); err != nil {
			return err
		}
	}

	if !summary.OverallPassed {
		return fmt.Errorf("ga-verify failed: passed=%d/%d (check summary_report.json for parity or baseline regressions)", summary.PassedFiles, summary.TotalFiles)
	}
	return nil
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := execute(ctx, os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(exitCodeOf(err))
	}
}
