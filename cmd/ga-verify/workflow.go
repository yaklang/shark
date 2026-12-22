package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed"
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
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
)

//go:embed public_sources.json
var embeddedPublicSources []byte

type exitCodeError struct {
	code int
	msg  string
}

func (e *exitCodeError) Error() string { return e.msg }

func exitCodeOf(err error) int {
	if err == nil {
		return 0
	}
	var ec *exitCodeError
	if errors.As(err, &ec) && ec.code != 0 {
		return ec.code
	}
	return 1
}

// Normalize protocol aliases between Shark and Zeek/Bro service names.
var protoAliases = map[string]string{
	"ssl":        "tls",
	"https":      "tls",
	"http_proxy": "http",
	"http2":      "http2",
	"quic":       "quic",
	"smb":        "smb2",
	"gssapi":     "kerberos",
	"krb5":       "kerberos",
	"krb":        "kerberos",
	"krb_tcp":    "kerberos",
	"dce_rpc":    "dcerpc",
	"epmap":      "dcerpc",
	"ntlm":       "ntlm",
	"cifs":       "smb1",
	"domain":     "dns",
}

func normalizeProto(name string) string {
	n := strings.ToLower(strings.TrimSpace(name))
	if n == "" || n == "-" {
		return ""
	}
	if mapped, ok := protoAliases[n]; ok {
		return mapped
	}
	return n
}

func canonicalFiveTuple(transport, srcIP string, srcPort int, dstIP string, dstPort int) string {
	t := strings.ToLower(strings.TrimSpace(transport))
	sIP := strings.Trim(strings.TrimSpace(srcIP), "[]")
	dIP := strings.Trim(strings.TrimSpace(dstIP), "[]")
	if ip := net.ParseIP(sIP); ip != nil {
		sIP = ip.String()
	}
	if ip := net.ParseIP(dIP); ip != nil {
		dIP = ip.String()
	}
	a := fmt.Sprintf("%s:%d", sIP, srcPort)
	b := fmt.Sprintf("%s:%d", dIP, dstPort)
	if a > b {
		a, b = b, a
	}
	return fmt.Sprintf("%s|%s|%s", t, a, b)
}

func sha256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// --- Subcommand: catalog ---

type catalogDocument struct {
	SchemaVersion int            `json:"schema_version"`
	PolicyNote    string         `json:"policy_note"`
	Batches       []catalogBatch `json:"batches"`
}

type catalogBatch struct {
	BatchID string          `json:"batch_id"`
	Phase   string          `json:"phase"`
	Goal    string          `json:"goal"`
	Sources []catalogSource `json:"sources"`
}

type catalogSource struct {
	ID                   string `json:"id"`
	Name                 string `json:"name"`
	URL                  string `json:"url"`
	ArchivePassword      string `json:"archive_password,omitempty"`
	PayloadScope         string `json:"payload_scope"`
	GroundTruth          string `json:"ground_truth"`
	RedistributionPolicy string `json:"redistribution_policy"`
}

func executeCatalog(args []string, stdout, stderr io.Writer) error {
	fset := flag.NewFlagSet("ga-verify catalog", flag.ContinueOnError)
	fset.SetOutput(stderr)
	var catalogPath, batchFilter string
	fset.StringVar(&catalogPath, "catalog", "", "Optional external path to public_sources.json (defaults to embedded catalog)")
	fset.StringVar(&batchFilter, "batch", "", "Filter by batch_id")
	if err := fset.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fset.NArg() != 0 {
		return fmt.Errorf("unexpected positional arguments: %v", fset.Args())
	}

	raw := embeddedPublicSources
	if catalogPath != "" {
		var err error
		raw, err = os.ReadFile(catalogPath)
		if err != nil {
			return fmt.Errorf("read catalog %s: %w", catalogPath, err)
		}
	}
	var doc catalogDocument
	if err := json.Unmarshal(raw, &doc); err != nil {
		return fmt.Errorf("parse catalog JSON: %w", err)
	}
	for _, b := range doc.Batches {
		if batchFilter != "" && b.BatchID != batchFilter {
			continue
		}
		fmt.Fprintf(stdout, "[%s] (%s) - %s\n", b.BatchID, b.Phase, b.Goal)
		for _, src := range b.Sources {
			fmt.Fprintf(stdout, "  - %s: %s\n", src.ID, src.Name)
			fmt.Fprintf(stdout, "    URL: %s | Scope: %s | Policy: %s\n", src.URL, src.PayloadScope, src.RedistributionPolicy)
			fmt.Fprintf(stdout, "    Ground Truth: %s\n", src.GroundTruth)
		}
	}
	return nil
}

// --- Subcommand: intake ---

type StagingCaptureEntry struct {
	RelativePath         string  `json:"relative_path"`
	SizeBytes            int64   `json:"size_bytes"`
	SHA256               string  `json:"sha256"`
	SourceTag            string  `json:"source_tag"`
	CompanionKeylog      *string `json:"companion_keylog"`
	CompanionZeekConnLog *string `json:"companion_zeek_conn_log"`
}

type StagingManifest struct {
	SchemaVersion int                   `json:"schema_version"`
	StagingRoot   string                `json:"staging_root"`
	TotalCaptures int                   `json:"total_captures"`
	Captures      []StagingCaptureEntry `json:"captures"`
}

func resolveRealPath(p string) (string, error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	if real, err := filepath.EvalSymlinks(abs); err == nil {
		return real, nil
	}
	return abs, nil
}

func isGitTrackedOrUnignored(ctx context.Context, targetDir, repoRoot string) bool {
	resolvedTarget, err := resolveRealPath(targetDir)
	if err != nil {
		return false
	}
	resolvedRepo, err := resolveRealPath(repoRoot)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(resolvedRepo, resolvedTarget)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return false
	}
	cmd := exec.CommandContext(ctx, "git", "-C", resolvedRepo, "check-ignore", "-q", resolvedTarget)
	return cmd.Run() != nil
}

func executeIntake(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fset := flag.NewFlagSet("ga-verify intake", flag.ContinueOnError)
	fset.SetOutput(stderr)
	var stagingDir, sourceTag, repoRoot, outputPath string
	fset.StringVar(&stagingDir, "staging-dir", "", "Untracked local staging directory containing PCAPs (required)")
	fset.StringVar(&sourceTag, "source-tag", "", "Dataset identifier tag (e.g. unit42-objects, 4sics)")
	fset.StringVar(&repoRoot, "repo-root", "", "Shark repository root to verify Git isolation (defaults to cwd)")
	fset.StringVar(&outputPath, "output", "", "Output manifest JSON path (defaults to <staging-dir>/staging_manifest.json)")
	if err := fset.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fset.NArg() != 0 {
		return fmt.Errorf("unexpected positional arguments: %v", fset.Args())
	}
	if stagingDir == "" {
		return errors.New("-staging-dir is required")
	}
	st, err := os.Stat(stagingDir)
	if err != nil || !st.IsDir() {
		return fmt.Errorf("error: staging directory does not exist: %s", stagingDir)
	}
	if repoRoot == "" {
		repoRoot, err = os.Getwd()
		if err != nil {
			return err
		}
	}
	if isGitTrackedOrUnignored(ctx, stagingDir, repoRoot) {
		return &exitCodeError{
			code: 2,
			msg: fmt.Sprintf(
				"error: staging directory %s is inside Git worktree and NOT ignored by .gitignore. Move staging outside the repo or add it to .gitignore before intake.",
				stagingDir,
			),
		}
	}

	var capturePaths []string
	err = filepath.WalkDir(stagingDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if !d.IsDir() && isCaptureExt(path) {
			capturePaths = append(capturePaths, path)
		}
		return nil
	})
	if err != nil {
		return err
	}
	sort.Strings(capturePaths)

	tag := sourceTag
	if tag == "" {
		tag = "public-unspecified"
	}

	entries := make([]StagingCaptureEntry, 0, len(capturePaths))
	for _, p := range capturePaths {
		info, err := os.Stat(p)
		if err != nil {
			return err
		}
		sum, err := sha256File(p)
		if err != nil {
			return err
		}
		relCapture, err := filepath.Rel(stagingDir, p)
		if err != nil {
			return err
		}
		ext := filepath.Ext(p)
		stem := strings.TrimSuffix(p, ext)
		var keylog *string
		for _, cand := range []string{stem + ".keys", stem + ".keylog", p + ".keys"} {
			if cst, err := os.Stat(cand); err == nil && !cst.IsDir() {
				if rel, err := filepath.Rel(stagingDir, cand); err == nil {
					s := filepath.ToSlash(rel)
					keylog = &s
					break
				}
			}
		}
		parent := filepath.Dir(p)
		var zeekConn *string
		for _, cand := range []string{
			filepath.Join(parent, "conn.log"),
			filepath.Join(parent, "bro", "conn.log"),
			filepath.Join(parent, "zeek", "conn.log"),
		} {
			if cst, err := os.Stat(cand); err == nil && !cst.IsDir() {
				if rel, err := filepath.Rel(stagingDir, cand); err == nil {
					s := filepath.ToSlash(rel)
					zeekConn = &s
					break
				}
			}
		}
		entries = append(entries, StagingCaptureEntry{
			RelativePath:         filepath.ToSlash(relCapture),
			SizeBytes:            info.Size(),
			SHA256:               sum,
			SourceTag:            tag,
			CompanionKeylog:      keylog,
			CompanionZeekConnLog: zeekConn,
		})
	}

	resolvedStaging, err := resolveRealPath(stagingDir)
	if err != nil {
		resolvedStaging = stagingDir
	}
	manifest := StagingManifest{
		SchemaVersion: 1,
		StagingRoot:   resolvedStaging,
		TotalCaptures: len(entries),
		Captures:      entries,
	}
	if outputPath == "" {
		outputPath = filepath.Join(stagingDir, "staging_manifest.json")
	}
	if err := writeJSONAtomic(outputPath, manifest); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "[intake] indexed %d capture(s) -> %s\n", len(entries), outputPath)
	return nil
}

// --- Subcommand: reconcile ---

type ZeekConnRow struct {
	UID         string   `json:"uid"`
	CommunityID string   `json:"community_id"`
	Transport   string   `json:"transport"`
	SrcIP       string   `json:"src_ip"`
	SrcPort     int      `json:"src_port"`
	DstIP       string   `json:"dst_ip"`
	DstPort     int      `json:"dst_port"`
	FiveTuple   string   `json:"five_tuple"`
	Services    []string `json:"services"`
	ConnState   string   `json:"conn_state"`
	OrigPkts    int      `json:"orig_pkts"`
	RespPkts    int      `json:"resp_pkts"`
}

type TriageTicket struct {
	Category         string   `json:"category"`
	Severity         string   `json:"severity"`
	MatchMode        string   `json:"match_mode,omitempty"`
	ZeekUID          string   `json:"zeek_uid"`
	CommunityID      string   `json:"community_id"`
	FiveTuple        string   `json:"five_tuple"`
	ZeekServices     []string `json:"zeek_services"`
	SharkProtocols   []string `json:"shark_protocols"`
	SharkDiagnostics []string `json:"shark_diagnostics,omitempty"`
	Hint             string   `json:"hint"`
}

type ReconcileReport struct {
	TotalSharkFlows      int            `json:"total_shark_flows"`
	TotalZeekFlows       int            `json:"total_zeek_flows"`
	MatchedFlows         int            `json:"matched_flows"`
	ProtocolAlignedFlows int            `json:"protocol_aligned_flows"`
	TicketCount          int            `json:"ticket_count"`
	Tickets              []TriageTicket `json:"tickets"`
}

func decodeZeekSeparator(token string) string {
	token = strings.TrimSpace(token)
	var out bytes.Buffer
	for i := 0; i < len(token); i++ {
		if token[i] == '\\' && i+3 < len(token) && token[i+1] == 'x' {
			if b, err := strconv.ParseUint(token[i+2:i+4], 16, 8); err == nil {
				out.WriteByte(byte(b))
				i += 3
				continue
			}
		} else if token[i] == '\\' && i+1 < len(token) {
			switch token[i+1] {
			case 't':
				out.WriteByte('\t')
				i++
				continue
			case 'n':
				out.WriteByte('\n')
				i++
				continue
			}
		}
		out.WriteByte(token[i])
	}
	if out.Len() == 0 {
		return "\t"
	}
	return out.String()
}

func anyString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			s := strings.TrimSpace(fmt.Sprint(v))
			if s != "" && s != "<nil>" {
				return s
			}
		}
	}
	if nested, ok := m["id"].(map[string]any); ok {
		for _, k := range keys {
			short := strings.TrimPrefix(k, "id.")
			if v, ok := nested[short]; ok && v != nil {
				return strings.TrimSpace(fmt.Sprint(v))
			}
		}
	}
	return ""
}

func anyInt(m map[string]any, keys ...string) int {
	checkVal := func(v any) (int, bool) {
		switch x := v.(type) {
		case float64:
			return int(x), true
		case int:
			return x, true
		case int64:
			return int(x), true
		case json.Number:
			n, err := x.Int64()
			return int(n), err == nil
		case string:
			x = strings.TrimSpace(x)
			if x == "" || x == "-" || x == "(empty)" {
				return 0, true
			}
			n, err := strconv.Atoi(x)
			return n, err == nil
		}
		return 0, false
	}
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			if n, ok := checkVal(v); ok {
				return n
			}
		}
	}
	if nested, ok := m["id"].(map[string]any); ok {
		for _, k := range keys {
			short := strings.TrimPrefix(k, "id.")
			if v, ok := nested[short]; ok && v != nil {
				if n, ok := checkVal(v); ok {
					return n
				}
			}
		}
	}
	return 0
}

func normalizeZeekRecord(rec map[string]any) ZeekConnRow {
	proto := strings.ToLower(anyString(rec, "proto"))
	srcIP := anyString(rec, "id.orig_h", "orig_h")
	srcPort := anyInt(rec, "id.orig_p", "orig_p")
	dstIP := anyString(rec, "id.resp_h", "resp_h")
	dstPort := anyInt(rec, "id.resp_p", "resp_p")
	rawService := anyString(rec, "service")
	var services []string
	for _, s := range strings.Split(rawService, ",") {
		if np := normalizeProto(s); np != "" {
			services = append(services, np)
		}
	}
	cid := anyString(rec, "community_id")
	if cid == "-" {
		cid = ""
	}
	return ZeekConnRow{
		UID:         anyString(rec, "uid"),
		CommunityID: cid,
		Transport:   proto,
		SrcIP:       srcIP,
		SrcPort:     srcPort,
		DstIP:       dstIP,
		DstPort:     dstPort,
		FiveTuple:   canonicalFiveTuple(proto, srcIP, srcPort, dstIP, dstPort),
		Services:    services,
		ConnState:   anyString(rec, "conn_state"),
		OrigPkts:    anyInt(rec, "orig_pkts"),
		RespPkts:    anyInt(rec, "resp_pkts"),
	}
}

func parseZeekConnLog(path string) ([]ZeekConnRow, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var rows []ZeekConnRow
	var fields []string
	sep := "\t"

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 8<<20)
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r\n")
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "{") {
			dec := json.NewDecoder(strings.NewReader(line))
			dec.UseNumber()
			var obj map[string]any
			if err := dec.Decode(&obj); err != nil {
				return nil, fmt.Errorf("parse Zeek JSON line: %w", err)
			}
			rows = append(rows, normalizeZeekRecord(obj))
			continue
		}
		if strings.HasPrefix(line, "#separator ") {
			sep = decodeZeekSeparator(strings.TrimPrefix(line, "#separator "))
			continue
		}
		if strings.HasPrefix(line, "#fields") {
			parts := strings.Split(line, sep)
			if len(parts) > 1 {
				fields = parts[1:]
			}
			continue
		}
		if strings.HasPrefix(line, "#") || len(fields) == 0 {
			continue
		}
		parts := strings.Split(line, sep)
		if len(parts) < len(fields) {
			continue
		}
		rec := make(map[string]any, len(fields))
		for i, k := range fields {
			rec[k] = parts[i]
		}
		rows = append(rows, normalizeZeekRecord(rec))
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return rows, nil
}

type sharkFlowWithTuple struct {
	FlowLedgerEntry
	FiveTuple string
}

func loadSharkFlows(path, captureFilter string) ([]sharkFlowWithTuple, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var out []sharkFlowWithTuple
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 8<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var entry FlowLedgerEntry
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			return nil, fmt.Errorf("parse flows.jsonl line: %w", err)
		}
		if captureFilter != "" && entry.CaptureName != captureFilter {
			continue
		}
		out = append(out, sharkFlowWithTuple{
			FlowLedgerEntry: entry,
			FiveTuple:       canonicalFiveTuple(entry.Transport, entry.SrcIP, int(entry.SrcPort), entry.DstIP, int(entry.DstPort)),
		})
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func uniqueSorted(items []string) []string {
	if len(items) == 0 {
		return []string{}
	}
	cp := slices.Clone(items)
	slices.Sort(cp)
	return slices.Compact(cp)
}

func hasIntersection(a, b []string) bool {
	for _, x := range a {
		if slices.Contains(b, x) {
			return true
		}
	}
	return false
}

func reconcileFlows(sharkFlows []sharkFlowWithTuple, zeekRows []ZeekConnRow) ReconcileReport {
	byCID := make(map[string][]sharkFlowWithTuple)
	byTuple := make(map[string][]sharkFlowWithTuple)
	for _, sf := range sharkFlows {
		if sf.CommunityID != "" {
			byCID[sf.CommunityID] = append(byCID[sf.CommunityID], sf)
		}
		byTuple[sf.FiveTuple] = append(byTuple[sf.FiveTuple], sf)
	}

	tickets := make([]TriageTicket, 0)
	matchedCount := 0
	exactProtoMatches := 0

	for _, zr := range zeekRows {
		var candidates []sharkFlowWithTuple
		matchMode := "community_id"
		if zr.CommunityID != "" && len(byCID[zr.CommunityID]) > 0 {
			candidates = byCID[zr.CommunityID]
		} else if len(byTuple[zr.FiveTuple]) > 0 {
			candidates = byTuple[zr.FiveTuple]
			matchMode = "five_tuple_fallback"
		}

		if len(candidates) == 0 {
			if len(zr.Services) > 0 {
				tickets = append(tickets, TriageTicket{
					Category:       "MISSING_FLOW_IN_SHARK",
					Severity:       "P0",
					ZeekUID:        zr.UID,
					CommunityID:    zr.CommunityID,
					FiveTuple:      zr.FiveTuple,
					ZeekServices:   zr.Services,
					SharkProtocols: []string{},
					Hint:           "Zeek logged an application flow that Shark did not emit in flows.jsonl (check link/tunnel decapsulation).",
				})
			}
			continue
		}

		matchedCount++
		var rawSharkProtos []string
		var diagKinds []string
		for _, sf := range candidates {
			if app := normalizeProto(sf.ApplicationProtocol); app != "" {
				rawSharkProtos = append(rawSharkProtos, app)
			}
			for kp := range sf.DecodedEvents {
				if np := normalizeProto(kp); np != "" {
					rawSharkProtos = append(rawSharkProtos, np)
				}
			}
			for dk := range sf.DiagnosticEvents {
				diagKinds = append(diagKinds, dk)
			}
		}
		sharkProtos := uniqueSorted(rawSharkProtos)
		zeekSet := uniqueSorted(zr.Services)
		sortedDiags := uniqueSorted(diagKinds)

		if len(zeekSet) == 0 && len(sharkProtos) == 0 {
			exactProtoMatches++
			continue
		}
		if len(zeekSet) > 0 && len(sharkProtos) == 0 {
			sev := "P1"
			if len(sortedDiags) > 0 {
				sev = "P0"
			}
			cid := zr.CommunityID
			if cid == "" {
				cid = candidates[0].CommunityID
			}
			tickets = append(tickets, TriageTicket{
				Category:         "ADMISSION_DRIFT_MISSED_BY_SHARK",
				Severity:         sev,
				MatchMode:        matchMode,
				ZeekUID:          zr.UID,
				CommunityID:      cid,
				FiveTuple:        zr.FiveTuple,
				ZeekServices:     zeekSet,
				SharkProtocols:   []string{},
				SharkDiagnostics: sortedDiags,
				Hint:             "Zeek identified application service(s) where Shark decoded 0 messages. Slice this 5-tuple to inspect midstream/framing/admission rules.",
			})
		} else if len(zeekSet) > 0 && !hasIntersection(zeekSet, sharkProtos) {
			if len(zeekSet) == 1 && zeekSet[0] == "tls" && (slices.Contains(sharkProtos, "http") || slices.Contains(sharkProtos, "http2")) {
				exactProtoMatches++
				continue
			}
			cid := zr.CommunityID
			if cid == "" {
				cid = candidates[0].CommunityID
			}
			tickets = append(tickets, TriageTicket{
				Category:         "PROTOCOL_CLASSIFICATION_CONFLICT",
				Severity:         "P1",
				MatchMode:        matchMode,
				ZeekUID:          zr.UID,
				CommunityID:      cid,
				FiveTuple:        zr.FiveTuple,
				ZeekServices:     zeekSet,
				SharkProtocols:   sharkProtos,
				SharkDiagnostics: sortedDiags,
				Hint:             "Shark and Zeek disagreed on application protocol identity on the same flow.",
			})
		} else {
			exactProtoMatches++
		}
	}

	return ReconcileReport{
		TotalSharkFlows:      len(sharkFlows),
		TotalZeekFlows:       len(zeekRows),
		MatchedFlows:         matchedCount,
		ProtocolAlignedFlows: exactProtoMatches,
		TicketCount:          len(tickets),
		Tickets:              tickets,
	}
}

func executeReconcile(args []string, stdout, stderr io.Writer) error {
	fset := flag.NewFlagSet("ga-verify reconcile", flag.ContinueOnError)
	fset.SetOutput(stderr)
	var sharkFlowsPath, zeekConnPath, captureName, outputPath string
	fset.StringVar(&sharkFlowsPath, "shark-flows", "", "Path to flows.jsonl emitted by ga-verify (required)")
	fset.StringVar(&zeekConnPath, "zeek-conn", "", "Path to Zeek/Bro conn.log in TSV or JSONL format (required)")
	fset.StringVar(&captureName, "capture-name", "", "Optional capture filename filter inside flows.jsonl")
	fset.StringVar(&outputPath, "output", "", "Output triage JSON path (writes to stdout if empty)")
	if err := fset.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fset.NArg() != 0 {
		return fmt.Errorf("unexpected positional arguments: %v", fset.Args())
	}
	if sharkFlowsPath == "" || zeekConnPath == "" {
		return errors.New("-shark-flows and -zeek-conn are required")
	}

	sharkFlows, err := loadSharkFlows(sharkFlowsPath, captureName)
	if err != nil {
		return err
	}
	zeekRows, err := parseZeekConnLog(zeekConnPath)
	if err != nil {
		return err
	}
	report := reconcileFlows(sharkFlows, zeekRows)
	if outputPath != "" {
		if err := writeJSONAtomic(outputPath, report); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "[reconcile] matched=%d/%d aligned=%d tickets=%d -> %s\n",
			report.MatchedFlows, report.TotalZeekFlows, report.ProtocolAlignedFlows, report.TicketCount, outputPath)
		return nil
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(report)
}

// --- Subcommand: slice (Pure-Go Classic PCAP Slicer & IPv4 Anonymizer) ---

func parseFrameSpec(spec string) (map[int]bool, error) {
	selected := make(map[int]bool)
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if loStr, hiStr, ok := strings.Cut(part, "-"); ok {
			lo, err1 := strconv.Atoi(strings.TrimSpace(loStr))
			hi, err2 := strconv.Atoi(strings.TrimSpace(hiStr))
			if err1 != nil || err2 != nil || lo <= 0 || hi < lo {
				return nil, fmt.Errorf("invalid frame range: %s", part)
			}
			for i := lo; i <= hi; i++ {
				selected[i] = true
			}
		} else {
			idx, err := strconv.Atoi(part)
			if err != nil || idx <= 0 {
				return nil, fmt.Errorf("frame numbers are 1-based: %s", part)
			}
			selected[idx] = true
		}
	}
	return selected, nil
}

func onesComplementChecksum(data []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(data); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(data[i : i+2]))
	}
	if len(data)%2 == 1 {
		sum += uint32(data[len(data)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func anonIPv4(rawIP [4]byte, anonMap map[[4]byte][4]byte) [4]byte {
	if mapped, ok := anonMap[rawIP]; ok {
		return mapped
	}
	idx := len(anonMap) + 1
	mapped := [4]byte{10, byte((idx >> 16) & 0xff), byte((idx >> 8) & 0xff), byte(idx & 0xff)}
	anonMap[rawIP] = mapped
	return mapped
}

func extractEthernetTupleAndAnonymize(frame []byte, linkType uint32, anonMap map[[4]byte][4]byte) (string, []byte, bool) {
	offset := 0
	var etherType uint16

	switch linkType {
	case 1: // LINKTYPE_ETHERNET
		if len(frame) < 14 {
			return "", frame, false
		}
		etherType = binary.BigEndian.Uint16(frame[12:14])
		offset = 14
		for (etherType == 0x8100 || etherType == 0x88a8) && len(frame) >= offset+4 {
			etherType = binary.BigEndian.Uint16(frame[offset+2 : offset+4])
			offset += 4
		}
	case 101: // LINKTYPE_RAW
		if len(frame) == 0 {
			return "", frame, false
		}
		switch frame[0] >> 4 {
		case 4:
			etherType = 0x0800
		case 6:
			etherType = 0x86dd
		default:
			return "", frame, false
		}
	default:
		return "", frame, false
	}

	if etherType == 0x0800 && len(frame) >= offset+20 {
		ihl := int(frame[offset]&0x0f) * 4
		if ihl < 20 || len(frame) < offset+ihl {
			return "", frame, false
		}
		protoNum := frame[offset+9]
		var srcRaw, dstRaw [4]byte
		copy(srcRaw[:], frame[offset+12:offset+16])
		copy(dstRaw[:], frame[offset+16:offset+20])
		srcIP := net.IP(srcRaw[:]).String()
		dstIP := net.IP(dstRaw[:]).String()

		l4Off := offset + ihl
		transport := strconv.Itoa(int(protoNum))
		if protoNum == 6 {
			transport = "tcp"
		} else if protoNum == 17 {
			transport = "udp"
		}
		srcPort, dstPort := 0, 0
		if (protoNum == 6 || protoNum == 17) && len(frame) >= l4Off+4 {
			srcPort = int(binary.BigEndian.Uint16(frame[l4Off : l4Off+2]))
			dstPort = int(binary.BigEndian.Uint16(frame[l4Off+2 : l4Off+4]))
		}
		tup := canonicalFiveTuple(transport, srcIP, srcPort, dstIP, dstPort)

		if anonMap == nil {
			return tup, frame, true
		}

		buf := bytes.Clone(frame)
		newSrc := anonIPv4(srcRaw, anonMap)
		newDst := anonIPv4(dstRaw, anonMap)
		copy(buf[offset+12:offset+16], newSrc[:])
		copy(buf[offset+16:offset+20], newDst[:])
		buf[offset+10], buf[offset+11] = 0, 0
		ipChk := onesComplementChecksum(buf[offset : offset+ihl])
		binary.BigEndian.PutUint16(buf[offset+10:offset+12], ipChk)

		if protoNum == 17 && len(buf) >= l4Off+8 {
			// IPv4 UDP checksum 0x0000 denotes omitted/valid per RFC 768.
			buf[l4Off+6], buf[l4Off+7] = 0, 0
		} else if protoNum == 6 && len(buf) >= l4Off+18 {
			tcpSeg := bytes.Clone(buf[l4Off:])
			tcpSeg[16], tcpSeg[17] = 0, 0
			pseudo := make([]byte, 12+len(tcpSeg))
			copy(pseudo[0:4], newSrc[:])
			copy(pseudo[4:8], newDst[:])
			pseudo[8] = 0
			pseudo[9] = 6
			binary.BigEndian.PutUint16(pseudo[10:12], uint16(len(tcpSeg)))
			copy(pseudo[12:], tcpSeg)
			tChk := onesComplementChecksum(pseudo)
			binary.BigEndian.PutUint16(buf[l4Off+16:l4Off+18], tChk)
		}
		return tup, buf, true
	}

	if etherType == 0x86dd && len(frame) >= offset+40 {
		nxt := frame[offset+6]
		srcIP := net.IP(frame[offset+8 : offset+24]).String()
		dstIP := net.IP(frame[offset+24 : offset+40]).String()
		l4Off := offset + 40
		transport := strconv.Itoa(int(nxt))
		if nxt == 6 {
			transport = "tcp"
		} else if nxt == 17 {
			transport = "udp"
		}
		srcPort, dstPort := 0, 0
		if (nxt == 6 || nxt == 17) && len(frame) >= l4Off+4 {
			srcPort = int(binary.BigEndian.Uint16(frame[l4Off : l4Off+2]))
			dstPort = int(binary.BigEndian.Uint16(frame[l4Off+2 : l4Off+4]))
		}
		return canonicalFiveTuple(transport, srcIP, srcPort, dstIP, dstPort), frame, true
	}

	return "", frame, false
}

func sliceClassicPCAP(srcPath, dstPath string, frameSet map[int]bool, targetTuple string, anonymizeIPv4 bool) (int, error) {
	raw, err := os.ReadFile(srcPath)
	if err != nil {
		return 0, err
	}
	if len(raw) < 24 {
		return 0, errors.New("input file smaller than 24-byte PCAP global header")
	}

	var bo binary.ByteOrder
	switch {
	case bytes.Equal(raw[:4], []byte{0xd4, 0xc3, 0xb2, 0xa1}) || bytes.Equal(raw[:4], []byte{0x4d, 0x3c, 0xb2, 0xa1}):
		bo = binary.LittleEndian
	case bytes.Equal(raw[:4], []byte{0xa1, 0xb2, 0xc3, 0xd4}) || bytes.Equal(raw[:4], []byte{0xa1, 0xb2, 0x3c, 0x4d}):
		bo = binary.BigEndian
	default:
		return 0, errors.New("slicer handles classic PCAP; for PCAPNG convert first with `editcap -F pcap in.pcapng tmp.pcap`")
	}

	linkType := bo.Uint32(raw[20:24])
	var out bytes.Buffer
	out.Write(raw[:24])

	pos := 24
	frameNo := 0
	kept := 0
	var anonMap map[[4]byte][4]byte
	if anonymizeIPv4 {
		anonMap = make(map[[4]byte][4]byte)
	}

	var recHdr [16]byte
	for pos+16 <= len(raw) {
		tsSec := bo.Uint32(raw[pos : pos+4])
		tsSub := bo.Uint32(raw[pos+4 : pos+8])
		inclLen := int(bo.Uint32(raw[pos+8 : pos+12]))
		origLen := bo.Uint32(raw[pos+12 : pos+16])
		pos += 16
		if inclLen < 0 || pos+inclLen > len(raw) {
			break
		}
		pkt := raw[pos : pos+inclLen]
		pos += inclLen
		frameNo++

		if frameSet != nil && !frameSet[frameNo] {
			continue
		}
		if targetTuple != "" {
			tup, _, ok := extractEthernetTupleAndAnonymize(pkt, linkType, nil)
			if !ok || tup != targetTuple {
				continue
			}
		}

		newPkt := pkt
		if anonMap != nil {
			_, newPkt, _ = extractEthernetTupleAndAnonymize(pkt, linkType, anonMap)
		}
		bo.PutUint32(recHdr[0:4], tsSec)
		bo.PutUint32(recHdr[4:8], tsSub)
		bo.PutUint32(recHdr[8:12], uint32(len(newPkt)))
		bo.PutUint32(recHdr[12:16], origLen)
		out.Write(recHdr[:])
		out.Write(newPkt)
		kept++
	}

	if kept == 0 {
		return 0, errors.New("0 packets matched slice filter")
	}
	if err := os.MkdirAll(filepath.Dir(dstPath), 0755); err != nil {
		return 0, err
	}
	if err := os.WriteFile(dstPath, out.Bytes(), 0644); err != nil {
		return 0, err
	}
	return kept, nil
}

func splitEndpointHostPort(ep string) (string, int, error) {
	ep = strings.TrimSpace(ep)
	if host, portStr, err := net.SplitHostPort(ep); err == nil {
		p, err := strconv.Atoi(portStr)
		if err != nil {
			return "", 0, err
		}
		return strings.Trim(host, "[]"), p, nil
	}
	return strings.Trim(ep, "[]"), 0, nil
}

func executeSlice(args []string, stdout, stderr io.Writer) error {
	fset := flag.NewFlagSet("ga-verify slice", flag.ContinueOnError)
	fset.SetOutput(stderr)
	var inputPath, outputPath, framesSpec, fiveTuple, transport, endpoint, peer string
	var anonymizeIPv4 bool
	fset.StringVar(&inputPath, "input", "", "Input classic .pcap file (required)")
	fset.StringVar(&outputPath, "output", "", "Output minimal .pcap file (required)")
	fset.StringVar(&framesSpec, "frames", "", "1-based frame list/ranges, e.g. 1-6,12,15-18")
	fset.StringVar(&fiveTuple, "five-tuple", "", "Canonical tuple e.g. tcp|10.0.0.1:445|10.0.0.5:49152")
	fset.StringVar(&transport, "transport", "tcp", "Transport for -endpoint/-peer (tcp or udp)")
	fset.StringVar(&endpoint, "endpoint", "", "First IP:port, e.g. 10.0.0.5:49152")
	fset.StringVar(&peer, "peer", "", "Second IP:port, e.g. 10.0.0.1:445")
	fset.BoolVar(&anonymizeIPv4, "anonymize-ipv4", false, "Deterministically rewrite IPv4 addresses to 10.x.y.z and recompute checksums")
	if err := fset.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fset.NArg() != 0 {
		return fmt.Errorf("unexpected positional arguments: %v", fset.Args())
	}
	if inputPath == "" || outputPath == "" {
		return errors.New("-input and -output are required")
	}

	var frameSet map[int]bool
	if strings.TrimSpace(framesSpec) != "" {
		var err error
		frameSet, err = parseFrameSpec(framesSpec)
		if err != nil {
			return err
		}
	}

	targetTuple := strings.TrimSpace(fiveTuple)
	if targetTuple == "" && endpoint != "" && peer != "" {
		ipA, portA, err := splitEndpointHostPort(endpoint)
		if err != nil {
			return fmt.Errorf("invalid -endpoint %q: %w", endpoint, err)
		}
		ipB, portB, err := splitEndpointHostPort(peer)
		if err != nil {
			return fmt.Errorf("invalid -peer %q: %w", peer, err)
		}
		targetTuple = canonicalFiveTuple(transport, ipA, portA, ipB, portB)
	}

	if frameSet == nil && targetTuple == "" {
		return errors.New("specify -frames and/or (-five-tuple or -endpoint + -peer)")
	}

	kept, err := sliceClassicPCAP(inputPath, outputPath, frameSet, targetTuple, anonymizeIPv4)
	if err != nil {
		return err
	}
	sum, err := sha256File(outputPath)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "[slice] extracted %d packet(s) -> %s (sha256=%s...)\n", kept, outputPath, sum[:16])
	return nil
}
