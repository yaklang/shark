# AGENTS.md — yaklang/shark AI Coding Agent Guide

This repository (`github.com/yaklang/shark`) is a standalone, pure-Go network protocol parser, passive TCP/UDP session analyzer, and CLI/TUI suite (`shark`, `pcap-inspect`, `pcap-load`, `ga-verify`). Every coding agent (Antigravity, Claude Code, Cursor, Codex, etc.) working in this repository MUST follow the architectural invariants, safety boundaries, and verification gates below.

## 1. Non-Negotiable Repository Red Lines

1. **Standalone Module Independence**: `shark` MUST build and test independently of `github.com/yaklang/yaklang`. Never add `github.com/yaklang/yaklang` (directly or transitively) to `go.mod`.
2. **100% Pure-Go Repository**: All verification tools, test helpers, generators, and regression fixtures committed to this repository MUST be written in Go (`go 1.22.12`, `CGO_ENABLED=1` with `libpcap` for live-capture packages). Never commit Python, Bash, or Node wrapper scripts into the repository.
3. **Embedded Rules Synchronization (`rules.tar.zst`)**: Whenever you edit any YAML rule under `bin-parser/rules/**/*.yaml`, you MUST immediately run:

   ```sh
   go generate ./bin-parser/rules
   git diff --exit-code -- bin-parser/rules/rules.tar.zst
   ```

   Never hand-edit `rules.tar.zst` without updating the source YAML, and never commit YAML rule edits with a stale archive.
4. **External Capture & Malware Isolation**:
   - Never commit third-party or multi-megabyte public PCAP/PCAPNG datasets into Git or `bin-parser/testdata/corpus-batches/`. Stage external datasets outside the repo in `../shark-ga-staging/<batch_id>/` and outputs in `../shark-ga-runs/<run_id>/`.
   - Never modify existing locked `.zip` archives under `bin-parser/testdata/corpus-batches/` in place. Prefer deterministic pure-Go byte-constructed unit tests (`*_test.go`) for bug regressions.
   - Never execute payloads exported from captures or make outbound network requests to domains/IPs observed in traffic captures.
5. **Owned vs. Borrowed Memory Lifetime**:
   - `shark.Scan` (`pcaputil.ProtocolView`) borrows scratch buffers scoped strictly to the visitor callback; slices must never escape.
   - `shark.Analyze` (`pcaputil.ProtocolEvent`) and `event.GetFields()` / `event.Session` maps MUST clone variable byte slices (`bytes.Clone`, `strings.Clone`) so decoded fields survive after caller input buffers are wiped or reused.
   - Context-derived fields (e.g., `Effective Session ID`, `Request File ID`, `File Context`) MUST NEVER fabricate wire byte spans inside `"Wire Field Ranges"`.

## 2. Four-Layer Architecture & Code Ownership

Route every bug fix to its true architectural layer. Never paper over L2–L4 framing bugs inside L7 parsers, and never mask L7 parser bugs inside CLI presentation code.

| Layer | Directory / Key Files | Responsibility & Change Contract |
| :--- | :--- | :--- |
| Public SDK | `shark.go`, `core_protocol_contract_test.go` | Top-level `Analyze`, `Scan`, `NewSession`, `ParseStructured`, `ParseBinary` APIs and pinned downstream field contracts. |
| L2–L4 Capture & TCP Reassembly | `pcaputil/capture_*.go`, `pcaputil/reassembly*.go`, `pcaputil/trafficpool.go`, `pcaputil/protocol_network.go` | Link/tunnel decapsulation, IPv4/IPv6 fragment handling, TCP stream reassembly, and multi-worker flow sharding (`Workers=1..64`). Note: `WithTCPReassemblyOptions(...)` replaces `c.reassemblyOptions`; always populate `Workers` inside `TCPReassemblyOptions` or apply `WithTCPReassemblyWorkers` after it. |
| L7 Stateful Session & Native Codecs | `pcaputil/bin_parser*.go`, `pcaputil/protocol_*.go` | Content-based protocol admission probes (`ProbeAccept` / `ProbeNeedMore` / `ProbeReject`), stream framing, stateful request/response correlation, bounded memory reservation (`reserveSession`), and file assembly. Ports alone are not proof of protocol identity unless explicitly scoped by admission guards. |
| Declarative Binary Rules & Stream VM | `bin-parser/rules/**/*.yaml`, `bin-parser/parser/**` | Stateless single-message binary grammar (`ParseBinary`, `ParseStructured`) and shared `stream_parser` helpers. Keep stateless rule acceptance aligned with `pcaputil` native codecs where parity tests assert both. |
| CLI, TUI & Object Export | `sharkcli/`, `cmd/shark/`, `cmd/pcap-inspect/`, `cmd/ga-verify/` | Display filtering (`-Y`), `--stats` fast path, TUI projections, HTTP/SMB/SMTP/FTP object export, and the 4-way GA verification suite. |

## 3. Dual-Agent Triage-to-PR Workflow

When executing a **Repair Specification Sheet (修复规格单)** produced by cloud traffic triage:

1. **Inspect Live Code First**: Read the target files and surrounding contract tests before editing. Verify whether a change in `pcaputil/bin_parser_*.go` has a twin stateless grammar in `bin-parser/rules/**/*.yaml` or a presentation consumer in `sharkcli/`.
2. **Write the Pure-Go Reproduction Test First (TDD)**: Add the byte-exact deterministic Go unit test from the specification sheet (no external `.pcap` dependency required for unit tests) and confirm it reproduces the failure before applying the fix.
3. **Preserve 4-Way Internal Parity**: Every fix must keep all four execution paths identical:
   - Path 1: Eager `shark.Analyze` (`workers=1`)
   - Path 2: Deferred `shark.Analyze` (`WithProtocolDeferred(true)`, verifying `GetFields()` and `VisitFields()` after `clear(inputBuf)`)
   - Path 3: Lightweight `shark.Scan` (`View.Fields()` and metadata parity)
   - Path 4: Multi-worker `shark.Analyze` (`workers=4` aggregate event/diagnostic counts and `FlowRecord` multiset parity)
4. **Keep Commits Atomic & Close the Cloud Verification Loop**: Group related codec + rule + unit test changes into focused commits (`fix(pcaputil): ...`, `fix(ga-verify): ...`) and ensure `git status` shows zero untracked binaries or staging captures. After pushing the PR branch, the cloud triage sandbox can `git fetch` the public PR branch directly to re-run full-corpus `ga-verify` regression checks with zero tokens or patch transfers.

## 4. Mandatory Verification Gate Commands

Run the applicable verification gates before committing or opening a Pull Request:

### Fast Targeted Check (During Development)

```sh
# Run targeted package tests with race detector
go test -race -count=1 ./pcaputil -run 'TestNamePattern'
go test -race -count=1 ./sharkcli ./cmd/ga-verify
```

### Full L1 Pre-PR Gate (Required Before Every Commit / PR)

```sh
# 1. Module independence & tidy check
go mod verify
! go list -m -f '{{.Path}}' all | grep -Fx github.com/yaklang/yaklang

# 2. Embedded rules sync & static analysis
go generate ./bin-parser/rules
git diff --exit-code -- bin-parser/rules/rules.tar.zst
go vet ./...

# 3. Build all CLI binaries (./bin/ is ignored by .gitignore)
go build -o ./bin/shark ./cmd/shark
go build -o ./bin/pcap-inspect ./cmd/pcap-inspect
go build -o ./bin/pcap-load ./cmd/pcap-load
go build -o ./bin/ga-verify ./cmd/ga-verify

# 4. Core contract, enterprise fixtures, race suite, and corpus integrity
go test -count=1 ./testdata/enterprise-traffic-analysis ./cmd/ga-verify
go test -race -count=1 . ./match ./ruleexpr ./bin-parser/parser/base ./bin-parser/parser/stream_parser ./sharkcli ./cmd/ga-verify
go run ./internal/trafficfixture/cmd/corpus verify
```

### L2 Public Staging Corpus Regression (When Local Staging Captures Are Present)

```sh
./bin/ga-verify intake --staging-dir ../shark-ga-staging/batch-2 --source-tag batch-2
./bin/ga-verify verify \
  -input ../shark-ga-staging/batch-2 \
  -out-dir ../shark-ga-runs/batch-2-verify \
  -parity=true
```
