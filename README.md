# Shark

[![Shark CI](https://github.com/yaklang/shark/actions/workflows/ci.yml/badge.svg)](https://github.com/yaklang/shark/actions/workflows/ci.yml)

Shark is a Go library and command-line analyzer for binary protocols. Decode a
single message, follow a bidirectional session, or read an entire PCAP or PCAPNG
stream. The module builds independently of Yaklang and its scripting runtime.

A frame is a unit of capture. A message is a unit of protocol decoding. One
message can span many frames, and a single TCP segment can carry several messages.

## Quick start

Use Go 1.22.12 or later with CGO enabled and a C compiler. Live capture requires
permission to read the device. Offline analysis works without device access.

```sh
go install github.com/yaklang/shark/cmd/shark@latest

# From a source checkout
go build -o shark ./cmd/shark
./shark rules
./shark decode --rule application-layer.dns --entry DNS \
  --hex 123401000001000000000000076578616d706c6503636f6d0000010001
```

The example decodes a 29-byte DNS query for the A record of `example.com`.
Omit `--hex` to read a binary message from standard input.

```sh
# Frame view, display filter and statistics
shark -r trace.pcapng
shark -r trace.pcapng --plain -Y 'http.host == "example.com"'
shark -r trace.pcapng --stats proto --stats conv

# One JSON object per protocol message or diagnostic
shark events -r trace.pcapng
shark events -r trace.pcap --match '(?i)example' --match 'application/json'

# List interfaces, then analyze an interface you have permission to capture
shark -D
shark -i en0 --protocol dns,tls
```

Use `--json` or `--json-file` for frame exports. Repeated `events --match`
patterns are alternatives over the raw message bytes. `matches` holds zero-based
pattern indices. Treat exports as sensitive because they can contain raw traffic.

## Choose the input boundary

| Input | Go entry point | Caller responsibility |
| --- | --- | --- |
| One complete message | `shark.ParseStructured(data, rule, entry)` | Select the rule and exact entry. The input must be fully consumed. |
| Repeated messages of a known type | `shark.PrepareStructured(rule, entry)`, then `plan.Parse(data)` | Frame each message first. Only selected native entries have a reusable plan. |
| Binary fields with offsets | `shark.ParseBinary(reader, rule, entry)` | Supply a reader at the start of the message. Inspect the returned tree. |
| Ordered TCP bytes or UDP datagrams | `shark.NewSession(transport, firstPort, secondPort, budget)` | Use one session per flow. Preserve direction and process final events from `Close`. |
| Raw link-layer frames | `pcaputil.NewPacketAnalyzer(options...)` | Call `Feed(raw, captureInfo, linkType)` in capture order and check `Close()`. |
| PCAP or PCAPNG | `shark.Analyze(ctx, reader, visit, options...)` | Keep the reader open until the call returns. |
| Live interface | `pcaputil.Sniff` | Set the device, context, message callback and resource limits. |

The catalog has **529 entries** across **280 YAML files**. An entry can
describe one phase, message layout or bounded profile. Inspect `Status`,
`ProfileOf` and `Notes` in `shark.Protocols()` before assuming complete protocol
coverage. For example, `application-layer.dns` with entry `DNS` expects a DNS
message without Ethernet, IP, UDP or TCP framing.

## Analyze a capture in Go

```go
package main

import (
    "context"
    "fmt"
    "log"
    "os"

    "github.com/yaklang/shark"
)

func main() {
    stats, err := shark.Analyze(context.Background(), os.Stdin, func(e *shark.Event) error {
        fmt.Println(e.Protocol, e.Status, e.Source, e.Destination, e.Summary)
        return nil
    })
    if err != nil {
        log.Fatal(err)
    }
    fmt.Fprintln(os.Stderr, "decoded", stats.Decoded)
}
```

`Analyze` serializes callback delivery. Events may be retained. Returning an
error stops delivery. A nil callback requests statistics only. To interrupt a
blocked read, also unblock the underlying reader. Check `Status` and diagnostic
events before consuming fields. To delay field decoding, pass
`pcaputil.WithProtocolDeferred(true)` and call `event.GetFields()` on demand.

## Reassembly and framing

For a capture, use `Analyze` or `NewPacketAnalyzer`. Shark tracks the two TCP
directions independently, buffers out-of-order data and suppresses duplicate
bytes. First-seen bytes win on retransmission. Conflicting buffered overlaps
can produce diagnostics. A gap never joins two unrelated byte ranges. The
session then detects a protocol, finds message boundaries and decodes fields.
A port is a hint. Captures starting midstream can lack negotiation state.

For an already ordered byte stream, feed a session directly. The following
function uses the same `shark` import as above plus `time`. The first chunk
ends inside the HTTP Host field. The second completes the request.

```go
func splitRequest(ts time.Time) ([]*shark.Event, error) {
    s, err := shark.NewSession("tcp", 45000, 80, shark.Budget{})
    if err != nil {
        return nil, err
    }
    var events []*shark.Event
    for _, chunk := range []string{"GET / HTTP/1.1\r\nHost: exa", "mple.com\r\n\r\n"} {
        r := s.Feed(0, ts, []byte(chunk))
        events = append(events, r.Events...)
        if r.Err != nil {
            return append(events, s.Close("error")...), r.Err
        }
    }
    return append(events, s.Close("eof")...), nil
}
```

Direction `0` follows the first observed endpoint and `1` is the reverse.
`NeedMore` means the session is waiting for more input. Keep the same session
across chunks. Supply a whole UDP datagram per call. `Feed` has no TCP sequence
numbers, so raw out-of-order segments belong in the packet analyzer.

- The default is one reassembly worker. Optional workers partition flows and
  preserve per-flow order. Rule evaluation itself is synchronous.
- `pcaputil.WithTCPReassemblyOptions` sets transport limits. Defaults include
  8 MiB / 8,192 pending segments per direction, 64 MiB / 65,536 pending segments
  globally and 65,536 flows. The live idle timeout defaults to 30 seconds.
  Offline replay normally retires flows at EOF, on control packets or at a limit.
- A resource limit can close a flow. Strict offline replay can fail on missing
  data. With `AllowIncomplete`, inspect diagnostics and reassembly statistics
  before treating any partial result as complete. Configure message buffering
  separately with `shark.Budget` or `pcaputil.WithProtocolBudget`.

## Compile a rule once

The [ruleexpr package](ruleexpr/) has a hand-written lexer, precedence parser,
bytecode compiler and stack VM. The compiler emits local slot indices, constants
and branch targets in one pass. Short-circuit conditions and ternaries skip
unused branches. The VM resolves host names on first use, shares a budget across
nested calls and clears reusable frames after a run. Programs that can capture
their environment use private frames. No goroutine is started for an expression.

```go
func countMatches(payloads [][]byte) (int, error) {
    p, err := ruleexpr.Compile("return len(data) >= 4 && data[0] == 0x12")
    if err != nil {
        return 0, err
    }
    env := make(map[string]any, 1)
    count := 0
    for _, payload := range payloads {
        env["data"] = payload
        matched, err := p.Run(env)
        if err != nil {
            return count, err
        }
        if matched == true {
            count++
        }
    }
    return count, nil
}
```

Import `github.com/yaklang/shark/ruleexpr`. Use `Compile` and retain the
immutable `Program` for hot paths. `Prepare` and `Eval` use a shared 2,048-entry
LRU. `RunWithResolver` supports lazy bindings. Variable assignments are local.
Slices, maps and host objects referenced by bindings can be mutated by the rule.

The language supports integers, strings, byte strings, slices, maps, membership,
arithmetic and bit operations, `if` / `elif` / `else`, `switch`, counted and
range loops, tuples, closures and host calls. Compile errors carry a line and
byte column. Each expression is limited to 256 KiB of source, 256 levels of
parser nesting, 64 nested rule calls and 16,777,216 instructions per run.
Host functions can do additional work outside that budget. Use **trusted rules
and bindings**. Keep packet content in variables and never interpolate it into
rule source.

## Add a content decoder

`shark.CompileRule` prepares a YAML construction plan and its `operator`,
`input` and `out` bytecode. Each `Parse` builds a fresh tree. Bind functions
under `ext` per parse so they cannot replace the standard node operations.
This example validates four payload bytes before projecting a field.

```go
package main

import (
    "fmt"
    "log"

    "github.com/yaklang/shark"
    "github.com/yaklang/shark/ruleexpr"
)

func main() {
    rule, err := shark.CompileRule([]byte(`Package:
  Message:
    operator: |
      raw = this.ProcessSubNode("Payload").Value
      ext.check(raw)
    Payload: raw,4
    out: |
      return ext.label(data.Child("Payload").Value)
`))
    if err != nil {
        log.Fatal(err)
    }
    tree, err := rule.Parse([]byte("test"), map[string]ruleexpr.Function{
        "check": func(args []any) (any, error) {
            if len(args) != 1 || len(args[0].([]byte)) != 4 {
                return nil, fmt.Errorf("expected four bytes")
            }
            return nil, nil
        },
        "label": func(args []any) (any, error) {
            return fmt.Sprintf("label=%s", args[0]), nil
        },
    })
    if err != nil {
        log.Fatal(err)
    }
    message, err := tree.Children[0].Children[0].Result()
    if err != nil {
        log.Fatal(err)
    }
    fmt.Println(message.Value) // label=test
}
```

A `ruleexpr.Function` receives a borrowed argument slice and returns a value
and an error. Copy arguments you intend to retain. A non-nil error stops the
expression. The tree retains its own function map for deferred `Result` calls.
The [SDK tests](rule_test.go) cover isolated bindings, rejected input and
concurrent reuse of a compiled definition.

## Performance

Measurements below are medians of five runs on an Apple M1 Ultra, macOS
arm64, Go 1.22.12, CGO enabled, one Go execution thread (`-cpu 1`) and one
reassembly worker. The machine was shared and under load. The old and new
binaries ran sequentially, reversing order on alternating rounds. Each
benchmark used a 500 ms target. The ranges show the observed minimum and
maximum across runs. Actual link capacity depends on the workload and host.

### Expression and operator costs

The baseline is [486c0c1](https://github.com/yaklang/shark/commit/486c0c179c9f515086877f4d975b57a26f7e4b6a)
with the same benchmark functions. `Eval` includes a warm cache lookup.
`Program.Run` skips it. The guard checks length and two bytes. The scan sums
64 bytes modulo 256. The node operator reads flags from context and attaches
version metadata to a prebuilt node. Its timing includes host binding.

| Operation | Baseline ns/op | Bytecode ns/op (range) | B/op before → after | Allocs/op before → after |
| --- | ---: | ---: | ---: | ---: |
| `Eval/Guard` | 661 | 421 (266–562) | 66 → 0 | 5 → 0 |
| `Eval/Scan64` | 30,837 | 8,175 (5,231–10,615) | 1,216 → 0 | 137 → 0 |
| `OperatorBindings` | 26,773 | 1,345 (1,223–1,900) | 12,056 → 144 | 128 → 5 |
| `Program/Guard` | — | 305 (286–423) | 0 | 0 |
| `Program/Scan64` | — | 7,313 (6,857–8,079) | 0 | 0 |
| Compile the scan from source | — | 9,764 (8,529–10,566) | 3,104 | 18 |

The two warm expression cases reached zero allocations. Other rules can
allocate for strings, collections, closures, large integers or reflective Go
calls. A four-byte [custom rule](rule_test.go) including tree construction,
two extension calls and field projection measured **17.50 µs**, 6,354 B and
81 allocations per message. Retain compiled rules across messages.

### Decoding and replay throughput

| Workload | Time per operation (range) | Messages/s | Useful MB/s | Useful Mbit/s |
| --- | ---: | ---: | ---: | ---: |
| One 29-byte DNS query, `ParseStructured` | 4.17 µs (3.20–5.08) | 239,751 | 6.95 | 55.6 |
| PCAP with 1,024 DNS/UDP queries | 34.39 ms (31.51–44.19) | 29,779 | 0.86 | 6.9 |
| MQTT/TCP PCAP, ordered segments | 8.36 ms (7.89–10.48) | 30,748 | 31.55 | 252.4 |
| MQTT/TCP PCAP, reordered plus duplicates | 7.91 ms (6.01–10.18) | 32,479 | 33.32 | 266.6 |

Each replay reads an in-memory capture through EOF and checks decoded event
counts and fields. The MQTT session has one CONNECT and 256 PUBLISH messages
with 1,024-byte payloads. Each PUBLISH is split in half. The reordered version
delivers the second half twice before the first half. Both deliver exactly
257 messages. Their timing ranges overlap. The extra segments increased
median allocations from 15,636 to 16,660 per capture.

Throughput counts unique application bytes including protocol headers
(29,696 bytes per DNS replay and 263,696 per MQTT replay). It excludes capture
records, link/IP/transport headers and retransmitted bytes. MB and Mbit use
decimal units. Disk, live device loss, JSON output and extra callback work are
outside these measurements. Small packets cost more per byte. Benchmark your
own message sizes, flow count, arrival order and field projection before sizing
a deployment.

```sh
go test -p 1 -run '^$' -cpu 1 -benchmem -benchtime=500ms -count=5 \
  -bench '^Benchmark(Eval|Program|Compile|OperatorBindings|CustomRule|DNSStructured|DNSReplay|MQTTReplay)$' \
  ./ruleexpr ./bin-parser/parser/stream_parser . ./pcaputil
```

The [expression](ruleexpr/benchmark_test.go), [operator](bin-parser/parser/stream_parser/bytecode_test.go),
[DNS](shark_test.go) and [TCP replay](pcaputil/bandwidth_test.go) benchmarks
are part of the repository. CI publishes three samples in the Actions summary
and fails on incorrect results. Timings on shared runners can vary.

### Mixed captures and incomplete traffic

The [mixed replay test](pcaputil/bin_parser_corpus_test.go) uses eight captures
covering HTTP, HTTP CONNECT, TLS, MQTT, DNS and Cassandra. Across five runs
with one worker, Shark decoded **109 complete messages** containing 80,492 of
83,487 delivered bytes (96.41%). Two files have known TCP sequence anomalies.
The benchmark accepts only the expected capture errors and requires the same
decoded byte count on every iteration. This ratio measures byte coverage of
those eight files. It does not estimate accuracy across the full corpus.

Median replay time was 5.89 ms per batch (5.13–7.03 ms). Median input
throughput was 113.4 Mbit/s, with 13.67 MB/s of decoded message bytes.

```sh
go test ./pcaputil -cpu 1 -count=5 -benchtime=500ms -benchmem \
  -run '^TestBinParserCorpusReplay$' -bench '^BenchmarkPcapBinParserCorpus$/^workers=1$'
```

## Migration and tests

| Yaklang import suffix | Shark import path |
| --- | --- |
| `common/bin-parser` | `github.com/yaklang/shark/bin-parser` |
| `common/bin-parser/parser` | `github.com/yaklang/shark/bin-parser/parser` |
| `common/bin-parser/parser/base` | `github.com/yaklang/shark/bin-parser/parser/base` |
| `common/bin-parser/parser/stream_parser` | `github.com/yaklang/shark/bin-parser/parser/stream_parser` |
| `common/pcapx/pcaputil` | `github.com/yaklang/shark/pcaputil` |

Migrate one caller at a time and compare fields, metadata, consumed bytes and
errors on the same messages. Existing native plans handle recognized embedded
operators. Other expressions run on the bytecode VM. Arbitrary Yak scripts,
dynamic includes, Yak-specific registrations, active login clients and general
Java object serialization remain outside Shark.

The [corpus index](bin-parser/testdata/corpus-batches/index.json) records
289 batches and 24,850 members, including 11,997 PCAP/PCAPNG entries with
11,987 distinct hashes. The counts include negative tests.
Tests verify pinned bytes and expectations, including partial and
rejected inputs. Additional fixtures include 41 SMB binary layouts, the
Suricata rule sample and the [CLI audit archive](internal/sharkcli/testdata/live-audit.zip).
CI checks that archive's digest and all 802 members without executing the scripts.

```sh
# Regenerate embedded assets after editing YAML
go generate ./bin-parser/rules
go test -timeout 30m -count=1 ./...
go vet ./...
go test -race ./ruleexpr .
go test -run '^$' -fuzz '^FuzzCompile$' -fuzztime 30s ./ruleexpr
```

Changes to `main` require a pull request, two approvals and all six required
checks. New commits dismiss stale approvals. Resolve review conversations and
update the branch against `main` before merging.

## Dependencies and license

XML-RPC declaration checks use [go-pcre2-lite](https://github.com/VillanCh/go-pcre2-lite).
The optional [match package](match/) uses [minirehs](https://github.com/yaklang/minirehs)
to search message payloads. Call `Set.Close()` when finished.

The original protocol code, rules and traffic fixtures come from
[yaklang/yaklang at c6975f7](https://github.com/yaklang/yaklang/tree/c6975f796910a062603d582a9a45a45ba6ab2819).
Shark is distributed under [GNU AGPL v3](LICENSE.md). Third-party fixture
provenance and attribution remain in the [corpus archives](bin-parser/testdata/corpus-batches/).
