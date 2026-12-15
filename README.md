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

# Aggregate counts without retaining display history
shark scan -r trace.pcapng
shark scan --eager -r trace.pcapng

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
| PCAP or PCAPNG, selective fields | `shark.Scan(ctx, reader, visit, options...)` | Use the view only inside the callback. |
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

### Scan with a lightweight callback

Use `Scan` when a counter or classifier needs only selected fields. For
example, this visitor counts every event but requests a field tree only for
accepted DNS messages.

```go
counts := make(map[string]int)
var dnsResponses int
stats, err := shark.Scan(ctx, r, func(v shark.View) error {
    counts[v.Protocol()]++
    if v.Protocol() != "dns" || (v.Status() != "decoded" && v.Status() != "deferred") {
        return nil
    }
    fields, err := v.Fields()
    if err != nil {
        return err
    }
    if fields["Response"] == true {
        dnsResponses++
    }
    return nil
})
```

Callbacks run serially. The view and the read-only slice returned by `Raw()`
expire when the callback returns. Copy needed bytes with `bytes.Clone`. Scalar
values and the map from `Fields()` may be kept. Repeated successful calls on
the same view share that map. Diagnostics return an error from `Fields()`.
Use `Analyze` for retained events, summaries, hashes and packet references.
`pcaputil.WithOnProtocolView` provides the same callback boundary for lower
level capture APIs.

Scan still performs framing, length checks, transaction matching and session
updates. Some protocols need decoded fields to advance state. For a simple
UDP DNS query, it can match a later response using the canonical question key
without building the whole field tree. For opaque TLS application data it can
postpone projecting record metadata. Calling `Fields()` leaves the original
status and statistics unchanged. Always check the returned error.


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
and branch targets, then fuses byte and length comparisons and simple byte
reductions. An eligible loop can sum, subtract, AND, OR or XOR bytes into an
integer with an optional constant mask. The fast path charges the same
instruction budget and preserves the last key and value. Other types, host
calls and loops with side effects use ordinary bytecode.

Short-circuit conditions and ternaries skip unused branches. The VM resolves host
names on first use, shares a budget across nested calls and clears reusable
frames after a run. Programs that can capture their environment use private
frames. No goroutine is started for an expression.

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

### Real mixed traffic on one worker

On an Apple M1 Ultra, the Go SDK processed **112,439 packets/s at 525 Mbit/s**
with owned, eagerly decoded events. Reading only event metadata reached
**144,756 packets/s at 676 Mbit/s**. The rates count captured frame bytes.
This is offline replay with one Go execution thread and one reassembly worker.
Live capture, sustained packet loss, NIC overhead, logging and downstream
storage need separate measurements.

The [benchmark](mixed_benchmark_test.go) reads all five original host and user
identification PCAPs from the pinned enterprise traffic archive. The batch
contains 14,286 frames and 8,333,442 captured bytes, including 6,680 frames
of 128 bytes or less. File 3 accounts for 86% of packets. Each file starts
with fresh flow state. Timing includes PCAP reading from memory, transport
reassembly, parsing, callbacks and close. Archive extraction and the initial
warm-up are excluded.

| SDK workload | Packets/s | Frame Mbit/s | Parser input Mbit/s | Allocated B/packet | Allocations/packet |
| --- | ---: | ---: | ---: | ---: | ---: |
| Analyze, eager at `1dcf35f` | 109,795 | 512 | 424 | 8,247 | 73.9 |
| Analyze, eager | 112,439 | 525 | 435 | 8,070 | 69.6 |
| Scan, request every accepted field tree | 119,437 | 557 | 462 | 7,601 | 69.0 |
| Scan, request only DNS fields | 140,910 | 658 | 545 | 6,010 | 56.6 |
| Scan, metadata only at `1dcf35f` | 139,915 | 653 | 541 | 6,005 | 59.2 |
| Scan, metadata only | 144,756 | 676 | 560 | 5,740 | 54.4 |

Medians of five alternating runs per revision on macOS arm64 with Go 1.22.12,
CGO enabled and a 600 ms benchmark target. The eager ranges overlap
(106.5–111.1 kpps before, 110.0–116.3 kpps after), so treat the small median
throughput gain cautiously. The mixed replay allocated 69.6 objects per
captured packet for owned events and 54.4 for metadata-only views.

Every iteration checks packet, byte, event and accepted message totals.
Of 7,392 events, 6,050 were accepted, including 4,222 TLS records, 878 DNS
messages, 223 SMB2 messages and 123 HTTP messages. The other 1,342 include
819 QUIC events requiring context and 415 incomplete IP events. Accepted
TLS records can contain opaque ciphertext. One frame may contain several
messages or contribute to part of one. Event counts cannot establish packet
coverage or decryption success. [The parity test](scan_test.go) checks
ordered events, diagnostics, statistics and retained fields against deferred
`Analyze`.

The separate synthetic small-packet test repeats a 29-byte DNS query in
71-byte frames. Eager replay was essentially flat at 179,732 vs 178,668
packets/s. Metadata-only Scan went from 405,818 to 425,626 packets/s
(242 Mbit/s). Allocations fell from 28.1 to 26.1 per packet and allocated
bytes from 1,579 to 1,244 per packet for that mode. Repeated
queries on a single flow exercise less state than the mixed captures.

```sh
go test . -run '^Test(Scan|EnterpriseViews)$' -cpu 1 -benchmem -benchtime=600ms -count=5 \
  -bench '^Benchmark(EnterpriseReplay|EnterpriseDeferred|EnterpriseScan|DNSReplay|DNSScan)$'
```

### Protocol statistics and TShark comparison

The [in-process CLI benchmark](internal/sharkcli/statistics_benchmark_test.go)
opens the five files, attributes protocols to frames, reassembles messages,
and generates a JSON `--stats proto` report for each. It checks totals and
the full report on each replay. The [differential test](internal/sharkcli/statistics_fast_test.go)
also checks conversation, endpoint and interval counts against the display
path. With the same CPU and sampling settings as the SDK benchmark:

| Statistics | Packets/s | Frame Mbit/s | Time/batch | Allocated MB/batch | Allocations/batch |
| --- | ---: | ---: | ---: | ---: | ---: |
| `1dcf35f` | 29,800 | 139 | 479 ms | 445.6 | 4,066,386 |
| Unfiltered counts | 52,555 | 245 | 272 ms | 258.9 | 2,234,396 |

Unfiltered counts reuse the physical packet decode and keep stream window
sizes and protocol identity without retaining preview payloads or an
interactive history. Display filters and object exports still use full
field snapshots. Allocated MB measures cumulative heap allocations. Peak
resident memory and live packet loss require separate measurements.

```sh
go test ./internal/sharkcli -run '^TestStatisticsEnterpriseParity$' -cpu 1 \
  -bench '^BenchmarkEnterpriseStatistics$' -benchmem -benchtime=600ms -count=5
```

The separate wall-clock comparison below starts a process for each file,
including startup, opening the file and writing a text report. The five-file
column is the median of five batch totals. Other columns are independent
medians. A one-frame prefix of file 3 illustrates startup cost. No startup
time was subtracted.

| Command | Five PCAPs | File 3 (12,329 frames) | One frame |
| --- | ---: | ---: | ---: |
| Shark `--stats proto --plain` at `1dcf35f` | 740 ms | 567 ms | 24 ms |
| Shark `--stats proto --plain` | 464 ms | 319 ms | 26 ms |
| TShark 4.2.5 `-n -q -z io,phs` | 754 ms | 206 ms | 131 ms |

All commands reported identical total frame and byte counts. Shark's five
protocol reports matched the previous revision byte for byte. TShark
reports a protocol hierarchy. Shark includes frame and message counts by
protocol and status. On file 3, Shark took 1.55 times as long as TShark.
Startup cost matters more on the smaller files. These results cover
different reports and cannot establish equivalent dissection coverage or
sustained throughput. For aggregate event counts without frame attribution,
use `shark scan`.

```sh
GOMAXPROCS=1 ./shark -r "$file" --stats proto --plain
tshark -n -q -z io,phs -r "$file"
```

### Earlier synthetic workloads on Linux

On the Linux runner one worker decoded **677 Mbit/s** of captured frames
with 1 KiB MQTT bodies and **3.14 Gbit/s** with 64 KiB bodies. The same worker
handled **80,754 DNS queries/s** on the small-packet workload.

Each replay reads a PCAP from memory,
processes Ethernet and IPv4, tracks transport state, decodes messages and
delivers events to a callback through EOF. For TCP it also reassembles bytes
and frames MQTT messages. The final row measures only TCP reassembly and a
byte-counting callback. It skips all application work.

The [Linux measurement](https://github.com/yaklang/shark/actions/runs/49480916217) used
an AMD EPYC 7763 (amd64), Go 1.22.12 with CGO, one Go execution
thread and one reassembly worker. Each number is the median of three 500 ms
benchmark samples on the same runner. The comparisons below use `036de57` with
`ee9db5d`. The latter predates the fix that keeps transferred buffers charged
through session admission. Check the latest CI artifact for each revision.

| Workload | Base frame Mbit/s | Frame Mbit/s | Payload Mbit/s | Packets/s | Messages/s |
| --- | ---: | ---: | ---: | ---: | ---: |
| DNS 29 B | 33.7 | **45.9** | 18.7 | 80,754 | 80,754 |
| MQTT 128 B | 95.7 | **107** | 103 | 9,018 | 96,290 |
| MQTT 1 KiB | 579 | **677** | 653 | 56,121 | 79,344 |
| MQTT 16 KiB | 2,600 | **2,695** | 2,599 | 223,283 | 20,130 |
| MQTT 64 KiB | 3,180 | **3,140** | 3,027 | 260,170 | 6,134 |
| TCP reassembly only | 10,758 | **9,977** | 9,620 | 826,478 | — |

The MQTT [benchmark](pcaputil/bandwidth_test.go) starts with SYN and one
CONNECT, sends a continuous stream of 16 to 1,024 PUBLISH messages on one
connection, then closes with FIN. TCP segments carry up to 1,460 bytes. A
segment can include parts of multiple messages. The size in the table is the
application body of each PUBLISH. The benchmark checks the message count,
the total bytes delivered and the length and boundary bytes of every payload.
The [DNS workload](shark_test.go) repeats the same 29-byte UDP query 1,024
times. It checks decoded event counts and field presence.

- **Payload Mbit/s** counts unique transport payload including application
  headers. Go reports this as decimal MB/s. Multiply by eight for Mbit/s.
- **Frame Mbit/s** counts captured Ethernet bytes including IP and transport
  headers. It excludes the PCAP file and record headers, Ethernet FCS,
  preamble and inter-frame gaps. Packets/s counts captured frames including
  TCP control packets. Messages/s includes CONNECT.
- **Capacity planning** needs both rates. A 1 Gbit/s stream of 71-byte
  captured DNS frames would require about 1.76 million packets/s on this
  accounting basis. Large PUBLISH messages amortize the cost of field maps,
  session correlation and callback delivery over many more bytes.

These are offline replay measurements. They exclude NIC loss, storage, JSON
formatting, matching and downstream work. One flow stays on one worker.
Measure representative captures with your callback, flow count, message sizes
and arrival order before provisioning a live capture service.

### Independent arm64 comparison

Five interleaved runs compared [the merge of #1](https://github.com/yaklang/shark/commit/036de570f6576e206b1f9b5b90e6119e53fbcd28)
and the optimized version with identical benchmark code. The host was a shared Apple M1
Ultra running macOS, Go 1.22.12 and CGO. The binaries ran sequentially, with
order reversed on alternating rounds. Each sample targeted 500 ms with
`-cpu 1` and one reassembly worker. Values are medians. Ranges are the lowest
and highest observed samples.

| Workload | Previous frame Mbit/s | Current frame Mbit/s (range) | Allocations per replay, previous → current |
| --- | ---: | ---: | ---: |
| DNS/UDP | 12.4 | 18.3 (12.9–27.3) | 112,108 → 82,390 |
| MQTT 128 B | 34.1 | 37.3 (32.9–49.4) | 50,985 → 40,553 |
| MQTT 1 KiB | 241 | 234 (167–314) | 53,265 → 41,569 |
| MQTT 16 KiB | 854 | 1,076 (712–1,284) | 5,788 → 4,034 |
| MQTT 64 KiB | 1,291 | 1,095 (921–1,488) | 3,179 → 2,161 |
| TCP reassembly only | 3,919 | 3,632 (3,019–4,205) | 131 → 131 |

The allocation reductions were consistent. Timings varied under load and
the 1 KiB and 64 KiB replay medians were lower on this host. TCP can transfer
a complete privately buffered message to an event. Borrowed bytes, coalesced
prefixes and small slices of large buffers still require copies. MQTT validates
and projects fields using local scratch space. DNS keeps one immutable private
copy of the decoded tree for field and session queries. Callers can still retain
events and modify the results of `Decode` independently.

A separate segmentation test splits each of 256 1 KiB PUBLISH messages in
half. Ordered input delivered 25.87 MB/s of unique TCP payload. Sending the
second half twice before the first delivered 29.75 MB/s. Both runs produced
257 decoded messages, including CONNECT. The timing ranges overlap. The
reordered workload took 13,576 allocations per capture, up from 12,297 for
ordered input.

### VM costs

The same arm64 comparison measured a compiled `Program.Run` using an existing
binding map. These timings cover expression evaluation alone. The native MQTT
and DNS decoders above do not run this sum for each packet.

| Operation | Previous ns/op | Current ns/op | B/op before → after | Allocs/op before → after |
| --- | ---: | ---: | ---: | ---: |
| Length and two byte checks | 430 | 286 | 0 → 0 | 0 → 0 |
| Sum 64 bytes modulo 256 | 8,507 | 309 | 0 → 0 | 0 → 0 |
| Sum 1,460 bytes into an integer | 213,248 | 1,125 | 11,320 → 8 | 1,415 → 1 |
| Compile the 64-byte scan | 8,879 | 11,379 | 3,104 → 3,200 | 18 → 20 |

On the Linux runner the guard took 108 ns, the 64-byte scan took 137 ns
and the 1,460-byte sum took 834 ns. These represent 1.84×, 30.3× and 88.2×
the previous execution rates, respectively.

The optimizer adds work at compile time. Reuse a compiled program. A complete
four-byte [custom rule](rule_test.go) including tree construction, two Go
extension calls and field projection measured 26.15 µs and 81 allocations.
Closures, strings, collections and reflective calls can still allocate.

### Reproduce the measurements

```sh
go test -p 1 -run '^$' -cpu 1 -benchmem -benchtime=500ms -count=5 \
  -bench '^Benchmark(Eval|Program|Compile|PayloadSum|Traffic|OperatorBindings|CustomRule|DNSStructured|DNSReplay|MQTTReplay)$' \
  ./ruleexpr ./bin-parser/parser/stream_parser . ./pcaputil
```

The [expression](ruleexpr/benchmark_test.go), [operator](bin-parser/parser/stream_parser/bytecode_test.go),
DNS and TCP benchmarks run in CI. The Actions summary shows three samples.
The `shark-benchmarks` artifact keeps raw results for 30 days, including a PR
base comparison when the harness is compatible. Incorrect results fail the
current build. Timing is informational on shared runners.

### Mixed captures and incomplete traffic

The [mixed replay test](pcaputil/bin_parser_corpus_test.go) uses eight captures
covering HTTP, HTTP CONNECT, TLS, MQTT, DNS and Cassandra. Across five runs
with one worker, Shark decoded **109 complete messages** containing 80,492 of
83,487 delivered bytes (96.41%). Two files have known TCP sequence anomalies.
The benchmark accepts only the expected capture errors and requires the same
decoded byte count on every iteration. This ratio measures byte coverage of
those eight files. It does not estimate accuracy across the full corpus.

The arm64 median was 7.25 ms per batch (5.13–8.51 ms). Input throughput was
92.15 Mbit/s of delivered transport payload, with 11.11 MB/s of decoded
message bytes. On Linux the median was 3.40 ms per batch, 196.7 Mbit/s of
input and 23.71 MB/s decoded. This workload includes per-file setup and teardown.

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

Branch protection on `main` requires a pull request, two approvals and all six
required checks. New commits dismiss stale approvals. Resolve conversations
and update the branch against `main` before merging. Repository administrators
can bypass these requirements.

## Dependencies and license

XML-RPC declaration checks use [go-pcre2-lite](https://github.com/VillanCh/go-pcre2-lite).
The optional [match package](match/) uses [minirehs](https://github.com/yaklang/minirehs)
to search message payloads. Call `Set.Close()` when finished.

The original protocol code, rules and traffic fixtures come from
[yaklang/yaklang at c6975f7](https://github.com/yaklang/yaklang/tree/c6975f796910a062603d582a9a45a45ba6ab2819).
Shark is distributed under [GNU AGPL v3](LICENSE.md). Third-party fixture
provenance and attribution remain in the [corpus archives](bin-parser/testdata/corpus-batches/).
