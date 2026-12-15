# Shark

[![Shark CI](https://github.com/yaklang/shark/actions/workflows/ci.yml/badge.svg)](https://github.com/yaklang/shark/actions/workflows/ci.yml)

Shark 是独立的 Go 协议解析库和命令行工具。可以解码一条已知边界的报文，按方向接收同一连接的字节流，也可以直接处理 PCAP、PCAPNG 和网卡流量。构建和运行均无需 Yaklang 主仓库或 Yak VM。

## 安装

使用 Go 1.22.12 或更新版本，并启用 CGO、安装 C 编译器。实时捕获需要相应的设备权限。离线回放和单报文解码无需访问网卡。

```sh
go install github.com/yaklang/shark/cmd/shark@latest
```

在仓库内也可执行 `go build -o shark ./cmd/shark`。

## 命令行

```sh
# 查看规则目录，包含支持范围和可用入口
shark rules

# 解码一个 example.com 查询，省略 --hex 时从标准输入读二进制报文
shark decode --rule application-layer.dns --entry DNS \
  --hex 123401000001000000000000076578616d706c6503636f6d0000010001

# 按帧查看、过滤、统计
shark -r trace.pcapng
shark -r trace.pcapng --plain -Y 'http.host == "example.com"'
shark -r trace.pcapng --stats proto --stats conv

# 每个协议事件输出一行 JSON，可从标准输入读取
shark events -r trace.pcapng
shark events -r trace.pcap --match '(?i)example' --match 'application/json'

# 列出网卡，然后对指定设备做实时分析
shark -D
shark -i en0 --protocol dns,tls
```

`--json` 和 `--json-file` 导出帧视图。`events` 按协议消息和诊断事件输出，TCP 的一条消息可能横跨多个帧。重复指定 `--match` 时，任意一个模式命中事件的原始字节就输出，`matches` 记录从零开始的模式序号。导出可能包含报文原文，请按数据敏感度保管。

## Go SDK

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
    fmt.Println("decoded", stats.Decoded)
}
```

`Analyze` 借用 `io.Reader`，由调用方关闭。回调串行执行，可保留事件，返回错误会停止分析。传入空回调可只收集统计。默认完整解码，使用 `pcaputil.WithProtocolDeferred(true)` 可以推迟字段解析，按需调用 `event.GetFields()`。未知、截断、超出预算的报文可产生诊断事件，消费字段前请检查状态。

| 输入 | 入口 | 边界约定 |
| --- | --- | --- |
| 一条完整报文 | `shark.ParseStructured(data, "application-layer.dns", "DNS")` | 显式指定规则和入口，要求完整消费 |
| 原始字段树 | `shark.ParseBinary(reader, rule, entry)` | 保留节点、字段位置和原始值 |
| 大量同类报文 | `shark.PrepareStructured(rule, entry)` | 部分入口支持可复用原生计划 |
| 已有序的 TCP 数据 | `shark.NewSession("tcp", 45000, 80, shark.Budget{})` | 每条流独享会话，按方向调用 `Feed`，最后接收 `Close` 返回的尾部事件 |
| UDP | `shark.NewSession("udp", 45000, 53, shark.Budget{})` | 每次 `Feed` 输入一个完整数据报 |
| 自有抓包源 | `pcaputil.NewPacketAnalyzer` | 传入链路类型、捕获信息和帧数据，结束时调用 `Close` |
| 实时网卡 | `pcaputil.Sniff` | 用 `WithOnProtocolMessage` 订阅，用 `WithContext` 控制生命周期 |

会话的方向 0 表示首个观测端点到对端，方向 1 表示反向。端口仅提供识别提示。单报文规则不负责流重组。规则目录含同一协议的多种消息、阶段和受限格式，覆盖范围见 `shark.Protocols()` 返回的 `Status`、`Notes` 和 `ProfileOf`。

## 模块边界

- 原 `common/bin-parser` 对应 `github.com/yaklang/shark/bin-parser`，保留 `parser`、`parser/base`、`parser/stream_parser`、`rules` 等子包。单报文使用方可以只导入这些包。
- `github.com/yaklang/shark/pcaputil` 承担捕获、传输层重组、协议识别、分帧、会话状态、字段投影和显示过滤。原有主仓库的脚本注册、主动登录客户端和通用 Java 对象序列化接口不在本模块内。
- YAML 中的内置运算、分支、循环和节点事务由原生计划及专用表达式求值器执行。自定义规则必须来自可信来源。任意 Yak 程序、外部脚本加载和完整虚拟机语义不属于这套接口。
- XML-RPC 声明校验使用 [go-pcre2-lite](https://github.com/VillanCh/go-pcre2-lite)。可选的 `github.com/yaklang/shark/match` 使用 [minirehs](https://github.com/yaklang/minirehs) 批量匹配消息载荷。使用后调用 `Set.Close()`。

修改 `bin-parser/rules` 下的 YAML 后运行 `go generate ./bin-parser/rules`。完整回归用 `go test -timeout 30m ./...`。测试样本按原始归档的清单和摘要校验。

## 来源和许可

协议解析代码、规则、抓包分析与测试样本来自 [yaklang/yaklang 的 c6975f7](https://github.com/yaklang/yaklang/tree/c6975f796910a062603d582a9a45a45ba6ab2819)，沿用 [GNU AGPL v3](LICENSE.md)。第三方样本的来源、授权及归属保存在[测试归档](bin-parser/testdata/corpus-batches/)中。
