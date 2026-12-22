# Shark GA（General Availability）测试与迭代标准作业程序（SOP）

本 SOP 面向 `yaklang/shark` 从功能开发完成迈向生产级 GA 的持续测试与收敛阶段，结合纯 Go 配套验证与编排工具（`cmd/ga-verify`，零外部脚本运行时依赖），规范公开多协议流量的**准入体检、四路自洽验证、外部双引擎对账、最小切片修复与三级防回退回归**全流程。

## 1. 工作区物理隔离与安全合规红线

为防止第三方大体积抓包污染 Git 历史、违反外部数据集授权协议或触发恶意载荷风险，所有参与迭代的工程师必须遵守以下目录隔离布局与四条红线：

| 目录路径（相对于仓库同级父目录） | 角色定位 | Git 跟踪策略 |
| :--- | :--- | :--- |
| `./shark/` | `yaklang/shark` 主代码库，含纯 Go 测试与编排工具 `cmd/ga-verify` | 受 Git 跟踪（严禁混入外部原始大包） |
| `../shark-ga-staging/<batch_id>/` | 外部公开流量包、配套 `.keys` 与自带 Zeek/Bro 日志暂存池 | 仓库外物理隔离，绝不提交 |
| `../shark-ga-runs/<run_id>/` | 每轮 `ga-verify` 产出的 `summary_report.json`、`flows.jsonl` 与对账工单 | 仓库外保存；基线快照单独备份 |
| `../shark-ga-slices/` | 从大包中剥离并脱敏的微型故障切片（小于 50 KB），供定位与合成单测使用 | 仅在确认可再分发或纯合成后归档入库 |

**四条安全与合规红线：**

1. **只测不入库原则**：外部公开大包（尤其是仅限研究用途的学术集如 UNSW-NB15、MAWI 骨干网包，或体积超过数 MB 的竞赛包）一律保留在 `../shark-ga-staging/`，绝不直接写入 `bin-parser/testdata/corpus-batches/`。
2. **全离线无外联执行**：公开企业攻防流量（Unit 42、Malware-Traffic-Analysis、PCAP-ATTACK）包含真实恶意域名、C2 地址与脚本载荷，重放与对象导出全程在隔离环境本地完成，严禁自动请求包内域名或执行导出的二进制/脚本。
3. **不覆盖历史封版归档**：仓库内已有的 `corpus-batches/*.zip` 属于不可变哈希锁定资产；沉淀新回归用例时，优先编写 Go 确定性合成测试或追加新批次，绝不原地改写历史 ZIP。
4. **独立模块门禁不可破**：任何修复不得引入对 `github.com/yaklang/yaklang` 的依赖，修改 `bin-parser/rules/**/*.yaml` 后必须同步重新生成 `rules.tar.zst`。

## 2. 初期三批次公开混合流量推进计划

初期无需自行搭建复杂靶场，直接使用内置清单（`public_sources.json` 已通过 `//go:embed` 内嵌于二进制，运行 `./bin/ga-verify catalog` 即可查看）按三批由浅入深推进：

| 迭代批次 | 建议周期 | 公开数据源组合 | 核心打磨目标 |
| :--- | :--- | :--- | :--- |
| Batch 1：企业多协议与对象导出 | 第 1–2 周 | Unit 42 Wireshark 教程包（密码 `infected`）、`sbousseaden/PCAP-ATTACK`、Malware-Traffic-Analysis 多主机案例 | 打通 DNS、DHCP、Kerberos、LDAP、SMB1/2/3、DCE/RPC、HTTP、TLS 解密联动与文件对象导出契约 |
| Batch 2：跨引擎状态机边界包 | 第 3–4 周 | Zeek `testing/btest/Traces`、`OISF/suricata-verify` 多流样本、Moloch `tests/pcap` | 集中攻克 TCP 丢包缺口（Stream Gap）重同步、乱序重叠段、IPv6 扩展头、ICMP 嵌套与隧道分帧边界 |
| Batch 3：高并发全网与行业专网 | 第 5 周起 | Netresec `MACCDC` / `WRCCDC` 竞赛分片、`automayt/ICS-pcap`（4SICS 200 MB 工控混合包）、`IoT-23` 独立场景、MAWI 链路包 | 压测 65,536 流上限驱逐、多播广播背景噪音抗干扰、OT+IT 同网段混跑稳定性与单包内存分配（`Allocs/pkt`） |

## 3. 单批次五步标准迭代作业流程

每引入一批公开流量，按以下五个标准步骤执行闭环迭代。

### 第一步：流量准入登记与数据体检（Intake & Profiling）

下载公开数据集并解压至 `../shark-ga-staging/<batch_id>/`（若样本附带 NSS TLS keylog，命名为与抓包同前缀的 `<name>.keys`；若如 4SICS / IoT-23 自带 Zeek/Bro 日志，保留同目录或 `zeek/conn.log` 下）。在 `shark` 仓库根目录运行：

```sh
# 1. 编译纯 Go GA 验证与编排套件及官方检查工具
go build -o ./bin/ga-verify ./cmd/ga-verify
go build -o ./bin/shark ./cmd/shark
go build -o ./bin/pcap-inspect ./cmd/pcap-inspect

# 2. 校验 Git 隔离并生成暂存区 SHA256 资产清单
./bin/ga-verify intake \
  --staging-dir ../shark-ga-staging/batch-1 \
  --source-tag batch-1-enterprise
```

若 `ga-verify intake` 返回退出码 `2`，说明暂存目录误放在了未被 `.gitignore` 忽略的仓库目录内，必须移出后再继续。

### 第二步：运行 Shark 四路自洽验证与基线生成（4-Way Self-Parity）

调用 `ga-verify verify`（或直接省略 `verify` 子命令）对整个批次目录一次性完成**数据体检 + 四路内部等价性核对 + 借用内存生命周期校验 + CommunityID 流台账导出**：

```sh
# 首次跑新批次时，加 -update-baseline 初始化该批次的黄金基线快照
./bin/ga-verify verify \
  -input ../shark-ga-staging/batch-1 \
  -out-dir ../shark-ga-runs/batch-1-init \
  -baseline ../shark-ga-runs/batch-1-golden.json \
  -update-baseline \
  -parity=true
```

`ga-verify` 内部对每个文件自动执行四条强制检查：
1. **数据集覆盖度分类**：自动识别 `pcap` / `pcapng` 封装、时间戳倒流次数（`clock_reversals`）与 Snaplen 截断率（`truncation_ratio` 超过 50% 自动标为 `l2-l4-truncated-headers`，仅考核传输层与流表稳定性，不计入 L7 识别率分母）。
2. **即时与延迟解码等价 + 借用切片安全**：在延迟解码（`WithProtocolDeferred(true)`）回放结束后立即将输入缓冲清零（`clear(scratch)`），再对比 `GetFields()`、`VisitFields()` 与即时解码结果，拦截任何零拷贝借用越界或悬垂引用。
3. **`Scan` 轻量视图等价**：逐事件核对 `shark.Scan` 与 `shark.Analyze` 的 `ID`、`FlowID`、`TransactionID`、`ResponseTo`、`Offset`、`Status`、`Raw` 与 `Fields()`。
4. **单核与多核并发等价**：核对 `workers=1` 与 `workers=4` 的总事件数、各协议解码数、诊断计数及闭合 `FlowRecord`（含 `CommunityID`）集合完全一致且 `CallbackPanics == 0`。

**止损规则**：只要 `summary_report.json` 中 `overall_passed` 为 `false`（出现 panic、回放报错或内部四路不一致），无需进入外部引擎对账，直接跳至第四步剥离该文件修复内部一致性缺陷。

### 第三步：外部双引擎交叉对账与差异分诊（Zeek + tshark Triage）

内部四路自洽全绿后，将 `ga-verify` 导出的 `flows.jsonl` 与外部参照系对账：

```sh
# 若数据集未自带 conn.log，先用本地 Zeek 生成（推荐启用 CommunityID 插件；未启用时工具自动回退五元组匹配）
# (cd ../shark-ga-runs/batch-1-zeek && zeek -Cr ../../shark-ga-staging/batch-1/sample.pcap)

# 运行 Shark vs Zeek 会话级协议识别对账
./bin/ga-verify reconcile \
  --shark-flows ../shark-ga-runs/batch-1-init/flows.jsonl \
  --zeek-conn ../shark-ga-staging/batch-1/conn.log \
  --capture-name sample.pcap \
  --output ../shark-ga-runs/batch-1-init/triage_tickets.json
```

打开 `triage_tickets.json`，按工单类别与下钻命令进行分诊仲裁：

| 工单类别 | 含义 | 下钻与仲裁动作 |
| :--- | :--- | :--- |
| `MISSING_FLOW_IN_SHARK`（P0） | Zeek 记录了应用层会话，但 Shark 流台账中完全缺失该流 | 用 `tshark -r FILE -Y "ip.addr==X"` 检查外层链路或隧道头（如 PPPoE、VXLAN、GRE、双层 VLAN）是否未被 `pcaputil/capture_*.go` 解封装 |
| `ADMISSION_DRIFT_MISSED_BY_SHARK`（P0/P1） | 双方都建了流，Zeek 识别出服务协议，Shark 解码数为 0（若伴随 `shark_diagnostics` 则为 P0） | 检查该流是否为缺失握手的 Midstream 中段流或非标端口流；用 `./bin/pcap-inspect -read FILE -protocol PROTO -rows 50` 查看诊断原因 |
| `PROTOCOL_CLASSIFICATION_CONFLICT`（P1） | 同一条流上 Shark 与 Zeek 判定的应用层协议不一致 | 用 `tshark -r FILE -T pdml` 核对原始载荷字节：若属外部启发式误报而 Shark 严格校验拒绝，记为预期边界；若属 Shark 误判或漏剥离载体层，立项修复 |

### 第四步：最小切片剥离与四层代码归位修复（Slice & Fix）

拿到确认需修复的故障五元组或帧区间后，**严禁在百兆原包上反复跑单测**，先剥离出小于 50 KB 的最小复现包：

```sh
# 按故障五元组从大包剥离单条会话，并可选开启 --anonymize-ipv4 脱敏地址并重算校验和
./bin/ga-verify slice \
  --input ../shark-ga-staging/batch-1/sample.pcap \
  --output ../shark-ga-slices/issue-smb-compound.pcap \
  --transport tcp \
  --endpoint 192.168.1.10:51235 \
  --peer 192.168.1.20:445 \
  --anonymize-ipv4
```

（注：输入为 `.pcapng` 时，先执行 `editcap -F pcap in.pcapng tmp.pcap` 或直接用 `tshark -r in.pcapng -Y "tcp.stream==N" -w slice.pcap` 提取。）

随后严格按根因归位到对应架构层修改代码并补充单元测试：

| 故障根因层级 | 允许修改的代码目录 | 必须配套的验证动作 |
| :--- | :--- | :--- |
| L2–L4 链路/隧道解封装、IP 分片、TCP 重组与乱序重传 | `pcaputil/capture_*.go`、`pcaputil/reassembly*.go` | 补充 `pcaputil` 重组/隧道单测，严禁在应用层协议代码里硬编码跳过外层字节 |
| 会话准入守卫、流式粘包分帧、Midstream 恢复与缺口重同步 | `pcaputil/bin_parser_*.go`、`pcaputil/protocol_*.go` | 补充 `shark.NewSession` 单测；数据不足必须返回 `NeedMore`，非法载荷明确归入诊断/拒绝，禁止产生脏字段假阳性 |
| 单消息字段偏移、变长编码、YAML 规则或原生快速计划 | `bin-parser/rules/**/*.yaml`、`bin-parser/parser/structured_*.go` | 修改 YAML 后**必须立即运行 `go generate ./bin-parser/rules`**；若存在原生结构化快速计划，须保证与规则路径输出一致 |
| CLI 显示过滤（`-Y`）、`--stats` 统计加速路径、TUI 或对象导出 | `sharkcli/`、`cmd/shark/` | 补充 `sharkcli` 回归测试，确保 `--stats` 快速路径与展示路径计数完全一致 |

### 第五步：三级防回退回归与基线刷新（Three-Tier Regression）

代码修复完成后，必须依次通过三级回归漏斗，防止“修好新包、搞坏老契约或拖垮吞吐”：

1. **L1 — 提交与 PR 必跑门禁（30 分钟内完成）**：
   ```sh
   # 1. 确认规则归档无遗漏更新且无 yaklang 主仓依赖
   go generate ./bin-parser/rules
   git diff --exit-code -- bin-parser/rules/rules.tar.zst
   go vet ./...

   # 2. 跑通核心协议下游字段契约、内部多路等价性与并发竞态检测
   go test -count=1 ./testdata/enterprise-traffic-analysis ./cmd/ga-verify
   go test -race -count=1 . ./match ./ruleexpr ./bin-parser/parser/base ./bin-parser/parser/stream_parser ./sharkcli ./cmd/ga-verify
   go test -count=1 -timeout 30m ./...

   # 3. 校验历史封版语料完整性，并对修复涉及的解析器跑至少 30 秒 Fuzz
   go run ./internal/trafficfixture/cmd/corpus verify
   go test -run '^$' -fuzz '^Fuzz' -fuzztime 30s ./ruleexpr
   ```
   同时将修复问题抽象为最小 Go 合成用例（或可合法分发的净室微型切片）写入对应 `*_test.go`（若攒满一批净室切片，封装为新版本归档注册进 `bin-parser/testdata/corpus-batches/index.json`）。

2. **L2 — 批次与每日生产暂存池黄金基线回归（Nightly Golden Digest）**：
   在已锁定的全部公开暂存批次上重跑 `ga-verify`（不带 `-update-baseline`）：
   ```sh
   ./bin/ga-verify verify \
     -input ../shark-ga-staging/batch-1 \
     -out-dir ../shark-ga-runs/batch-1-verify \
     -baseline ../shark-ga-runs/batch-1-golden.json
   ```
   - 若报告 `Regressions`（任何已识别协议解码数下跌、闭合流数量变化、诊断错误上升或出现 panic），**禁止合入**并回查修复副作用。
   - 若仅报告 `PositiveGains`（目标协议解码数按预期增长）且人工抽检字段正确，执行 `-update-baseline` 将新水位锁定为下一轮黄金基线。

3. **L3 — 双周 / RC 候选版吞吐与长稳压测（Pre-GA Soak Gate）**：
   每个双周迭代末或签发 RC 标签前，运行仓库基准对比命令与大包连续回放：
   ```sh
   go test . -run '^Test(Scan|EnterpriseViews)$' -cpu 1 -benchmem -benchtime=600ms -count=5 \
     -bench '^Benchmark(EnterpriseReplay|EnterpriseDeferred|EnterpriseScan|OtherReplay|OtherScan|DNSReplay|DNSScan)$'

   ./bin/pcap-inspect -read ../shark-ga-staging/batch-3/maccdc2012_00000.pcap \
     -workers 4 -cpu-profile /tmp/shark-rc.pprof -report /tmp/shark-rc-report.json
   ```
   检查 `Allocated B/packet`、`Allocs/packet` 与 `Frame Mbit/s` 相较上一版无超过 5% 的未解释退化，且大流量下无内存持续爬升泄露。

## 4. GA 正式发布准出核查清单（Sign-Off Checklist）

当 Batch 1 至 Batch 3 公开混合流量集全部跑通，且连续两个迭代周期满足以下五项量化指标时，方可签发 GA 正式版本：

| 序号 | 准出核查项 | 验收标准 |
| :--- | :--- | :--- |
| 1 | 零崩溃与内存边界安全 | 全量公开暂存池（含畸形包与 200 MB+ 混合大包）重放 `0` panic、`0` data race；`ga-verify` 借用字段擦除缓冲测试 100% 通过；压满 65,536 流上限时正常按 `resource-limit` 驱逐且无 OOM |
| 2 | 内部四路与多核严格等价 | 全量暂存池在即时 `Analyze`、延迟 `Analyze`、`Scan`、`--stats` 快速统计及 `1/4 workers` 下 `Parity.Passed` 达 100% |
| 3 | 下游字段契约与外部对账收敛 | `core_protocol_contract_test.go` 与 `corpus verify` 100% 通过；Batch 1–3 与 Zeek/tshark 对账产出的 P0 级漏流与协议误判工单全部清零（预期拒绝项均已文档化） |
| 4 | 吞吐与单包分配基线稳定 | CI 核心混合流量基准（`EnterpriseReplay`、`EnterpriseScan`、`EnterpriseStatistics`）吞吐与 `Allocs/packet` 相较基线退化不超过 5%，无新增长尾协议 CPU 尖刺 |
| 5 | 独立构建与跨平台交付 | 零 `yaklang/yaklang` 依赖，`rules.tar.zst` 与 YAML 源码严格一致，`shark`、`pcap-inspect`、`pcap-load`、`ga-verify` 在 Linux、macOS、Windows 下编译与审计全绿 |
