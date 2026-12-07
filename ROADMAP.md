# AScan ROADMAP

> 更新日期：2026-12-07。后续修复、优化、重构以本文件为执行依据。
> 本轮完成框架巡检，并修复 R1-01、R1-02（部分）、R1-05、R1-10（部分），修复记录见 §2.1；其余条目保持待处理。历史阶段“已实现”不等于当前版本“已验收”。

## 1. 定位与边界

AScan 面向授权内网的大量资产扫描，以 CLI 为主，优先保证范围准确、扫描稳定、结果可信、中断可恢复、报告易读。

- 主入口：`cmd/ascan/main.go`；SDK：`pkg/ascan`。
- 基础链路：Discovery -> PortScan -> ServiceScan -> WebScan -> VulnScan -> 汇总/落盘；WebPoc、Nuclei、本地插件及受控利用按配置接入。
- 保留现有 Web 标题、状态码、指纹、轻量 POC、弱口令和风险端口能力，先修贯穿主链路的问题，不继续堆插件数量或扩大字典。
- 不恢复 WebUI，不建设远程节点、多租户或管理平台。SYN 仍不作为稳定主链路。
- 本地高风险与利用能力保持显式授权；不以绕过锁定、设备限速或防护策略作为提速方案。
- 借鉴 fscan 的成熟思路，但必须适配扫描级配置、上下文、结果和资源管理。本次目录检查未见旧文档所述的 `fscan/` 参考目录，不将其当作当前依赖或验收前提。
- 原则上不增加顶层参数；优先沿用 profile、配置文件和已有参数组，`-sp` 应展示最终实际生效配置。

## 2. 当前基线

历史 P0-P14 压缩归档如下，不再逐次罗列修改流水账，也不保留“待加固已清零”等结论。

| 领域 | 现有代码基础 | 尚不能据此保证 |
| --- | --- | --- |
| CLI/配置 | profile、配置文件、分组帮助、计划输出、项目名 | CLI/SDK/恢复配置完全一致 |
| 探活/端口 | 多种探活、流式端口任务、增量分级、批次、自适应并发、黑洞退避、连接闸门 | 全链路资源上限、完整范围、不漏报及现场吞吐 |
| 任务控制 | SQLite 任务/日志/进度/checkpoint、暂停/恢复入口 | 跨进程恢复结果守恒、多网段 checkpoint 正确 |
| 识别/插件 | 服务识别、WebTitle/status、FingerprintHub/favicon/wappalyzer、原生与兼容插件 | 所有路径遵循代理、取消、筛选和异常隔离 |
| 输出 | 终端及 TXT/JSON/CSV/HTML/XLSX、网段汇总、SQLite 明细 | 多种输出结论一致、落盘失败可见、重复保存幂等 |
| SDK | Start/Wait/Stop/Pause/Resume、结果过滤与回调 | 与 CLI 等价、多扫描隔离、结果增量更新完备 |

### 本轮审查与验证

审查覆盖根模块的 `cmd/`、`Common/`、`internal/`、`pkg/`，并核对现有测试、README 与旧 ROADMAP。重点追踪目标解析、调度、网络出口、超时取消、插件执行、恢复、结果聚合和持久化。

| 验证 | 本轮结果 | 证据边界 |
| --- | --- | --- |
| `go test -buildvcs=false -count=1 ./...` | 通过 | 仅代表现有根模块测试通过 |
| `go vet -buildvcs=false ./...` | 通过 | 不代表无运行时缺陷 |
| `go build -buildvcs=false -o <临时目录>/ascan-audit.exe ./cmd/ascan` | 通过 | 未覆盖现有发布文件，未启动 EXE |
| 6 个临时隔离见证测试 | 均复现预期缺陷 | 显式端口误报、协议去重冲突、服务合并、排除规则、内联端口丢失、SDK 配置 |
| UDP 本地并发响应专项 `-race` | **失败，发现数据竞争** | 16 个响应被接收，本次共享列表仅留下 5 条；条数依调度变化 |

见证测试使用临时目录和 Go overlay，不加入产品源码；“见证测试通过”表示问题复现成功，不能作为修复验收。竞争检测单次使用 `-ldflags=-linkmode=external`，未修改全局 Go 配置。

未读取实际资产清单或扫描结果数据库，未扫描真实网段，未执行高风险插件，未更改安全软件设置。本轮没有验证已发布 EXE 与当前源码一致，也没有完成依赖漏洞专项审计或真实网络性能验收。

### 2.1 本轮修复（2026-12-07，均待验收）

| 编号 | 修复内容 | 位置 | 验证 |
| --- | --- | --- | --- |
| R1-01 | 显式 `host:port` 不再直接写入开放结果：先走统一拨号（代理/接口/连接池/超时），仅真正连通的端点写入 OpenPorts 与 Collector；关闭端点不报开放，超时明确告警且不计开放。 | `internal/portscan/portscan.go:mergeExplicitHostPorts` | `TestHostPortMerge`（回环真实监听 + 已释放端口） |
| R1-02（部分） | 命令行内联 `host:port` 保留端口（不再只取冒号前主机）；`-eh` 排除同时覆盖普通主机与文件和内联中的 host:port；端口区间先收敛到 1-65535 再展开，异常区间快速返回；IPv6 CIDR 明确拒绝，不再经 `ipToInt` 变成 0.0.0.0 网段。 | `internal/config/parse.go` | `TestParseTargetsInlineHostPort`、`TestParseTargetsExcludesEndpoints`、`TestParsePortsRejectsHugeRangeQuickly`、`TestParseCIDRRejectsIPv6` |
| R1-05（部分） | 16 个 UDP worker 不再无锁 append 共享切片，结果由主 goroutine 统一合并；预算 ctx 覆盖排队、拨号、读包与重试；预算耗尽后未开始任务不再执行，并标记 IncompleteChecks（partial），保留已有结果。 | `internal/portscan/udp_stage.go`、`udp_scan.go` | `TestUDPStageBudgetExhausted`、`TestUDPStageCancelResponse`、`TestUDPStageProtocolSeparation`、`TestHostPortMerge` |
| R1-10（部分） | `result.Result` 增加 `Protocol` 并参与 PORT/SERVICE/VULN 去重键，TCP/UDP 同端口结果不再互相吞掉；`Results()` 返回 Result 与 Details 的独立快照，避免合并回写污染已交付数据；UDP 结果在输出 Details 中带 `protocol=udp`。 | `internal/result/result.go`、`collector.go` | `TestCollectorKeepsTCPAndUDPSamePort`、`TestCollectorResultsAreSnapshots`，全量 `internal/result` 测试 |

同一轮清理：删除未被引用的重复指纹库 `internal/service/nmap-service-probes.txt`（与 `portfinger/` 版本逐字节相同，且只有后者被 `go:embed`）、游离的破坏性工具 `cmd/rm`、构建产物 `ascan_v2.3.exe`、运行期状态缓存 `update_state.json`。扫描清单 `ips.txt` 与历史结果 `result.*`、`full.*`、`ascan.db` 按 R2-03 约定保留。

已知环境限制：`github.com/tomatome/grdp/protocol/pdu` 间接引用需要 cgo 的 `grdp/plugin`，在 `CGO_ENABLED=0` 或未安装 gcc 的 Windows 环境无法构建 `cmd/ascan`、`pkg/ascan` 与 `internal/vuln/plugins`；本轮全量测试的这三个包为 setup failed，其余包全部通过。该限制尚未修复，不归入上述条目验收。

## 3. 优先级与状态

- **P0**：可能破坏已有数据，或违背用户指定的网络出口边界，优先阻断。
- **P1**：影响扫描范围、结果准确性、任务生命周期、并发安全或明确参数行为。
- **P2**：性能、易用性、工程治理及兼容性收敛；不抢占 P0/P1 修复。
- 状态只有：待处理、进行中、待验收、已验收。除 §2.1 标注“待验收”的条目外，下面其余为**待处理**。
- 证据标记：“已复现”为本轮最小用例确认；“代码确认”为当前分支存在明确问题路径；“待实测”为风险或优化方向，不能当成已经发生的现场事故。
- 下列编号固定保留。后续“修复 P1”指完成该级全部条目，不再与历史 P1 阶段混用。

| 编号 | 优先级 | 事项 | 证据 |
| --- | --- | --- | --- |
| R0-01 | P0 | 恢复前截断输出、旧结果与配置未完整回放 | 代码确认 |
| R0-02 | P0 | 代理失败直连及部分链路绕过代理 | 代码确认 |
| R1-01 | P1 | 显式 host:port 未验证便记为开放 | 已复现 |
| R1-02 | P1 | 目标/端口解析、排除与范围完整性 | 已复现 + 代码确认 |
| R1-03 | P1 | 多网段 checkpoint 命名空间、恢复计数及阶段断点 | 代码确认 |
| R1-04 | P1 | 取消/超时贯穿与中断收尾竞争 | 代码确认 |
| R1-05 | P1 | UDP 并发结果丢失及预算失效 | 已复现 + 代码确认 |
| R1-06 | P1 | 未执行、降级、未完成被当成成功或阴性 | 代码确认 |
| R1-07 | P1 | 调度器分支未遵守显式插件选择 | 代码确认 |
| R1-08 | P1 | 插件内部工作线程缺少 panic 隔离 | 代码确认 |
| R1-09 | P1 | Common 全局状态及并行 SDK 扫描隔离 | 代码确认；串扰场景待实测 |
| R1-10 | P1 | 协议标识、服务合并与结果快照一致性 | 已复现 + 代码确认 |
| R1-11 | P1 | 落库/导出错误吞没、成功状态过早及重复保存 | 代码确认 |
| R1-12 | P1 | 全链路并发、速率、预算及实际执行计划一致性 | 代码确认；规模影响待实测 |
| R1-13 | P1 | 认证协议兼容、错误分类及检查覆盖率 | 代码确认 + 待实测 |
| R2-01 | P2 | SDK 配置与结果合同对齐 | 已复现 + 代码确认 |
| R2-02 | P2 | 大批量性能、内存与早期 Web 反馈 | 代码确认 + 待实测 |
| R2-03 | P2 | 发布可追溯、输出安全和文档一致性 | 待治理 |
| R2-04 | P2 | 重复实现及兼容插件的按需收敛 | 待评估 |

## 4. P0：先保护数据与网络边界

### R0-01 恢复不能破坏已有数据

- **位置**：`cmd/ascan/main.go` 的 collector 初始化与 resume 分支；`internal/output/writers.go` 的截断式文件打开；`internal/portscan/resume.go`；`pkg/ascan/ascan.go:Resume`。
- **问题**：输出文件在恢复记录校验前已打开并截断，错误的恢复 ID 也可能损坏旧输出。恢复主要加载主机与迭代坐标，没有将旧开放端口、服务、Web 资产和漏洞重新注入后续链路；CLI/SDK 的端口等配置仍依赖本次参数。已扫完的端口阶段可能不再产生目标，后续阶段空跑。
- **处理**：先校验恢复记录、配置和可写路径，再创建新输出；保留旧文件。持久化可恢复的规范配置及结果，按稳定键回放和去重；检查配置/字典摘要，不在快照中泄露明文凭据。不能兼容的旧断点应明确拒绝或说明重扫范围。
- **验收**：错误 ID/配置冲突不改变原文件；端口阶段中途与刚结束时跨进程恢复均能继续识别/检查；中断三次后端口、服务、漏洞和最终导出与单次扫描守恒，无静默丢失。

### R0-02 代理配置必须约束整个扫描

- **位置**：`cmd/ascan/main.go` 的代理自检；`internal/discovery/discovery.go`；`internal/portscan/portscan.go:probeSubnets`；`internal/service/service.go`；`internal/fingerprint/engine.go`；`internal/webscan/active_fingerprint.go`、`probe.go`、`poc/executor.go`。
- **问题**：代理自检失败自动降级直连；探活、子网预筛、服务识别等存在独立直连拨号。Web 主探测已有 ProxyDialer，不代表主动指纹与 Web POC 已继承 SOCKS5 路由；部分原生/兼容插件仍各自建立连接。
- **处理**：统一扫描级拨号、代理、接口绑定和连接预算。显式代理失败默认停止或标记未完成，不能静默直连；不支持代理的 ICMP/UDP/协议路径应明确跳过或拒绝。将 DNS 解析、跳转与外部进程的出口约束纳入核对。
- **验收**：用假代理记录每个阶段连接，失效代理下不得出现直连目标；HTTP/SOCKS5、主动指纹、服务与插件分别验证。代理不支持的能力在计划和覆盖摘要中可见。

## 5. P1：保证扫描与结论可信

### R1-01 显式端口也必须实际验证

- **位置**：`internal/portscan/portscan.go:mergeExplicitHostPorts`、`runBatchAdaptiveBH`。
- **问题**：显式目标直接进入 OpenPorts/Collector，后续 knownOpen 又跳过连接检查；关闭端口也会被列为开放及风险暴露。本轮已用关闭的本地端口复现。
- **处理**：把“用户指定目标”和“已验证发现”分开；显式端口走统一拨号、去重、排除、代理与预算。
- **验收**：关闭目标无开放结果，开放目标只验证/输出一次；显式与范围输入重叠时不重复；旧测试不能再断言“输入即开放”。

### R1-02 输入范围不能静默改变

- **位置**：`internal/config/parse.go:ParsePorts/ParseTargets/parseSubnet8/readIPFile`。
- **问题**：内联 host:port 丢失端口；排除规则仅作用于普通 hosts，遗漏文件中的 host:port，均已复现。`/8` 隐式随机抽样，不等于完整网段；IPv6 与首个冒号拆分、IPv4 整数展开不兼容。文件打开/逐行读取错误可能被忽略；异常巨大端口区间先循环再筛选，可能长时间不返回。
- **处理**：统一结构化目标解析及主机/端口排除，严格校验数值和范围再迭代；显式区分完整范围与抽样。超大范围应流式处理或清楚拒绝，不能偷偷抽样；暂不支持的 IPv6 明确报错，不扩展成新的 IPv6 扫描工程。
- **验收**：混合 IP/CIDR/范围/域名/host:port/文件及重叠排除的任务集合精确匹配；坏行、缺失/过长文件行、非法或超大端口范围可诊断且快速退出；计划展示实际覆盖语义。

### R1-03 checkpoint 必须对应同一个任务空间

- **位置**：`internal/pipeline/concurrent.go:Run`；`internal/portscan/resume.go`；`portscan.go:saveCheckpointWithIterator`；`internal/vuln/vuln.go:runWithScheduler`。
- **问题**：并行子网共用 scanID 和阶段名，TaskSpace、坐标及进度会交错覆盖，恢复可能拼接不同子网的快照。PrepareResumeTaskSpace 先写新快照再读旧记录；坐标保存缺少恢复端读取的部分计数字段。漏洞阶段读全局最新 checkpoint，可能被其他阶段记录遮蔽。
- **处理**：断点增加任务空间版本、阶段与子网作用域；快照/坐标原子匹配，先校验再写；保存必要累计计数，阶段独立恢复。Web/POC 的记录还需真正接入读取与续扫，不能仅“写了 checkpoint”。
- **验收**：多子网交错完成、异常退出及三次恢复后无漏扫/重复结果；全局进度单调且总数正确；不完整批次只重放未提交范围，不能借错误断点跳过任务。

### R1-04 取消、超时与收尾只有一个出口

- **位置**：`internal/discovery/discovery.go`；`internal/pipeline/pipeline.go`；`internal/service/service.go:probeWithEngine`；`internal/fingerprint/engine.go`；`internal/vuln/plugins/ssh_v2.go:attemptKeyAuthV2`；CLI 信号处理与 SDK 的 `mapRunError`。
- **问题**：部分拨号、系统 ping、完整指纹和 SSH 密钥路径未贯穿取消；阶段边界只查控制状态不足以识别父上下文超时。CLI 收到信号后取消并立即聚合/关库/退出，未等待扫描工作结束，可能与正常收尾竞争；SDK 将 deadline 映射为无错误的分支需要纠正。
- **处理**：区分连接、插件、阶段和整任务预算；所有阻塞操作继承扫描上下文。统一一次性收尾：停止派发、取消、等待有界退出、提交结果/断点、关闭输出、更新最终状态；说明无法即时取消的库调用。
- **验收**：各阶段暂停/停止/父超时均在约定窗口内返回；SIGINT 不重复关闭、不并发读写报告、不丢已提交结果；超时不能被解释成主动停止或正常完成。

### R1-05 UDP 不能并发丢结果或超预算继续跑

- **位置**：`internal/portscan/udp_stage.go:runUDPStage`；`udp_scan.go:ScanPort`。
- **问题**：16 个 worker 无锁追加同一个 OpenPorts 切片，已触发竞争并观察到丢条目。独立 budgetCtx 只约束派发，worker 用的是父 scanCtx；底层 UDP 重试未使用上下文，预算耗尽后仍可继续等待，返回值也没有表达未完成状态。
- **处理**：单独汇集结果或同步写入；预算贯穿排队、拨号、收包和重试；控制状态及时取消；明确 planned/attempted/completed/skipped 与部分完成原因。与 R1-10 一起修复协议身份。
- **验收**：多本地 UDP 服务同时回应时结果不丢且 `-race` 通过；暂停/停止/预算到期有界收尾；无响应不等于确认关闭，不影响 TCP 已有结果。

### R1-06 “未发现”必须有检查覆盖依据

- **位置**：`internal/webscan/stage.go:finishWebScan`；`poc_stage.go:Run/runPocBatch`；`internal/aggregator/aggregator.go`；CLI/SDK 最终状态计算。
- **问题**：Web 逐目标失败与阶段返回成功不等价；Web POC 降级停止剩余资产仍 return nil，未贯穿整任务 incomplete。最后一批阶段超时可能未复查 stageCtx，completed=end 也可能把未派发资产算完成；禁用检查时，零命中汇总容易写成“未发现漏洞或弱口令”。
- **处理**：统一 completed/partial/failed/paused/stopped 及 skipped/not-applicable 等覆盖语义；实际提交数驱动进度，独立记录未执行、预算跳过、异常和认证拒绝。未知非 Web 端口探测失败与显式 URL 失败需区别处理。
- **验收**：全部显式 URL 超时、POC 连续降级、末批取消、UDP 预算耗尽及禁用弱口令/POC 时，终端、文件、DB 与 SDK 结论一致，不给出“全部检查无风险”的暗示。

### R1-07 显式插件参数必须在所有执行分支生效

- **位置**：`internal/vuln/vuln.go:Run/runWithScheduler/resolvePlugins`；`internal/scanopt` 的插件分级表。
- **问题**：存在 Scheduler 且 POC 未禁用时直接进入分级路径，绕过 ScanMode 的 resolvePlugins；例如指定 `-m mysql` 仍可能执行默认分级中的其他匹配插件。注册表、分级表与实际可达插件还需核对。
- **处理**：先计算唯一的有效插件集合，再交给调度器；所有分支遵循同一选择/禁用/风险门控规则，计划打印实际集合。
- **验收**：使用记录型假插件验证 `-m`、禁用开关、profile、配置文件各组合；未选择插件不调用，选择插件多主机同端口不漏执行，计划与执行一致。

### R1-08 工作线程异常不能击穿进程

- **位置**：`internal/vuln/plugins/brute_v2.go`、SSH/MySQL 自建工作池；`internal/vuln/vuln.go:runPluginTask`；Web/POC 的并发回调。
- **问题**：调度器外层 recover 只能捕获其所在 goroutine 的 panic，不能隔离插件内部另起线程的异常；有界等待也不等于后台工作已经停止。
- **处理**：在工作线程入口隔离 panic，转成带插件/目标的错误，统一回收和传播；禁止超时任务在最终结果关闭后继续提交，明确拖尾统计。
- **验收**：注入内部 panic/超时/迟到回调，扫描进程仍存活、结果标 partial、其余任务继续；无泄漏、无关闭后写入、无错归到其他扫描的发现。

### R1-09 隔离扫描级状态，不能只迁移插件函数

- **位置**：`Common` 全局配置/上下文；`internal/vuln/vuln.go` 的 SetScanContext；`internal/vuln/plugins/legacy_bridge.go:enterLegacy`；SDK Start。
- **问题**：SDK 可同时启动扫描，但 Common.ScanContext 仍进程共享；兼容桥配置指针变化时重新同步 Common，可能与旧任务读取交叠，collector/logger/scanID 也受影响。代码存在串扰路径，本轮未做两个真实扫描的串扰复现。
- **处理**：依赖随 PluginContext 传递；尚未隔离的兼容链路先明确限制不兼容的并行扫描，不能宣称线程安全。原生化按实际依赖隔离验收，不以函数名 v2 结项。
- **验收**：两个扫描使用不同字典、超时、代理和收集器，取消其中之一不影响另一个；拖尾结果不能跨 scanID；专项竞争检测通过。

### R1-10 结果身份、服务升级与快照要一致

- **位置**：`internal/result/collector.go:addOrMergeLocked/mergeResultDetails/Results`；`internal/aggregator` 的端口/服务模型；输出转换。
- **问题**：PORT 去重只有 host:port，TCP/UDP 同号结果被合并，已复现。服务先双向填空再比较完整度，旧 http/port_guess 可压住新 https/实测结果，已复现；增量文件与内存可能保留不同身份。Results 浅拷贝共享 Result/Details，后续合并可能修改已交给消费者的数据。
- **处理**：统一 host/protocol/port 稳定键；以证据来源和置信度选择规范服务记录，保留补充字段而非互相污染；提供独立快照/增量版本，文件与 DB 使用同一规范结果。
- **验收**：TCP/UDP 同端口同时保留；猜测升级为实测、HTTP 转 HTTPS、标题/状态码补全不丢字段；并发读取无竞争，终端和五类输出与 DB 一致。

### R1-11 落盘失败不能包装成成功

- **位置**：`internal/report/persist.go:SaveReport`；`internal/store/store.go:SaveReport/SaveServiceDetails`；`internal/webscan/poc_stage.go:savePocResult`；CLI 导出收尾。
- **问题**：报告先写最终状态，再分次保存数据且忽略错误；DB 写入降级返回 nil，重复保存使用 INSERT 产生重复行。savePocResult 忽略 Collector.Add 错误仍返回 nil；部分派生报告失败仅记录日志，不能可靠反映到最终状态。
- **处理**：持久化返回结构化错误；结果、状态和断点建立可解释的提交顺序/事务边界；稳定键 UPSERT 或快照替换保证幂等。主输出、派生报告、DB 失败分别可见，保留可恢复结果，不伪造成功。
- **验收**：锁库/只读库/磁盘写失败/关闭 collector/无效导出路径均产生正确状态与退出结果；重复保存和恢复不增加重复资产；不能出现 completed 但报告实际未提交。

### R1-12 并发上限要约束真实网络工作

- **位置**：`internal/pipeline/concurrent.go`；`internal/portscan/portscan.go:newRateLimiter`；`internal/vuln/vuln.go`；插件内部工作池及 `internal/scanopt` 调度元数据。
- **问题**：端口 ConnPool 不能限制所有服务/插件连接；外层插件并发叠加 ModuleThreads，真实连接数可放大。各子网独立限速可能突破用户理解的总速率；部分 tier 超时/权重元数据未贯穿实际执行，配置表不能直接作为保障。
- **处理**：先定义线程数、总连接数、每主机认证数、速率及预算的作用域，再共享扫描级资源限额；排队时间和执行时间分别可观测。清理无效配置或真正接线，不靠加参数解决。
- **验收**：记录型拨号器统计多子网、多服务及插件重试下的峰值连接/请求速率；资源释放、等待取消正确；`-sp`、日志和实测上限一致，稀疏网络不被单纯无响应错误锁死在极低并发。

### R1-13 协议失败不能当成口令检查完成

- **位置**：`internal/vuln/plugins/ldap_v2.go:ldapConnectV2`、`mssql_v2.go:mssqlConnectV2`、`ssh_v2.go:attemptKeyAuthV2`；`internal/credtest`。
- **问题**：LDAP 注册 636 但连接分支未做 TLS；MSSQL 字符串插值 DSN 对分号等口令不安全且 TLS-only 需验证；SSH 密钥路径仍可能以创建 session 判断有效性。部分工作池连续网络错误后提前退出，不能据此断言所有口令已检查。
- **处理**：修复现有协议/参数编码边界，统一认证拒绝、权限受限、协议不匹配、不可达、限流和超时分类；报告实际尝试/未尝试数量与原因。维持单服务预算及锁定保护，不通过扩大字典或无界重试掩盖漏检。
- **验收**：受控验证 LDAP/LDAPS/StartTLS、SSH、FTP、MySQL、MSSQL、Oracle 等的空口令、特殊字符、域账号、TLS-only、低权限、拒绝/限流；成功认证不因无会话/无库权限误报失败，网络故障不能输出完整阴性结论。

## 6. P2：在可信基础上优化

### R2-01 SDK 与 CLI 使用同一配置和结果合同

- **位置**：`pkg/ascan/ascan.go:buildConfig/Finding/drain`。
- **现状**：已复现 SDK 将 CIDR 原样交下游、设置 UDPPorts 但未启用 UDP、显式线程数未设置对应标记。Finding 只含基础字段，缺少 title/status_code/URL/指纹/证据；drain 按指针去重，原对象补全后不会再次通知。
- **方向与验收**：共享目标归一化及配置校验，保留 SDK 明确声明的安全默认差异；支持稳定键/版本化结果更新和独立快照。CLI 与 SDK 对同一受控目标的目标数、有效配置、结果语义一致，回调能收到后续补全。生命周期与隔离先按 R0-01/R1-04/R1-09 修复。

### R2-02 用真实结果差异约束性能优化

- **现状**：流式 host×port 迭代不等于整进程 O(1) 内存。CIDR 展开、Collector、分类输出缓冲、聚合副本仍随输入/结果增长；批次 knownOpen 重建和 SDK 周期性复制全结果存在额外开销。Web 识别仍在端口阶段结束后统一运行。
- **方向**：测量分阶段耗时、峰值内存、有效并发、超时分布、fd/临时端口、吞吐和首个有效结果延迟，再优化索引/增量读取/分批持久化。早期 Web 队列仅在有界、可取消、不抢占端口资源的前提下评估，不承诺本轮接入。
- **验收**：100 IP 全端口与多 C 段，分别测试拒绝为主、过滤为主、慢链路/代理；对比自适应与固定并发及长超时复核的开放结果差异。不得以删任务、跳过稀疏资产、过短超时冒充无损加速，不给无现场证据的固定耗时承诺。

### R2-03 发布与输出可追溯

- **方向**：发布记录版本、源码标识、构建时间、依赖及文件哈希；验证 README/帮助/profile/计划与当前版本一致，清除不存在目录和已过时性能承诺。检查凭据、连接串、日志、临时备份与报告的文件访问权限和泄露边界，脱敏不得改变内部扫描事实；不擅自删除用户清单或历史结果。
- **验收**：临时构建与正式发布可区分，更新后不会把旧 EXE 的现象归到新源码；默认无高风险行为；各输出的敏感字段与文件权限有明确说明和测试。安全软件拦截如实记录，不通过关闭防护完成验收。

### R2-04 按数据收敛重复实现

- **方向**：梳理服务探测/Web 辅助路径、不同调度入口和剩余 legacy 插件，形成实际调用关系；优先移除绕过上下文/代理/结果规范的重复实现。根据拖尾、错误及隔离测试决定原生化顺序，不做大规模无收益重写。
- **验收**：迁移前后受控正负样本与结果格式兼容，默认开关不变；无孤立参数、未接入模块及“注册即宣称可用”的能力，新增依赖经过专项审查。

## 7. 执行批次与结项门槛

按依赖顺序推进，而不是先补功能数量：

1. **数据与边界**：R0-01、R0-02；先补失败用例，再修实现。
2. **目标与结果**：R1-01、R1-02、R1-05、R1-10；保证扫描集合和发现记录可信。
3. **生命周期闭环**：R1-03、R1-04、R1-06、R1-11；验证多网段、多次恢复、异常落盘。
4. **插件与资源**：R1-07、R1-08、R1-09、R1-12、R1-13；验证明确筛选、隔离、取消与协议。
5. **性能与治理**：R2-01 至 R2-04，并完成授权环境复验。

每项结项必须记录“修复位置、对应测试、实际输出、尚存边界”；仅提交代码标为待验收，不能直接标已验收。历史问题复发仍使用原编号追加证据，避免反复生成新阶段号。

### 通用验证

```powershell
go test -buildvcs=false -count=1 ./...
go vet -buildvcs=false ./...
go build -buildvcs=false -o "$env:TEMP\ascan-verify.exe" ./cmd/ascan
go test -race -ldflags=-linkmode=external -buildvcs=false ./...
```

- 优先用回环服务、假拨号器、临时 SQLite 和失败注入建立永久回归；本轮临时见证用例在对应修复时应改成断言正确行为的正式测试。
- PortScan：任务集合、去重、峰值资源、全端口流式生成、黑洞/限速、取消、三次跨进程恢复及结果守恒。
- Web：HTTP/自签名 HTTPS/随机端口、跳转、非 200、慢正文/favicon、中文标题、指纹来源、POC 预算、代理、导出与 DB 一致性。
- 插件：多主机同端口、显式选择、错误分类、内部 panic、晚到结果、协议正负样本、默认风险门控。
- 生命周期/输出：暂停/停止/SIGINT/deadline/写入失败，区分已完成和未完成；验证规范结果、报告、DB、SDK 一致。
- 对受影响路径执行竞争检测，并补 Windows/Linux 平台验证；没有真实平台或协议证据的条目保持待验收。
- 真实网络测试仅在明确授权环境进行，记录覆盖与漏报复核结果；模拟吞吐、单元测试通过和构建通过均不能替代现场性能与准确率验收。

## 8. 文档维护规则

- README 只保留面向用户的用途、安装、参数、示例、输出语义和实测限制。
- ROADMAP 只保留当前基线、待办、验收及简短归档，不追加每轮命令输出和重复总结。
- 修复时就地更新对应编号、状态与一条验证摘要；已验收条目压缩归档，不留下同一事项“已完成/待修复”并存。
- 不新增互相冲突的设计文档，不为整理路线图删除其他文件。本轮仅更新本文件。
