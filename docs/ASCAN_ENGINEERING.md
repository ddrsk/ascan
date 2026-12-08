# 我如何用 Go 实现 AScan 的流式任务与断点恢复

**Acl0** · AScan 作者 · [GitHub 原始仓库 ddrsk/ascan](https://github.com/ddrsk/ascan)

我写 AScan 是为了让授权内网的资产盘点可以分阶段执行，也能在任务中断后继续。做端口盘点时，主机数和端口数相乘就是待处理的任务数。一旦先把这些组合全部塞进内存，任务还没开始，调度器就可能已经吃掉了大量内存。改成按需生成以后，又有一个问题。工作协程可以乱序完成，续跑时究竟应该回到哪里？

## 先让执行计划可以检查

AScan 按内置默认值、Profile、配置文件、CLI 显式参数的顺序合并配置，越靠后的值优先级越高。这里的「显式」很重要。Go 的 flag 有默认值，如果把每个解析出来的值都当成用户指定的值，配置文件里的设置也会被覆盖。AScan 用 flag 访问记录区分显式传入的参数，并在计划里按组展示来源。从终端看到的并发、超时和输出设置就可以追溯到对应的配置层。 [参数解析](https://github.com/ddrsk/ascan/blob/main/internal/config/flag.go) · [配置来源](https://github.com/ddrsk/ascan/blob/main/internal/config/source.go)

下面用文档示例地址查看生效计划。`-sp` 打印完计划就退出。

```sh
ascan -target 192.0.2.10 -profile quick -threads 8 -sp
```

计划确定之后，命令行和 Go SDK 都通过流水线编排工作。常规资产盘点依次得到存活主机、开放端口、服务和 Web 资产。每个阶段实现 `Name` 和 `Run`，通过共享上下文交接配置、结果和运行状态。流水线在阶段前后检查暂停或停止状态。端口和服务是不同的记录，后续阶段可以沿用已有端点，再补上协议识别和 Web 元数据。 [阶段接口](https://github.com/ddrsk/ascan/blob/main/internal/pipeline/stage.go) · [流水线](https://github.com/ddrsk/ascan/blob/main/internal/pipeline/pipeline.go) · [Go SDK](https://github.com/ddrsk/ascan/blob/main/pkg/ascan/ascan.go)

## 把主机和端口的乘积变成迭代坐标

以回归测试里的输入为例，2,540 台主机和 65,535 个端口会产生 **166,458,900** 个任务。若每个任务结构按 24 字节估算，一次性存下任务就要约 3.72 GiB，还要加上切片等开销。任务数可以直接用乘法计算，逐条保存它们对进度统计没有帮助。

`taskIterator` 保存去重后的主机和端口列表，再用 `hostIdx` 和 `portIdx` 两个下标表示待生成的组合。`taskBatchScanner` 每次最多生成一批，调度器消费完再取下一批。设主机数为 H、端口数为 P、批大小为 B，任务生成阶段的空间开销随 O(H + P + B) 增长。完整遍历仍会产生 H × P 个任务，结果收集也会占用内存，所以这个空间分析只针对任务生成。项目里的回归测试在内存中消费全部组合，核对总数并采样堆占用。 [迭代器实现](https://github.com/ddrsk/ascan/blob/main/internal/portscan/task_iterator.go) · [内存回归测试](https://github.com/ddrsk/ascan/blob/main/internal/portscan/task_iterator_memory_test.go)

## 续跑时重放没做完的批次

下标只有放回原来的任务空间才有意义。例如端口列表的顺序变了，同一个 `portIdx` 就可能指向别的端口。因此 SQLite 里保存两类信息。一类是任务空间快照，包含主机列表、端口顺序和对应指纹。另一类是批次检查点，记录迭代坐标和累计进度。恢复时先检查任务空间的一致性，再从保存的坐标继续。

批内任务可以乱序完成。如果一批发出了 100 个任务，只完成 70 个，仅凭计数无法知道该跳过哪些任务。执行被中断时，AScan 把坐标退回到这批的起点。续跑可能重复处理其中一部分，但可以覆盖还没做完的任务。这个取舍也适用于文件导入、批量校验等支持续跑的任务。只有整批完成时，才把下一批的起点当作安全的恢复位置。 [恢复状态](https://github.com/ddrsk/ascan/blob/main/internal/portscan/resume.go) · [批次调度](https://github.com/ddrsk/ascan/blob/main/internal/portscan/portscan.go)

## 报告里保留资产身份和检查状态

结果收集器用「主机 + 传输协议 + 端口」标识端口和服务。同一台机器上的 TCP 53 和 UDP 53 是两条记录。再次收到同一服务的记录时，收集器会合并缺失字段，保留更完整的服务信息。Web 阶段则在基础 HTTP 信息上做指纹识别，采集标题、状态码等元数据。外部指纹规则加载失败时，可以降级到内嵌规则。 [结果收集器](https://github.com/ddrsk/ascan/blob/main/internal/result/collector.go) · [Web 识别阶段](https://github.com/ddrsk/ascan/blob/main/internal/webscan/stage.go)

还有一种信息不会出现在端口或服务条目里，那就是检查是否完成。如果部分检查超时或没有完成，报告会显示相应状态。复核时，我会同时看资产记录和执行状态，这样才能区分「检查已完成，未发现风险」和「还需要补查」。 [报告状态回归测试](https://github.com/ddrsk/ascan/blob/main/internal/report/incomplete_test.go)

如果你也在做 Go 批处理或内部资产盘点，AScan 的迭代器和检查点实现可以一起读。欢迎到仓库交流你遇到的中断恢复、内存占用和报告归并问题。转载这篇文章时，欢迎保留作者 **Acl0** 和项目原始链接。 [查看 AScan 源码、给项目点 Star 或提交 Issue](https://github.com/ddrsk/ascan)
