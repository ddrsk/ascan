# 插件开发规范

> 本文档沉淀自原生插件迁移实践（SSH/Redis/MySQL/SMB → LDAP/FTP/Telnet/VNC/MSSQL/PostgreSQL/Oracle/MongoDB/RDP，共 13 个原生插件 + 共享爆破框架 `brute_v2`）。**新增插件必须遵循本规范；旧插件迁移时参照第 9 节清单。**

## 1. 核心原则

1. **插件一律使用 `PluginContext`，禁止依赖 `Common` 全局变量。** `Common` 仅作为历史兼容层存在（经 `legacy_bridge.go` 承接旧插件），新代码引用 `Common.*` 属于回归。
2. **取消贯穿是硬性要求。** 调度器的插件超时、用户 Ctrl-C 必须能传播到插件内部的每一个阻塞点（连接、收发、重试等待、工作循环）。禁止 `context.Background()` 自建超时体系——LDAP 旧版因此成为拖尾统计中唯一稳定拖满超时预算的插件（3/3 轮，最长 3.01s）。
3. **结果必须结构化落盘**，走 `vuln.SaveVuln`（或 `ctx.Collector`），包含 `plugin`、`type`、`detail/evidence` 字段，便于去重和报告展示。
4. **插件不得中断进程**：异常返回 error 或记日志；panic 由执行入口统一 recover。

## 2. PluginContext 结构

定义于 `internal/vuln/vuln.go`：

```go
type PluginContext struct {
    Context    context.Context  // 插件超时控制（调度器注入，必须贯穿插件内部）
    Target     pipeline.ServiceResult  // 目标（Host/Port/Service 等）
    Config     *config.ScanConfig      // 当前任务配置（字典、超时、线程数等）
    Logger     *log.Logger             // 日志（有 ScanID 时自动落库 scan_logs）
    Collector  *result.Collector       // 结果收集器
    Store      *store.DB               // 数据库（需要直接落库时）
    ScanID     int64
    PluginName string
}
```

配置读取建议经 `NewAccessor(ctx)`（`compat.go`），提供 `Timeout()/GlobalTimeout()/ModuleThreads()/MaxRetries()/DisableBrute()/Passwords()/Userdict(protocol)` 等方法，替代旧 `Common.*` 全局变量。

## 3. 插件类型与注册

### 3.1 注册方式

在 `internal/vuln/plugins/register.go` 的 `init()` 中注册：

```go
vuln.Register("mysql", &nativePlugin{
    name:       "mysql",
    ports:      []int{3306, 3307, 13306},
    protocols:  []string{"mysql"},       // 协议匹配优先于端口匹配
    types:      []string{vuln.TypeService},
    capability: vuln.ServiceCapCredential, // 能力元数据，见 3.2
    weight:     3,                         // 资源权重（默认 1）
    desc:       "MySQL 弱口令爆破（go-sql-driver 原生实现，全局取消贯穿，Access denied 不重试）",
    run:        MysqlScanV2,
})
```

### 3.2 能力元数据（capability）

| 常量 | 值 | 适用 |
|---|---|---|
| `vuln.ServiceCapDetect` | `"detect"` | 漏洞/未授权检测（如 MS17010） |
| `vuln.ServiceCapCredential` | `"credential"` | 弱口令/凭据检测 |
| `vuln.ServiceCapInfo` | `"info"` | 信息收集（Banner、版本探测） |

本地信息插件用 `vuln.CapInfo`/`vuln.CapCredential`。元数据供调度器决定默认执行策略、并发上限与日志提示。

## 4. 原生插件标准结构

以 `mysql_v2.go` 为模板，一个原生爆破插件由五部分组成：

### 4.1 入口函数：门控 + 准备 + 调度

```go
func MysqlScanV2(ctx *vuln.PluginContext) error {
    if ctx == nil || ctx.Config == nil {
        return nil
    }
    if ctx.Config.DisableBrute {          // 爆破类插件必须有 DisableBrute 门控
        return nil
    }
    accessor := NewAccessor(ctx)
    target := fmt.Sprintf("%v:%v", ctx.Target.Host, ctx.Target.Port)

    // 全局超时：VulnScan 已有单插件超时，仅在用户显式配置时再叠加一层
    parentCtx := ctx.Context
    if parentCtx == nil {
        parentCtx = context.Background()
    }
    globalCtx := parentCtx
    globalCancel := func() {}
    if ctx.Config.GlobalTimeout > 0 {
        globalCtx, globalCancel = context.WithTimeout(parentCtx, ctx.Config.GlobalTimeout)
    }
    defer globalCancel()

    // 凭据构造：用户名×密码组合，{user} 占位符替换
    users := accessor.Userdict("mysql")
    credentials := buildUserPassCredentials(users, ctx.Config.Passwords,
        func(user, pass string) MySQLCredential {
            return MySQLCredential{Username: user, Password: pass}
        })
    if len(credentials) == 0 {            // 空字典必须跳过并记日志
        accessor.LogDebug("用户名或密码字典为空，跳过爆破")
        return nil
    }

    result := concurrentMysqlScanV2(globalCtx, ctx, credentials,
        ctx.Config.Timeout, ctx.Config.MaxRetries, ctx.Config.ModuleThreads)
    if result != nil {
        logAndSaveMysqlSuccessV2(ctx, target, result.Credential)
    }
    return nil
}
```

### 4.2 凭据构造：`buildUserPassCredentials`

```go
credentials := buildUserPassCredentials(users, passwords, mk)
```

泛型函数（`mysql_v2.go` 底部），生成 users×passwords 全组合，密码中的 `{user}` 占位符按用户名替换。所有"用户名×密码"型爆破插件直接复用，不要手写双重循环。

密码-only 型（如 VNC）直接对 `passwords` 做一维映射。

### 4.3 并发工作池：优先复用 `runBrutePool`

**简单"命中即停"语义的插件直接用共享框架**（`brute_v2.go`）：

```go
cred, ok := runBrutePool(ctx, credentials, maxThreads,
    func(ctx context.Context, cred MySQLCredential) bool {
        success, err := tryBruteCredential(ctx, timeout, maxRetries,
            isNetworkRetryableError,
            func(attemptCtx context.Context) (bool, error) {
                return mysqlConnect(attemptCtx, pluginCtx, cred.Username, cred.Password, timeout)
            })
        _ = err // 命中判定只看 success；错误处理在 try 内部已完成
        return success
    })
if ok { /* logAndSave... */ }
```

`runBrutePool[T]` 的保证：
- 任一凭据命中 → 取消其余工作并返回该凭据
- `ctx` 取消/超时 → 立即停止并返回零值（发送循环、工作循环、结果等待三处都受 `ctx` 约束）
- 已修复旧代码的 **select-break 空转 bug**（旧版取消后仍遍历完剩余凭据）

需要**收集每凭据结果**（如 SMB 要区分 hash 模式/账号锁定，SSH 要记录详细错误）时，参照 `mysql_v2.go` 的 `concurrentMysqlScanV2` 自建池，但必须保持三个取消点：
1. worker 循环每轮先 `select { case <-scanCtx.Done(): return; default: }`
2. 发送循环用 **带标签 break**（`break sender`），不是裸 `break`
3. 外层 `select { case <-resultChan: ...; case <-ctx.Done(): ... }`

### 4.4 单凭据尝试：`tryBruteCredential`

```go
func tryBruteCredential(ctx context.Context, timeout time.Duration, maxRetries int,
    retryable func(error) bool, fn bruteAttempt) (bool, error)
```

统一处理：
- 每次尝试派生 `attemptCtx`（父 ctx + 单次 timeout），协议库支持 ctx 时超时自然生效
- 父级取消 → 立即中止返回 `ctx.Err()`；单次尝试自身超时 → 不重试
- 重试等待 500ms 且**可被取消**
- `retryable` 为 nil 时任何错误都不重试

**协议语义必须保留**（迁移自旧版时逐条核对）：
- MySQL `Access denied`、Oracle `ORA-01017`、FTP `Login incorrect` → 凭据错误，**不重试**
- 网络类错误（`too many connections`、`connection reset`、`closed by the remote host` 等，对齐旧 `Common.CheckErrs`）→ 可重试，用 `isNetworkRetryableError` 或插件专属判断

### 4.5 命中落盘：log + save 成对出现

```go
func logAndSaveMysqlSuccessV2(ctx *vuln.PluginContext, target string, credential MySQLCredential) {
    accessor := NewAccessor(ctx)
    accessor.LogSuccess(fmt.Sprintf("MySQL认证成功 %s User:%v Pass:%v", target, credential.Username, credential.Password))
    vuln.SaveVuln(ctx, ctx.Target.Host, ctx.Target.Port, "weak-password",
        fmt.Sprintf("service=mysql;username=%s;password=%s", credential.Username, credential.Password))
}
```

## 5. 协议连接的取消策略

按协议库的 ctx 支持程度分三档：

| 情况 | 做法 | 示例 |
|---|---|---|
| 库原生支持 ctx | 直接透传 `attemptCtx`，无需包装 | go-sql-driver `PingContext`、go-mssqldb `PingContext`、jlaffaye/ftp `DialWithContext`（注意：它是 `DialOption`，不是独立函数） |
| 库不支持 ctx | 函数签名仍收 `ctx`，内部 select 收敛：连接 goroutine + `<-attemptCtx.Done()` 即关闭连接返回 | go-ldap Bind/Search、telnet/vnc 自研握手 |
| TCP 裸协议 | `net.Dialer{}.DialContext` + `SetDeadline` 由 ctx 派生 | redis_v2 `redisDialV2` |

**无论哪档，取消后必须关闭底层连接**——这是旧插件"超时后 goroutine 拖尾"的根治手段（拖尾统计实验的直接结论）。

## 6. 测试规范

### 6.1 测试接缝（必做）

连接函数声明为包级函数变量，测试中替换：

```go
// mysql_v2.go
var mysqlConnect = mysqlConnectV2

// native_v2_test.go
mysqlConnect = func(ctx context.Context, _ *vuln.PluginContext, user, pass string, _ time.Duration) (bool, error) {
    if ctx.Err() != nil { return false, ctx.Err() }  // 模拟阻塞连接感知取消
    return user == "admin" && pass == "123456", nil
}
defer func() { mysqlConnect = mysqlConnectV2 }()
```

**没有接缝的取消路径无法确定性测试**——这是从 ssh_v2/mysql_v2 一路延续的既有范式，新插件必须延续。

### 6.2 必测项

每个原生插件至少覆盖：

1. **认证门控**：`DisableBrute=true` 时直接返回、不发起任何连接
2. **空字典跳过**：`Passwords` 为 nil/空时跳过（注意：`config.DefaultConfig()` 的 `Passwords` 为 nil，生产由 profile 填充——测试要显式设置字典）
3. **取消语义**：ctx 已取消/超时时插件立即返回，stub 收到 `ctx.Err()`
4. **命中落盘**：命中凭据后 `LogSuccess` + `SaveVuln` 成对出现，detail 含用户名/密码
5. **协议专属语义**：如 Access denied 不重试、Oracle 服务名遍历、SMB hash 模式无密码跳过

测试上下文构造复用 `register_test.go` 的 `newTestCtx` 或 `brute_v2_test.go` 的 `newV2TestCtx`。

## 7. 禁止模式（均为迁移中发现的真实 bug）

| 禁止 | 后果 | 正确做法 |
|---|---|---|
| `context.WithTimeout(context.Background(), ...)` 自建超时 | 插件彻底脱离调度器超时与 Ctrl-C；LDAP 旧版拖尾 3s 的根因 | 全部从 `ctx.Context` 派生 |
| worker select 中裸 `break` | 只跳出 select 不退出循环，取消后空转遍历剩余凭据（旧版普遍 bug） | 带标签 `break sender`，或用 `runBrutePool` |
| 结果只 `LogSuccess` 不 `SaveVuln` | 报告/数据库缺结果 | log + save 成对出现 |
| 包级变量承载每次调用状态（如 telnet noAuth 标记） | 并发任务互相污染 | 改为每次调用的局部/闭包变量 |
| DSN/连接串不转义特殊字符 | 密码含 `@/ ` 等字符时认证必失败（PostgreSQL 旧版 bug） | URL 转义或用库的配置结构体 |
| 超时单位错位（毫秒当秒） | 超时放大 1000 倍或缩为 0（PostgreSQL 旧版 connect_timeout bug） | 明确单位，`time.Duration` 优先 |
| 插件内写全局配置/全局 sink | 并发任务串扰 | 一切经 `PluginContext` |
| `func make(...)` 等遮蔽内建 | 编译错误 | 参数命名避开内建 |

## 8. 什么时候保持 legacy 桥

不是所有插件都值得原生化。**用数据决策**：每次扫描结束时输出的"Legacy 拖尾统计"报告（`LegacyTrailSnapshot`/`FormatLegacyTrailReport`，见 `legacy_bridge.go`）量化了每个旧插件的放弃次数、迟到结果、最长/平均拖尾。

- `Abandoned` 高 或 `MaxOverrun` 大 → 原生化优先级最高（取消不收敛，占 fd/带宽）
- 三轮扫描零拖尾的单次握手/横幅类插件（如 kafka/elasticsearch/rabbitmq/rsync）→ **永久保持 legacy**，迁移是纯成本
- 桥本身已提供扫描级并发、任务级超时强制、结果路由——legacy 插件不迁移也没有正确性问题，只是插件体内部不感知取消

## 9. 旧插件迁移清单

按 `*_v2.go` 现成范式逐项执行：

1. **读旧实现**，列出所有 `Common.*` 引用及协议专属语义（不重试错误列表、匿名检测、服务名遍历、降级路径等）
2. **建 `xxx_v2.go`**：入口门控 → `buildUserPassCredentials` → `runBrutePool`/自建池 → `tryBruteCredential` → `logAndSaveXxxSuccessV2`
3. **连接函数加测试接缝**（函数变量）
4. **保留协议语义**：逐条核对第 4.4 节语义表，旧版不重试的错误在新版同样不重试
5. **注册切换**：`register.go` 中 `RegisterLegacy("xxx", ..., wrap(xxxScan))` 改为 `vuln.Register("xxx", &nativePlugin{...})`，补 capability/weight/desc
6. **删除旧文件**前先全局搜索旧符号引用（含测试文件、共享类型/函数——需要时把共享符号搬进 v2 文件）
7. **跑测试**：第 6.2 节必测项 + 全量回归 `go build ./... && go vet ./internal/vuln/plugins/ && go test ./...`

## 10. 参考文件

| 文件 | 内容 |
|---|---|
| `internal/vuln/plugins/mysql_v2.go` | 标准爆破插件模板（含 `buildUserPassCredentials`） |
| `internal/vuln/plugins/brute_v2.go` | 共享工作池 `runBrutePool` + 可取消重试 `tryBruteCredential` |
| `internal/vuln/plugins/smb_v2.go` | 复杂结果收集（hash/密码双模式）的自建池示例 |
| `internal/vuln/plugins/ssh_v2.go` | 密钥+密码双模式、详细错误记录示例 |
| `internal/vuln/plugins/redis_v2.go` | 裸 TCP 协议拨号与 RESP 编码示例 |
| `internal/vuln/plugins/compat.go` | `NewAccessor` 配置访问器 |
| `internal/vuln/plugins/legacy_bridge.go` | legacy 桥与拖尾统计 |
| `internal/vuln/plugins/native_v2_test.go` / `brute_v2_test.go` | 测试范式（stub、取消测试、门控测试） |
| `internal/vuln/vuln.go` | `PluginContext`/`Plugin` 接口定义 |
