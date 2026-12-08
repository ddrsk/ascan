# AScan

AScan 是一款面向**授权内网**的资产发现与风险自查 CLI 工具。它以一条可组合的流水线完成存活探测、端口扫描、服务识别、Web 资产识别、漏洞与弱口令检查，并把结果落到终端、TXT/JSON/CSV、HTML、XLSX 与 SQLite。

想了解任务如何分批生成、断点如何恢复，可以读 [AScan 实现笔记](docs/ASCAN_ENGINEERING.md)。

> **仅用于获得明确授权的资产。** 端口扫描、弱口令尝试与漏洞验证可能触发 IDS/IPS、账号锁定或审计告警。使用者需自行确认授权范围，并遵守当地法律法规。

当前版本：**2.3.0**（以仓库根 `VERSION` 为准）

---

## 1. 功能特性

### 资产发现

- **多种目标输入**：单个 IP、CIDR、IP 范围、域名、`host:port`、主机文件
- **排除规则**：按主机或 `host:port` 排除，支持文件内端点
- **探活**：ICMP/Ping、TCP 快速探活（`-fast-alive`），可跳过探活（`-no-alive`）
- **网段预筛**：大规模扫描时跳过无响应的 /24 网段，只作为提速手段，不作为最终跳过依据
- **UDP 扫描**：独立轻量阶段，覆盖 DNS/SNMP/TFTP/NTP 等常见 UDP 服务

### 端口与服务

- **端口分组**：`main / web / db / service / all`，也可直接写 `22,80,443`
- **端口分级扫描**：Top10 → Top100 → Top1000 → 剩余端口，全端口自动启用
- **流式任务生成**：任务按批生成，内存占用不随端口总量线性增长
- **自适应并发**：AIMD 动态调整并发，配合速率限制、连接闸门和黑洞退避
- **服务识别**：Nmap 风格指纹库，识别服务、版本、Banner 与置信度
- **代理支持**：HTTP / SOCKS5，代理环境带控制探针与开放结果深验证

### Web 识别

- HTTP/HTTPS 自动回退，自签名证书可识别
- 采集 URL、状态码、标题、Server、Content-Length、favicon hash
- FingerprintHub 规则 + 内置指纹库（CMS、中间件、OA、WAF/CDN 等）
- wappalyzergo 离线技术栈识别
- `web` / `deep` profile 可按规则执行**受控主动路径探测**（默认每资产最多 4 个请求）

### 风险检查

- **54 个插件**：数据库、远程服务、消息队列、工控协议、云原生、信息收集等
- **弱口令检查**：统一凭据测试框架，内置常见口令模板，支持自定义字典与 `<empty>`
- **Web 轻量 POC**：内置模板，按资产/模板请求预算执行，默认关闭
- **Nuclei**（可选）：调用外部 nuclei 与标准模板
- **受控利用**（默认关闭）：`redis-write-key`、`ms17010`，必须显式 `-exploit` 授权

### 结果与任务

- 终端摘要：资产概览、风险分布、服务/端口 Top10、Web 示例、风险主机
- 输出：TXT / JSON / CSV；自动生成格式化 TXT 与 XLSX；HTML 报告
- SQLite：扫描记录、日志、进度、断点，支持暂停/恢复
- SDK：`pkg/ascan` 提供 Start/Wait/Stop/Pause/Resume 与结果回调
- 结果去重：端口按 `host + protocol + port`，漏洞按证据去重；TCP/UDP 同端口不冲突

---

## 2. 架构

```text
CLI / SDK
   │
   ▼
配置解析（默认值 < profile < 配置文件 < CLI 显式参数）
   │
   ▼
Pipeline
   ├── Discovery    存活主机
   ├── PortScan     TCP / UDP 开放端口（分级、自适应、断点）
   ├── ServiceScan  协议识别 + Nmap 指纹 + Web 标题/状态码
   ├── WebScan      FingerprintHub / wappalyzer / favicon
   ├── VulnScan     54 个插件：弱口令、未授权、漏洞
   └── WebPoc       受控轻量 POC（可选）
   │
   ▼
结果聚合（风险评分） → 终端摘要 / TXT / JSON / CSV / HTML / XLSX / SQLite
```

- 普通目标：顺序流水线。
- 超过 500 台主机且跨多个 /24：按网段并行执行 Discovery 与 PortScan，汇总后统一执行服务、Web 与漏洞阶段。
- 恢复模式强制串行，因为端口迭代坐标是全局语义。

---

## 3. 安装与编译

### 环境要求

- Go **1.25+**
- Windows / Linux / macOS
- 编译 `cmd/ascan` 时需要 C 工具链（gcc / MinGW-w64）并保持 `CGO_ENABLED=1`：RDP 插件依赖的 `tomatome/grdp` 间接使用了 cgo。仅开发/测试不依赖插件注册的包时可以关闭 cgo。

### 编译

```bash
# 直接编译
go build -buildvcs=false -o ascan.exe ./cmd/ascan

# 或使用构建脚本（自动注入版本号）
./build.sh
./build.sh 2.3.1
```

交叉编译示例：

```bash
GOOS=linux GOARCH=amd64 ./build.sh
```

> 数据库 `ascan.db` 默认创建在可执行文件同级目录；可用 `-db` 指定其它路径。

---

## 4. 快速开始

```bash
# 单主机日常扫描
./ascan -target 192.168.1.10 -profile default

# 多 C 段快速摸底
./ascan -target 10.0.1.0/24,10.0.2.0/24 -profile quick -project 内网摸底

# 指定端口
./ascan -target 192.168.1.10 -ports 22,80,443

# 只扫一个显式端点（会先验证端口是否真的开放）
./ascan -target 192.168.1.10:8080

# 从文件读取目标
./ascan -hf ips.txt -profile quick -o overview.txt

# 全端口扫描（自动启用分级扫描）
./ascan -target 10.0.1.0/24 -profile full -gt 14400

# Web 资产识别
./ascan -target 10.0.1.0/24 -profile web -report web.html -o web.txt

# 只扫 URL
./ascan -u https://10.0.1.10:8443 -profile web

# 低速低扰动
./ascan -target 10.0.0.0/16 -profile stealth -rate 80

# 查看最终生效配置
./ascan -target 10.0.1.0/24 -profile quick -sp

# 使用配置文件
./ascan -config scan.yaml
```

> `-h` 是**目标参数**（同 `-target`），帮助命令请使用 `./ascan --help`。

---

## 5. Profile

`-profile` 把常用场景收敛为预设，减少参数组合。

| Profile | 适用场景 | 行为 |
| --- | --- | --- |
| `quick` | 多 C 段快速摸底 | 快速探活、常见端口、禁用弱口令/POC、2s 超时 |
| `default` | 日常内网扫描 | 默认端口组、服务识别、常规插件 |
| `deep` | 重点资产深度排查 | 更多端口、主动 Web 指纹、启用 WebPoc |
| `full` | 全端口扫描 | `all` 端口、自动分级、2 小时阶段预算 |
| `stealth` | 低速低扰动 | 低并发、限速、6s 超时、45 分钟预算 |
| `web` | Web 资产识别 | Web 端口、指纹识别、禁用弱口令 |

配置合并顺序：

```text
内置默认值 < profile < config 文件 < CLI 显式参数
```

`-sp` 会展示最终生效参数、参数来源与冲突提示。

---

## 6. 目标输入

### 支持的格式

```text
192.168.1.10                单个 IP
192.168.1.0/24              CIDR
192.168.1.1-192.168.1.50    IP 范围
192.168.1.1-50              简写范围
example.com                 域名
192.168.1.10:8080           显式端点（先验证再计入开放）
```

多个目标用逗号分隔。`-hf` 主机文件每行一个目标，支持空行、`#` 注释与 UTF-8 BOM。

> `/8` 简写（如 `10`、`172`、`192`）会做抽样展开，不等同于完整 /8 扫描；需要完整覆盖时请写具体 CIDR 或文件。
> 当前仅支持 IPv4，IPv6 目标会被明确忽略。

### 排除

```bash
# 排除主机
./ascan -target 10.0.0.0/24 -eh 10.0.0.1,10.0.0.2

# 排除端点
./ascan -target 10.0.0.0/24 -eh 10.0.0.1:22

# 排除端口
./ascan -target 10.0.0.0/24 -ep 9100,9200
```

排除规则同时作用于命令行目标、主机文件与内联 `host:port`。

---

## 7. 端口

| 端口组 | 内容 |
| --- | --- |
| `main` | 常见基础服务端口（21/22/80/443/3306/6379/8080 等） |
| `web` | 常见 Web / 管理面端口 |
| `db` | 数据库与缓存端口 |
| `service` | 通用服务端口 |
| `all` | 1-65535，自动启用分级扫描 |

```bash
./ascan -target 10.0.1.0/24 -p main
./ascan -target 10.0.1.0/24 -p web
./ascan -target 10.0.1.0/24 -p 22,80,443,8000-8100
./ascan -target 10.0.1.0/24 -pa 9000,9090 -ep 9100
```

- 不传 `-p` 时默认为 `main + web`。
- 端口区间会先收敛到 1-65535，异常区间不会造成长时间空转。
- 显式 `host:port` 与普通端口任务重叠时只扫描/验证一次。

### 端口分级

`-p all` 自动启用分级扫描，也可以手动 `-tiered`：

```text
Top10 → Top100 → Top1000 → 剩余指定端口
```

同一 `IP:端口` 只探测一次；前几层命中少也会继续，不会按命中率提前跳过端口。

### UDP

```bash
./ascan -target 10.0.1.0/24 -udp -udp-ports 53,161,123
```

UDP 是独立阶段：结果标记 `protocol=udp`，不进入 TCP 服务探测；有独立时间预算，预算耗尽会保留已发现结果并把任务标记为 `partial`。

> `-syn` 仍是实验能力，不会进入稳定主链路，启用时会明确告警并降级为 TCP connect。

---

## 8. 参数说明

### 8.1 常用参数

| 参数 | 说明 | 默认值 |
| --- | --- | --- |
| `-target`, `-h` | 目标主机/CIDR/范围，逗号分隔 | - |
| `-project` | 项目名，用于区分扫描记录 | - |
| `-profile` | 扫描预设 | `default` |
| `-config` | YAML/JSON 配置文件 | - |
| `-ports`, `-p` | 端口或端口组 | `main+web` |
| `-threads`, `-t` | 端口扫描并发 | `600` |
| `-timeout`, `-time` | 单连接超时（秒） | `3` |
| `-global-timeout`, `-gt` | 阶段总超时（秒）；显式设置优先生效 | `default` profile 按规模自动估算，其它 profile 各有预算 |
| `-fast-alive` | TCP 快速探活 | `false` |
| `-no-alive`, `-np` | 跳过探活，直接扫描 | `false` |
| `-no-brute`, `-nobr` | 禁用弱口令检查 | `false` |
| `-no-poc`, `-nopoc` | 禁用 POC（含 WebPoc） | `false` |
| `-sp` | 输出最终扫描计划后退出 | `false` |

### 8.2 目标与端口

| 参数 | 说明 |
| --- | --- |
| `-hf` | 主机文件 |
| `-eh` | 排除主机或 `host:port` |
| `-pf` | 端口文件 |
| `-pa` | 追加端口 |
| `-ep` | 排除端口 |
| `-tiered` | 启用端口分级扫描 |
| `-udp` | 启用 UDP 扫描 |
| `-udp-ports` | UDP 端口列表 |
| `-syn` | SYN 半开扫描（实验，自动降级） |
| `-retry` | 最大重试次数（默认 3） |

### 8.3 性能与网络

| 参数 | 说明 | 默认值 |
| --- | --- | --- |
| `-mt`, `-module-threads` | 插件/模块并发 | `10` |
| `-adaptive` | 自适应并发池 | `true` |
| `-adaptive-timeout` | 自适应连接超时 | `true` |
| `-rate` | 速率限制（次/秒，0=不限） | `0` |
| `-iface` | 绑定出口网卡 | - |
| `-ping` | 使用 Ping 探活 | `false` |
| `-fast-alive-ports` | 快速探活 TCP 端口 | `80,443,22,445,3389,8080,8443` |

### 8.4 凭据与弱口令

| 参数 | 说明 |
| --- | --- |
| `-user` | 用户名，逗号分隔 |
| `-pwd` | 口令，逗号分隔；`<empty>` 表示空口令 |
| `-usera` / `-pwda` | 追加用户名 / 口令 |
| `-userf` / `-pwdf` | 用户名文件 / 口令文件 |
| `-hash` / `-hashf` | NTLM 哈希 / 哈希文件 |
| `-domain` | 域（LDAP/SMB/RDP 等） |
| `-sshkey` | SSH 私钥路径 |

说明：

- 内置常见弱口令模板；`{user}` 会替换为当前用户名。
- 自定义口令文件每行一个口令，保留大小写、空格与特殊字符；空白行跳过。
- 单个服务的弱口令检查默认预算 **60 秒**，可用配置文件 `auth.timeout` 调整。
- 字典较大时可能无法在预算内试完：任务状态会变为 `partial`，不能据此判断“没有弱口令”。
- 弱口令尝试可能触发账号锁定，请只在授权窗口内使用。

### 8.5 Web

| 参数 | 说明 | 默认值 |
| --- | --- | --- |
| `-u` | 单个/多个 URL，进入 URL 模式 | - |
| `-uf` | URL 文件 | - |
| `-cookie` | 请求 Cookie | - |
| `-wt` | Web 超时（秒） | `5` |
| `-proxy` | HTTP 代理 | - |
| `-socks5` | SOCKS5 代理 | - |
| `-fp-rules` | FingerprintHub JSON 规则文件 | 内置规则 |
| `-wappalyzer` | wappalyzergo 技术识别 | `true` |
| `-webpoc` | 启用 Web 轻量 POC | `false` |
| `-webpoc-level` | `safe` / `default` / `deep` | `safe` |

### 8.6 POC / Nuclei / 利用

| 参数 | 说明 |
| --- | --- |
| `-m` | 插件模式：`all` 或插件名列表（如 `ssh,mysql`） |
| `-fingerprint` | 启用完整服务指纹 |
| `-full` | 完整 POC 扫描 |
| `-pocpath` / `-pocname` | POC 路径 / 名称 |
| `-num` | POC 并发数（默认 20） |
| `-nuclei` | 启用外部 nuclei |
| `-nuclei-bin` | nuclei 可执行文件 |
| `-nuclei-templates` | nuclei-templates 目录 |
| `-noredis` | 禁用 Redis 利用能力 |
| `-exploit` | 受控利用能力：`redis-write-key,ms17010`（默认关闭） |

> `-nopoc` 会同时关闭常规 POC 与 WebPoc。`-exploit` 会真实写入/执行，目标必须获得授权。

### 8.7 本地扫描

```bash
# 只执行 info 类插件（systeminfo/netinfo/procinfo）
./ascan -local

# 显式执行敏感信息插件
./ascan -local -m localinfo

# 指定多个本地插件
./ascan -local -m systeminfo,dcinfo
```

非 `info` 类插件必须通过 `-m` 显式指定；高危本地能力还需要配置文件 `scan.allow_high_risk: true`。

### 8.8 输出与任务

| 参数 | 说明 | 默认值 |
| --- | --- | --- |
| `-o` | 输出文件 | `result.txt` |
| `-f` | 输出格式：`txt` / `json` / `csv` | `txt` |
| `-report` | HTML 报告路径 | - |
| `-no` | 不保存结果 | `false` |
| `-silent` | 静默模式 | `false` |
| `-nocolor` | 禁用颜色 | `false` |
| `-log` | 日志级别 | `SUCCESS` |
| `-pg` | 显示进度条 | `false` |
| `-slow` | 慢速日志 | `false` |
| `-lang` | 语言 | `zh` |
| `-db` | SQLite 路径 | 可执行文件同级 `ascan.db` |
| `-resume` | 恢复扫描 ID | `0` |

---

## 9. 配置文件

`-config` 支持 YAML 与 JSON。适合固定的目标、排除项、凭据、输出路径等。

```yaml
profile: quick
project: 内网摸底-一期

target:
  hosts:
    - 10.0.1.0/24
    - 10.0.2.0/24
  exclude:
    - 10.0.1.1
    - 10.0.1.10:22

port:
  ports: main
  add: 8080,8443
  exclude: 9100,9200
  # priority: 80,443,22,3306   # 覆盖默认高价值端口优先级

scan:
  threads: 800
  module_threads: 10
  timeout: 2
  global_timeout: 600
  adaptive: true
  adaptive_timeout: true
  tiered: false
  udp: false
  udp_ports: 53,161,123
  rate: 0
  # allow_high_risk: false      # 本地高危插件二级确认

alive:
  fast_alive: true
  ports: 80,443,22,445,3389
  tcp_probe: true
  tcp_probe_threshold: 0.10
  icmp_rate: 1000

auth:
  username: admin,root
  passwords_file: passwords.txt
  timeout: 60          # 单服务弱口令预算（秒）
  domain: CORP
  # ssh_key: ~/.ssh/id_rsa

web:
  wappalyzer: true
  active_fingerprint: false
  webpoc: false
  webpoc_level: safe

poc:
  no_poc: true
  no_brute: true
  nuclei: false
  nuclei_bin: nuclei
  nuclei_templates: ./nuclei-templates
  # WebPoc 高级预算
  asset_request_budget: 24
  template_request_budget: 4
  batch_size: 64
  error_threshold: 0.60
  quarantine_threshold: 3

output:
  file: result.txt
  format: txt
  plan: true
  report: report.html
```

命令行覆盖配置文件：

```bash
./ascan -config scan.yaml -target 10.0.9.0/24 -ports web -sp
```

---

## 10. 扫描模式

```bash
# IP / 网段模式（默认）
./ascan -target 10.0.1.0/24

# URL 模式：跳过端口扫描，直接做 Web 识别与漏洞检查
./ascan -u https://10.0.1.10:8443

# 本地模式
./ascan -local

# 恢复
./ascan -resume 12 -db ascan.db
```

URL 模式只接受显式 URL，不会把路径或查询参数丢掉。普通模式中，服务识别发现 HTTP 响应后也会进入 Web 识别。

---

## 11. 输出

### 11.1 终端摘要

扫描结束后输出：

- 主机、开放端口、服务、漏洞数量
- 严重/高/中/低/信息风险分布
- 服务 Top10、端口 Top10
- Web 资产示例（URL / 标题 / Server / 指纹）
- 风险主机列表

### 11.2 原始结果

`-f txt|json|csv` 控制原始格式。JSON 结构：

```json
{
  "scan_time": "2026-12-07T10:00:00Z",
  "summary": {
    "total_hosts": 2,
    "total_ports": 3,
    "total_services": 2,
    "total_vulns": 1
  },
  "hosts": [],
  "ports": [],
  "services": [],
  "vulns": []
}
```

TXT 按 Hosts / Ports / Services / Vulns 分类输出，并单独输出 Web Services URL 列表。

### 11.3 派生报告

- **XLSX**：始终按输出文件名生成同名 `.xlsx`，包含扫描摘要、网段汇总、资产总览、漏洞详情、高危端口、服务详情、服务分布。
- **格式化 TXT**：自动生成；若原始输出也是 TXT，会在原始文件写完后复用同一路径生成可读版。
- **HTML**：仅在指定 `-report` 时生成。
- **SQLite**：扫描记录、日志、进度、checkpoint、端口/服务/漏洞明细。

> `-no` 不保存原始输出与派生报告；SQLite 任务记录仍按配置写入。

### 11.4 结果语义

- `open`：TCP 端口验证开放
- `open(udp)`：UDP 有响应
- `open(suspected-echo)`：代理/中间设备回显导致的可疑开放，保留但标记
- `partial`：存在未完成或异常的检查，**不代表目标没有漏洞或弱口令**

---

## 12. 插件

当前注册 **54 个插件**，其中 17 个为原生 `PluginContext` 实现（取消贯穿），其余通过兼容桥执行。

| 类别 | 插件 |
| --- | --- |
| 数据库/缓存 | MySQL, MSSQL, PostgreSQL, Oracle, MongoDB, Redis, Memcached, Elasticsearch, Neo4j, Cassandra |
| 远程服务 | FTP, SSH, Telnet, SMB, RDP, VNC, SMTP, IMAP, POP3, NetBIOS, LDAP, Rsync, SNMP |
| 消息/协调 | Kafka, RabbitMQ, ActiveMQ, MQTT, ZooKeeper |
| 文件共享 | NFS, TFTP |
| 工控协议 | Modbus, S7comm, ENIP/CIP, BACnet |
| 漏洞检测 | MS17-010, SMBGhost |
| 信息收集 | FindNet, IPMI, JDWP, DNS, RMI |
| 云原生/微服务 | Docker API, Kubernetes, Etcd, Consul, Hadoop YARN, Spring Boot, CouchDB, MinIO, Gitea/Gogs, Harbor |
| 本地 | LocalInfo, DCInfo, MiniDump |

插件选择：

```bash
# 只执行指定插件
./ascan -target 10.0.1.0/24 -m ssh,mysql

# 全部插件
./ascan -target 10.0.1.0/24 -m all
```

新增插件请遵循 [docs/PLUGIN_DEVELOPMENT.md](docs/PLUGIN_DEVELOPMENT.md)：优先使用 `PluginContext`，不得依赖 `Common` 全局状态，异常必须返回错误或写日志。

---

## 13. SDK

```go
package main

import (
    "context"
    "fmt"
    "log"

    "ascan/pkg/ascan"
)

func main() {
    scan, err := ascan.Start(context.Background(), ascan.Options{
        Targets:      []string{"10.0.1.0/24"},
        Ports:        []int{22, 80, 443},
        Threads:      300,
        TimeoutSec:   2,
        OutputPath:   "sdk-result.txt",
        OutputFormat: "txt",
        DBPath:       "ascan.db",
        OnFinding: func(f ascan.Finding) {
            fmt.Printf("%s %s:%d %s\n", f.Type, f.Host, f.Port, f.Status)
        },
    })
    if err != nil {
        log.Fatal(err)
    }

    if err := scan.Wait(); err != nil && err != ascan.ErrIncomplete {
        log.Fatal(err)
    }
    for _, f := range scan.ResultsByType(ascan.TypeVuln) {
        fmt.Println(f.Host, f.Port, f.Status)
    }
}
```

SDK 默认使用安全能力集合：WebPoc、Nuclei、受控利用、本地高危能力均需显式开启。设置 `DBPath` 后可用 `Scan.Pause()` 与 `ascan.Resume(ctx, id, opts)` 复用 CLI 的任务库与断点语义。

---

## 14. 项目结构

```text
cmd/ascan/                 CLI 入口
internal/
    config/                配置、profile、参数解析、扫描计划
    pipeline/              顺序与并行流水线
    discovery/             存活探测
    portscan/              TCP/UDP 端口扫描、分级、断点、代理验证
    service/               服务识别 + Nmap 指纹引擎
    webscan/               Web 识别、主动指纹、轻量 POC
    vuln/                  漏洞阶段、插件注册、兼容桥
    credtest/              统一凭据测试
    result/                结果收集与去重
    output/                TXT/JSON/CSV 输出
    report/                HTML/XLSX/格式化 TXT
    store/                 SQLite 持久化
    aggregator/            风险评分与聚合
    concurrency/           自适应并发、超时、限速、fd 监控
    scanopt/               连接池、DNS 缓存、插件调度、断点
    progress/              进度跟踪
    log/                   日志
pkg/ascan/                嵌入式 SDK
docs/                     插件开发文档
ROADMAP.md                缺陷、验收与优化路线
```

---

## 15. 已知限制与安全说明

1. **仅限授权资产。** 弱口令检查、POC 和利用能力均可能产生真实副作用或触发防护。
2. **仅支持 IPv4。** IPv6 目标会被忽略。
3. **SYN 扫描为实验能力。** `-syn` 会告警并降级为 TCP connect，不属于稳定主链路。
4. **代理失败会降级直连。** 当前代理自检失败时会告警并回退直连（ROADMAP R0-02 待修复）；需要严格出口边界时请在网络层限制直连。
5. **恢复能力有边界。** 断点主要覆盖端口迭代；旧结果回放、多网段 checkpoint 与结果守恒仍待完善（ROADMAP R0-01/R1-03）。
6. **`partial` 不等于安全。** 检查超时、预算耗尽、认证被拒绝都可能导致未覆盖，请以任务状态和日志为准。
7. **性能不做固定承诺。** 全端口扫描耗时取决于网络、丢包、并发、限速和后续阶段；请以进度中的 `rate` 与 `eta` 为准。
8. **编译依赖 cgo。** 没有 C 工具链时无法构建 `cmd/ascan`、`pkg/ascan` 与 `internal/vuln/plugins`；这是 `grdp` 依赖带来的既有约束。

更多已确认缺陷、修复状态与验收标准见 [ROADMAP.md](ROADMAP.md)。

---

## 16. 开发者验证

```bash
go test -buildvcs=false -count=1 ./...
go vet -buildvcs=false ./...
go build -buildvcs=false -o /tmp/ascan-verify ./cmd/ascan
```

竞争检测需要 cgo：

```bash
CGO_ENABLED=1 go test -race -ldflags=-linkmode=external -buildvcs=false ./...
```

> 涉及真实网络的测试请只在授权环境执行；模拟吞吐、单元测试通过与构建通过不能替代现场准确率验收。
