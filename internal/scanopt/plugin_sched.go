package scanopt

/*
plugin_sched.go - 插件优先级调度器

解决的问题：
- 所有插件平等执行，高危漏洞发现慢
- 需要按风险等级分批执行
- 插件执行超时控制

设计原则：
- 分级执行：Tier1 信息收集 → Tier2 漏洞检测 → Tier3 弱口令 → Tier4 深度探测
- 并发控制：每级独立并发数
- 超时控制：每插件独立超时
- 结果去重：避免重复扫描
*/

import (
	"fmt"
	"sort"
	"sync"
	"time"
)

// PluginTier 插件风险等级
type PluginTier int

const (
	TierInfoCollection  PluginTier = 1 // 信息收集（所有端口）
	TierVulnDetection   PluginTier = 2 // 漏洞检测（匹配端口）
	TierBruteForce      PluginTier = 3 // 弱口令爆破（匹配端口）
	TierDeepFingerprint PluginTier = 4 // 深度探测（低并发）
)

// PluginPriority 插件优先级配置
type PluginPriority struct {
	Name     string
	Tier     PluginTier
	Priority int    // 同级内优先级（越小越优先）
	Ports    []int  // 目标端口（空=所有开放端口）
	Protocol string // 匹配协议名
	Timeout  time.Duration
	Weight   int // 资源权重（影响并发分配）
}

// TierConfig 分级调度配置
type SchedTierConfig struct {
	Tier           PluginTier
	MaxConcurrency int           // 该级最大并发数
	GlobalTimeout  time.Duration // 该级全局超时
	PluginTimeout  time.Duration // 单插件超时
	MinOpenPorts   int           // 至少发现 N 个开放端口才执行
}

// PluginScheduler 插件调度器
type PluginScheduler struct {
	mu       sync.RWMutex
	plugins  []PluginPriority
	tiers    map[PluginTier]*SchedTierConfig
	executed map[string]bool // 已执行的插件+目标组合
}

// NewPluginScheduler 创建插件调度器
func NewPluginScheduler() *PluginScheduler {
	return &PluginScheduler{
		tiers: map[PluginTier]*SchedTierConfig{
			TierInfoCollection: {
				Tier:           TierInfoCollection,
				MaxConcurrency: 500,
				GlobalTimeout:  30 * time.Second,
				PluginTimeout:  3 * time.Second,
			},
			TierVulnDetection: {
				Tier:           TierVulnDetection,
				MaxConcurrency: 200,
				GlobalTimeout:  120 * time.Second,
				PluginTimeout:  5 * time.Second,
			},
			TierBruteForce: {
				Tier:           TierBruteForce,
				MaxConcurrency: 100,
				GlobalTimeout:  300 * time.Second,
				PluginTimeout:  10 * time.Second,
			},
			TierDeepFingerprint: {
				Tier:           TierDeepFingerprint,
				MaxConcurrency: 50,
				GlobalTimeout:  180 * time.Second,
				PluginTimeout:  5 * time.Second,
			},
		},
		executed: make(map[string]bool),
	}
}

// Register 注册插件优先级
func (ps *PluginScheduler) Register(p PluginPriority) {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	ps.plugins = append(ps.plugins, p)
}

// GetPluginsByTier 按分级获取插件列表
func (ps *PluginScheduler) GetPluginsByTier(tier PluginTier) []PluginPriority {
	ps.mu.RLock()
	defer ps.mu.RUnlock()

	var result []PluginPriority
	for _, p := range ps.plugins {
		if p.Tier == tier {
			result = append(result, p)
		}
	}

	// 按优先级排序
	sort.Slice(result, func(i, j int) bool {
		return result[i].Priority < result[j].Priority
	})

	return result
}

// PluginExecutionKey 返回插件执行记录 key。
// host 维度不能省略，否则同一端口上的多台主机会被误判为已扫。
func PluginExecutionKey(pluginName, host string, port int) string {
	if host == "" {
		host = "*"
	}
	return pluginName + "|" + host + "|" + fmt.Sprint(port)
}

// ShouldExecute 判断插件是否应该执行。
func (ps *PluginScheduler) ShouldExecute(pluginName, host string, port int) bool {
	key := PluginExecutionKey(pluginName, host, port)
	wildcardKey := PluginExecutionKey(pluginName, "*", port)
	ps.mu.RLock()
	defer ps.mu.RUnlock()
	return !ps.executed[key] && !ps.executed[wildcardKey]
}

// MarkExecuted 标记插件已执行
func (ps *PluginScheduler) MarkExecuted(pluginName, host string, port int) {
	ps.MarkExecutedKey(PluginExecutionKey(pluginName, host, port))
}

// MarkExecutedForAll 标记某插件在某端口上的全局执行记录，用于兼容旧 checkpoint。
func (ps *PluginScheduler) MarkExecutedForAll(pluginName string, port int) {
	ps.MarkExecutedKey(PluginExecutionKey(pluginName, "*", port))
}

// MarkExecutedKey 按完整 key 标记插件已执行。
func (ps *PluginScheduler) MarkExecutedKey(key string) {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	ps.executed[key] = true
}

// GetTierConfig 获取分级配置
func (ps *PluginScheduler) GetTierConfig(tier PluginTier) *SchedTierConfig {
	ps.mu.RLock()
	defer ps.mu.RUnlock()
	return ps.tiers[tier]
}

// SetTierConfig 设置分级配置
func (ps *PluginScheduler) SetTierConfig(tier PluginTier, config *SchedTierConfig) {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	ps.tiers[tier] = config
}

// Reset 清空执行记录
func (ps *PluginScheduler) Reset() {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	ps.executed = make(map[string]bool)
}

// =============================================================================
// 预定义插件优先级表
// =============================================================================

// DefaultPluginPriorities 默认插件优先级配置
var DefaultPluginPriorities = []PluginPriority{
	// Tier 1: 信息收集（所有端口，高并发）
	{Name: "dns", Tier: TierInfoCollection, Priority: 1, Ports: []int{53}, Protocol: "dns", Weight: 1},
	{Name: "ssh", Tier: TierInfoCollection, Priority: 2, Protocol: "ssh", Weight: 2},
	{Name: "http", Tier: TierInfoCollection, Priority: 3, Protocol: "http", Weight: 3},

	// Tier 2: 漏洞检测（匹配端口，中并发）
	{Name: "ms17010", Tier: TierVulnDetection, Priority: 10, Ports: []int{445}, Protocol: "smb", Weight: 2},
	{Name: "smbghost", Tier: TierVulnDetection, Priority: 11, Ports: []int{445}, Protocol: "smb", Weight: 2},
	{Name: "springboot", Tier: TierVulnDetection, Priority: 12, Protocol: "http", Weight: 3},
	{Name: "hadoop", Tier: TierVulnDetection, Priority: 13, Ports: []int{8088}, Weight: 3},
	{Name: "docker", Tier: TierVulnDetection, Priority: 14, Ports: []int{2375, 2376}, Weight: 3},
	{Name: "kubernetes", Tier: TierVulnDetection, Priority: 15, Ports: []int{6443}, Weight: 3},
	{Name: "etcd", Tier: TierVulnDetection, Priority: 16, Ports: []int{2379, 2380}, Weight: 3},
	{Name: "consul", Tier: TierVulnDetection, Priority: 17, Ports: []int{8500}, Weight: 3},
	{Name: "harbor", Tier: TierVulnDetection, Priority: 18, Protocol: "http", Weight: 3},
	{Name: "nuclei", Tier: TierVulnDetection, Priority: 19, Protocol: "http", Weight: 4},
	{Name: "gitea", Tier: TierVulnDetection, Priority: 20, Ports: []int{3000}, Weight: 2},
	{Name: "couchdb", Tier: TierVulnDetection, Priority: 21, Ports: []int{5984}, Weight: 2},
	{Name: "minio", Tier: TierVulnDetection, Priority: 22, Ports: []int{9000, 9001}, Weight: 2},
	{Name: "nfs", Tier: TierVulnDetection, Priority: 23, Ports: []int{2049}, Weight: 1},
	{Name: "rmi", Tier: TierVulnDetection, Priority: 24, Ports: []int{1099, 1098}, Weight: 2},
	{Name: "jdwp", Tier: TierVulnDetection, Priority: 25, Ports: []int{8000, 50000}, Weight: 2},
	{Name: "zookeeper", Tier: TierVulnDetection, Priority: 26, Ports: []int{2181}, Weight: 1},
	{Name: "mqtt", Tier: TierVulnDetection, Priority: 27, Ports: []int{1883, 8883}, Weight: 1},
	{Name: "modbus", Tier: TierVulnDetection, Priority: 28, Ports: []int{502}, Weight: 1},
	{Name: "s7comm", Tier: TierVulnDetection, Priority: 29, Ports: []int{102}, Weight: 1},
	{Name: "enip", Tier: TierVulnDetection, Priority: 30, Ports: []int{44818}, Weight: 1},
	{Name: "bacnet", Tier: TierVulnDetection, Priority: 31, Ports: []int{47808}, Weight: 1},
	{Name: "ipmi", Tier: TierVulnDetection, Priority: 32, Ports: []int{623}, Weight: 1},

	// Tier 3: 弱口令爆破（匹配端口，受并发限制）
	{Name: "redis", Tier: TierBruteForce, Priority: 40, Ports: []int{6379}, Weight: 2},
	{Name: "mysql", Tier: TierBruteForce, Priority: 41, Ports: []int{3306}, Weight: 3},
	{Name: "mssql", Tier: TierBruteForce, Priority: 42, Ports: []int{1433}, Weight: 3},
	{Name: "postgresql", Tier: TierBruteForce, Priority: 43, Ports: []int{5432}, Weight: 3},
	{Name: "oracle", Tier: TierBruteForce, Priority: 44, Ports: []int{1521}, Weight: 3},
	{Name: "mongodb", Tier: TierBruteForce, Priority: 45, Ports: []int{27017}, Weight: 2},
	{Name: "ftp", Tier: TierBruteForce, Priority: 46, Ports: []int{21}, Weight: 2},
	{Name: "rdp", Tier: TierBruteForce, Priority: 47, Ports: []int{3389}, Weight: 3},
	{Name: "smb", Tier: TierBruteForce, Priority: 48, Ports: []int{445}, Weight: 3},
	{Name: "smb2", Tier: TierBruteForce, Priority: 49, Ports: []int{445}, Weight: 3},
	{Name: "ssh", Tier: TierBruteForce, Priority: 50, Ports: []int{22}, Weight: 2},
	{Name: "telnet", Tier: TierBruteForce, Priority: 51, Ports: []int{23}, Weight: 2},
	{Name: "vnc", Tier: TierBruteForce, Priority: 52, Ports: []int{5900}, Weight: 2},
	{Name: "ldap", Tier: TierBruteForce, Priority: 53, Ports: []int{389}, Weight: 3},
	{Name: "smtp", Tier: TierBruteForce, Priority: 54, Ports: []int{25}, Weight: 2},
	{Name: "snmp", Tier: TierBruteForce, Priority: 55, Ports: []int{161}, Weight: 2},
	{Name: "rsync", Tier: TierBruteForce, Priority: 56, Ports: []int{873}, Weight: 2},
	{Name: "memcached", Tier: TierBruteForce, Priority: 57, Ports: []int{11211}, Weight: 1},

	// Tier 4: 深度探测（低并发）
	{Name: "elasticsearch", Tier: TierDeepFingerprint, Priority: 60, Ports: []int{9200}, Weight: 2},
	{Name: "kafka", Tier: TierDeepFingerprint, Priority: 61, Ports: []int{9092}, Weight: 2},
	{Name: "rabbitmq", Tier: TierDeepFingerprint, Priority: 62, Ports: []int{5672}, Weight: 2},
	{Name: "activemq", Tier: TierDeepFingerprint, Priority: 63, Ports: []int{61613}, Weight: 2},
	{Name: "neo4j", Tier: TierDeepFingerprint, Priority: 64, Ports: []int{7687}, Weight: 2},
	{Name: "cassandra", Tier: TierDeepFingerprint, Priority: 65, Ports: []int{9042}, Weight: 2},
	{Name: "tftp", Tier: TierDeepFingerprint, Priority: 66, Ports: []int{69}, Weight: 1},
}
