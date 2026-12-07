package progress

/*
tracker.go - 扫描进度跟踪器

解决的问题：
- 大规模扫描时用户体验差，无法预估时间
- 无实时统计信息

设计原则：
- 非阻塞更新，不影响扫描性能
- 定期刷新显示（每 3 秒）
- 支持多种输出格式
*/

import (
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Tracker 扫描进度跟踪器
type Tracker struct {
	mu sync.RWMutex

	// 统计计数器
	totalHosts    int64
	aliveHosts    int64
	totalPorts    int64
	openPorts     int64
	totalServices int64
	identifiedServices int64
	totalVulns    int64

	// 扫描状态
	startTime     time.Time
	currentStage  string
	totalTasks    int64
	completedTasks int64

	// 网络环境
	networkEnv    string
	currentWorkers int

	// 显示控制
	showProgress  bool
	silent        bool
	lastUpdate    time.Time
	updateInterval time.Duration
}

// NewTracker 创建进度跟踪器
func NewTracker(showProgress, silent bool) *Tracker {
	return &Tracker{
		startTime:      time.Now(),
		showProgress:   showProgress,
		silent:         silent,
		updateInterval: 3 * time.Second,
	}
}

// SetStage 设置当前阶段
func (t *Tracker) SetStage(stage string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.currentStage = stage
}

// SetNetworkEnv 设置网络环境
func (t *Tracker) SetNetworkEnv(env string, workers int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.networkEnv = env
	t.currentWorkers = workers
}

// UpdateHosts 更新主机统计
func (t *Tracker) UpdateHosts(total, alive int64) {
	atomic.StoreInt64(&t.totalHosts, total)
	atomic.StoreInt64(&t.aliveHosts, alive)
}

// UpdatePorts 更新端口统计
func (t *Tracker) UpdatePorts(total, open int64) {
	atomic.StoreInt64(&t.totalPorts, total)
	atomic.StoreInt64(&t.openPorts, open)
}

// UpdateServices 更新服务统计
func (t *Tracker) UpdateServices(total, identified int64) {
	atomic.StoreInt64(&t.totalServices, total)
	atomic.StoreInt64(&t.identifiedServices, identified)
}

// AddVuln 增加漏洞计数
func (t *Tracker) AddVuln() {
	atomic.AddInt64(&t.totalVulns, 1)
}

// UpdateTasks 更新任务进度
func (t *Tracker) UpdateTasks(total, completed int64) {
	atomic.StoreInt64(&t.totalTasks, total)
	atomic.StoreInt64(&t.completedTasks, completed)
}

// GetStats 获取当前统计
func (t *Tracker) GetStats() Stats {
	return Stats{
		TotalHosts:         atomic.LoadInt64(&t.totalHosts),
		AliveHosts:         atomic.LoadInt64(&t.aliveHosts),
		TotalPorts:         atomic.LoadInt64(&t.totalPorts),
		OpenPorts:          atomic.LoadInt64(&t.openPorts),
		TotalServices:      atomic.LoadInt64(&t.totalServices),
		IdentifiedServices: atomic.LoadInt64(&t.identifiedServices),
		TotalVulns:         atomic.LoadInt64(&t.totalVulns),
		TotalTasks:         atomic.LoadInt64(&t.totalTasks),
		CompletedTasks:     atomic.LoadInt64(&t.completedTasks),
		Elapsed:            time.Since(t.startTime),
		Stage:              t.currentStage,
		NetworkEnv:         t.networkEnv,
		Workers:            t.currentWorkers,
	}
}

// FormatProgress 格式化进度显示
func (t *Tracker) FormatProgress() string {
	stats := t.GetStats()

	var b strings.Builder

	// 阶段信息
	b.WriteString(fmt.Sprintf("[%s] ", stats.Stage))

	// 进度条
	if stats.TotalTasks > 0 {
		percent := float64(stats.CompletedTasks) / float64(stats.TotalTasks) * 100
		barLen := 20
		filled := int(float64(barLen) * percent / 100)
		bar := strings.Repeat("█", filled) + strings.Repeat("░", barLen-filled)
		b.WriteString(fmt.Sprintf("%s %.1f%% ", bar, percent))
	}

	// 统计信息
	b.WriteString(fmt.Sprintf("(%d/%d)", stats.CompletedTasks, stats.TotalTasks))

	// 速度
	if stats.Elapsed.Seconds() > 0 {
		speed := float64(stats.CompletedTasks) / stats.Elapsed.Seconds()
		b.WriteString(fmt.Sprintf(" %.0f/s", speed))
	}

	// ETA
	if stats.TotalTasks > 0 && stats.CompletedTasks > 0 {
		remaining := stats.TotalTasks - stats.CompletedTasks
		speed := float64(stats.CompletedTasks) / stats.Elapsed.Seconds()
		if speed > 0 {
			eta := time.Duration(float64(remaining) / speed * float64(time.Second))
			b.WriteString(fmt.Sprintf(" ETA:%s", formatDuration(eta)))
		}
	}

	// 网络环境
	if stats.NetworkEnv != "" {
		b.WriteString(fmt.Sprintf(" [%s]", stats.NetworkEnv))
	}

	// 漏洞数
	if stats.TotalVulns > 0 {
		b.WriteString(fmt.Sprintf(" 🔍%d", stats.TotalVulns))
	}

	return b.String()
}

// FormatSummary 格式化摘要显示
func (t *Tracker) FormatSummary() string {
	stats := t.GetStats()

	var b strings.Builder
	b.WriteString("\n═══════════════════ 扫描统计 ═══════════════════\n")
	b.WriteString(fmt.Sprintf("耗时: %s\n", formatDuration(stats.Elapsed)))
	b.WriteString(fmt.Sprintf("主机: %d/%d 存活\n", stats.AliveHosts, stats.TotalHosts))
	b.WriteString(fmt.Sprintf("端口: %d/%d 开放\n", stats.OpenPorts, stats.TotalPorts))
	b.WriteString(fmt.Sprintf("服务: %d 识别\n", stats.IdentifiedServices))
	b.WriteString(fmt.Sprintf("漏洞: %d 发现\n", stats.TotalVulns))
	b.WriteString(fmt.Sprintf("任务: %d/%d 完成\n", stats.CompletedTasks, stats.TotalTasks))
	if stats.NetworkEnv != "" {
		b.WriteString(fmt.Sprintf("网络: %s, 并发: %d\n", stats.NetworkEnv, stats.Workers))
	}
	b.WriteString("═══════════════════════════════════════════════════\n")

	return b.String()
}

// Stats 统计数据
type Stats struct {
	TotalHosts         int64
	AliveHosts         int64
	TotalPorts         int64
	OpenPorts          int64
	TotalServices      int64
	IdentifiedServices int64
	TotalVulns         int64
	TotalTasks         int64
	CompletedTasks     int64
	Elapsed            time.Duration
	Stage              string
	NetworkEnv         string
	Workers            int
}

// formatDuration 格式化时间 duration
func formatDuration(d time.Duration) string {
	if d < time.Second {
		return fmt.Sprintf("%dms", d.Milliseconds())
	}
	if d < time.Minute {
		return fmt.Sprintf("%.1fs", d.Seconds())
	}
	if d < time.Hour {
		return fmt.Sprintf("%dm%ds", int(d.Minutes()), int(d.Seconds())%60)
	}
	return fmt.Sprintf("%dh%dm", int(d.Hours()), int(d.Minutes())%60)
}
