package portscan

import (
	"ascan/internal/pipeline"
	"ascan/internal/store"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"strconv"
	"strings"
)

// P14-L7: host chunk × port segment 分段断点与真实恢复。
//
// checkpoint 分两类：
//   - PortScan.TaskSpace：任务空间快照（主机列表、排序后端口、指纹、分段视图），扫描开始时写一次，
//     恢复时用于校验目标空间是否一致（指纹不同则拒绝盲恢复，回退全新扫描）。
//   - PortScan：逐批坐标断点（L1 已有），恢复时按坐标 Seek 迭代器，不重扫、不漏扫。
//
// 分段视图（L1 5.2 分段化的落实）：host chunk（每段 defaultHostChunkSize 台）
// × port segment（每段 defaultPortSegmentSize 个端口）× batch（每批 defaultBatchSize 任务），
// 网段维度进度（每个 /24 的主机数）写入 checkpoint，报告/数据库可查。

const (
	// taskSpaceStage TaskSpace checkpoint 的 stage 标识（区别于逐批 PortScan checkpoint）。
	taskSpaceStage = "PortScan.TaskSpace"

	// resumeStateVersion 恢复状态格式版本：结构变更时递增，旧 checkpoint 拒绝恢复。
	resumeStateVersion = 1

	// defaultHostChunkSize 分段视图默认主机块大小。
	defaultHostChunkSize = 128

	// defaultPortSegmentSize 分段视图默认端口段大小。
	defaultPortSegmentSize = 1000

	// segmentProgressInterval 分段进度入库周期（每 N 批写一次，4.9）。
	segmentProgressInterval = 20
)

// segmentView 分段视图（P1 5.2 host chunk → port segment → batch 的落实）。
// 全部由任务空间推导（O(hosts+ports) 构建，O(1) 查询），不物化任务。
type segmentView struct {
	HostChunkSize   int `json:"host_chunk_size"`
	PortSegmentSize int `json:"port_segment_size"`
	HostChunks      int `json:"host_chunks"`
	PortSegments    int `json:"port_segments"`

	// PerSubnet 每个 /24 前缀的主机数（网段维度进度可查询）。
	PerSubnet map[string]int `json:"per_subnet"`
}

// buildSegmentView 由主机与端口列表构建分段视图。
func buildSegmentView(hosts []string, ports []int) *segmentView {
	view := &segmentView{
		HostChunkSize:   defaultHostChunkSize,
		PortSegmentSize: defaultPortSegmentSize,
		PerSubnet:       make(map[string]int),
	}
	if len(hosts) > 0 {
		view.HostChunks = (len(hosts) + view.HostChunkSize - 1) / view.HostChunkSize
	}
	if len(ports) > 0 {
		view.PortSegments = (len(ports) + view.PortSegmentSize - 1) / view.PortSegmentSize
	}
	for _, h := range hosts {
		view.PerSubnet[subnetPrefix(h)]++
	}
	return view
}

// Describe 返回分段视图摘要（日志用）。
func (v *segmentView) Describe() string {
	if v == nil {
		return ""
	}
	var parts []string
	for prefix, count := range v.PerSubnet {
		parts = append(parts, prefix+".x:"+strconv.Itoa(count))
	}
	subnetSummary := strings.Join(parts, ",")
	if len(parts) > 8 {
		subnetSummary = fmt.Sprintf("%d subnets", len(v.PerSubnet))
	}
	return fmt.Sprintf("host_chunks=%d(%d/chunk) port_segments=%d(%d/segment) subnets=[%s]",
		v.HostChunks, v.HostChunkSize, v.PortSegments, v.PortSegmentSize, subnetSummary)
}

// taskSpaceCheckpoint 任务空间快照，写入 taskSpaceStage checkpoint。
type taskSpaceCheckpoint struct {
	Version          int            `json:"version"`
	Hosts            []string       `json:"hosts"`
	HostsFingerprint string         `json:"hosts_fp"`
	PortsFingerprint string         `json:"ports_fp"`
	TotalTasks       int64          `json:"total_tasks"`
	BatchSize        int            `json:"batch_size"`
	TotalBatch       int            `json:"total_batch"`
	Tiered           bool           `json:"tiered"`
	Segment          *segmentView   `json:"segment"`
}

// fingerprintPorts 计算端口列表指纹（FNV-1a，含顺序）。
func fingerprintPorts(ports []int) string {
	h := fnv.New64a()
	for _, p := range ports {
		fmt.Fprintf(h, "%d,", p)
	}
	return strconv.FormatUint(h.Sum64(), 16)
}

// fingerprintHosts 计算主机列表指纹（FNV-1a，含顺序）。
func fingerprintHosts(hosts []string) string {
	h := fnv.New64a()
	for _, host := range hosts {
		fmt.Fprint(h, host)
		h.Write([]byte{0})
	}
	return strconv.FormatUint(h.Sum64(), 16)
}

// saveTaskSpaceCheckpoint 写任务空间快照（覆盖语义由调用方保证：每次扫描开始时恰好写一次）。
func saveTaskSpaceCheckpoint(ctx *pipeline.Context, hosts []string, ports []int, totalTasks int64, batchSize, totalBatch int, tiered bool) {
	if ctx.Store == nil || ctx.ScanID <= 0 {
		return
	}
	cp := &taskSpaceCheckpoint{
		Version:          resumeStateVersion,
		Hosts:            hosts,
		HostsFingerprint: fingerprintHosts(hosts),
		PortsFingerprint: fingerprintPorts(ports),
		TotalTasks:       totalTasks,
		BatchSize:        batchSize,
		TotalBatch:       totalBatch,
		Tiered:           tiered,
		Segment:          buildSegmentView(hosts, ports),
	}
	stateJSON, err := json.Marshal(cp)
	if err != nil {
		return
	}
	_ = ctx.Store.SaveCheckpoint(ctx.ScanID, taskSpaceStage,
		map[string]any{"total_tasks": totalTasks},
		map[string]any{"total_batch": totalBatch},
		json.RawMessage(stateJSON))
}

// loadTaskSpace 从 checkpoint 记录解析任务空间快照。
func loadTaskSpace(cp *storeCheckpointRow) (*taskSpaceCheckpoint, error) {
	if cp == nil || cp.Stage != taskSpaceStage {
		return nil, fmt.Errorf("no task space checkpoint")
	}
	var ts taskSpaceCheckpoint
	if err := json.Unmarshal([]byte(cp.State), &ts); err != nil {
		return nil, fmt.Errorf("corrupt task space checkpoint: %w", err)
	}
	if ts.Version != resumeStateVersion {
		return nil, fmt.Errorf("task space checkpoint version %d != %d", ts.Version, resumeStateVersion)
	}
	return &ts, nil
}

// buildResumeState 由任务空间与逐批坐标构造恢复状态（main 注入 pipeline.Context 用）。
func buildResumeState(ts *taskSpaceCheckpoint, coord *storeCheckpointRow) *pipeline.ResumeState {
	rs := &pipeline.ResumeState{
		Stage:            "PortScan",
		Version:          ts.Version,
		Hosts:            ts.Hosts,
		HostsFingerprint: ts.HostsFingerprint,
		PortsFingerprint: ts.PortsFingerprint,
		TotalTasks:       ts.TotalTasks,
	}
	if coord != nil && coord.Stage == "PortScan" {
		var state map[string]any
		if err := json.Unmarshal([]byte(coord.State), &state); err == nil {
			rs.IterHostIdx = intFromState(state, "iter_host_idx")
			rs.IterPortIdx = intFromState(state, "iter_port_idx")
			rs.CompletedTasks = int64FromState(state, "completed")
			rs.OpenPorts = int64FromState(state, "open_ports")
			rs.Errors = int64FromState(state, "errors")
			rs.Timeouts = int64FromState(state, "timeouts")
			rs.Batch = intFromState(state, "batch")
			rs.TotalBatch = intFromState(state, "total_batch")
		}
	}
	return rs
}

func intFromState(state map[string]any, key string) int {
	if v, ok := state[key].(float64); ok {
		return int(v)
	}
	return 0
}

func int64FromState(state map[string]any, key string) int64 {
	if v, ok := state[key].(float64); ok {
		return int64(v)
	}
	return 0
}

// storeCheckpointRow checkpoint 行的本地最小抽象（避免 portscan 直接依赖 store 内部结构）。
type storeCheckpointRow struct {
	Stage string
	State string
}

// iterInputHosts 返回迭代器输入主机列表（恢复指纹校验用，只读）。
func iterInputHosts(iter *taskIterator) []string { return iter.hosts }

// iterPorts 返回迭代器输入端口列表（恢复指纹校验用，只读）。
func iterPorts(iter *taskIterator) []int { return iter.ports }

// PrepareResumeTaskSpace 写任务空间快照并返回恢复上下文：
//   - 全新扫描（ctx.Resume == nil）：写 TaskSpace checkpoint，返回 nil；
//   - 恢复扫描（ctx.Resume != nil）：解析 TaskSpace checkpoint，返回任务空间与逐批坐标。
//
// 该函数在 Stage.Run 构造迭代器后、runPortBatches 开始前调用一次。
func PrepareResumeTaskSpace(ctx *pipeline.Context, hosts []string, ports []int, totalTasks int64, batchSize, totalBatch int, tiered bool) *taskSpaceCheckpoint {
	saveTaskSpaceCheckpoint(ctx, hosts, ports, totalTasks, batchSize, totalBatch, tiered)
	if ctx.Resume == nil || ctx.Store == nil || ctx.ScanID <= 0 {
		return nil
	}
	cp, err := ctx.Store.GetLatestCheckpointByStage(ctx.ScanID, taskSpaceStage)
	if err != nil || cp == nil {
		return nil
	}
	row := &storeCheckpointRow{Stage: cp.Stage, State: cp.State}
	ts, err := loadTaskSpace(row)
	if err != nil {
		return nil
	}
	return ts
}

// loadTaskSpaceFromContext 从已注入的恢复状态间接取分段视图（恢复日志展示用）。
// 恢复路径中 TaskSpace 快照与坐标来自同一 checkpoint 集，可独立失败。
func loadTaskSpaceFromContext(ctx *pipeline.Context) *taskSpaceCheckpoint {
	if ctx == nil || ctx.Store == nil || ctx.ScanID <= 0 {
		return nil
	}
	cp, err := ctx.Store.GetLatestCheckpointByStage(ctx.ScanID, taskSpaceStage)
	if err != nil || cp == nil {
		return nil
	}
	ts, err := loadTaskSpace(&storeCheckpointRow{Stage: cp.Stage, State: cp.State})
	if err != nil {
		return nil
	}
	return ts
}

// LoadResumeState 恢复入口（main.go 调用）：
// 读取 TaskSpace 与 PortScan 逐批 checkpoint，构造 pipeline.ResumeState。
// 返回 nil 表示无有效断点（全新扫描路径）。
func LoadResumeState(db *store.DB, scanID int64) *pipeline.ResumeState {
	if db == nil || scanID <= 0 {
		return nil
	}
	tsRow, err := db.GetLatestCheckpointByStage(scanID, taskSpaceStage)
	if err != nil || tsRow == nil {
		return nil
	}
	ts, err := loadTaskSpace(&storeCheckpointRow{Stage: tsRow.Stage, State: tsRow.State})
	if err != nil {
		return nil
	}
	coordRow, err := db.GetLatestCheckpointByStage(scanID, "PortScan")
	if err != nil {
		coordRow = nil
	}
	var coord *storeCheckpointRow
	if coordRow != nil {
		coord = &storeCheckpointRow{Stage: coordRow.Stage, State: coordRow.State}
	}
	return buildResumeState(ts, coord)
}

// =============================================================================
// P14 回归加固 4.9: 分段进度入库可查询
// =============================================================================

// segmentStage 分段进度 checkpoint 的 stage 标识。
// 与 TaskSpace/逐批坐标不同，它面向"查询"而非"恢复"：
// 按 scan_id 查询该 stage 即可得到最近一次记录的网段维度扫描进度。
const segmentStage = "PortScan.Segment"

// SegmentProgress 网段维度扫描进度（可 JSON 序列化，存于 checkpoint state）。
type SegmentProgress struct {
	Version         int      `json:"version"`
	HostChunk       int      `json:"host_chunk"`        // 当前主机块（1-based）
	HostChunks      int      `json:"host_chunks"`
	PortSegment     int      `json:"port_segment"`      // 当前端口段（1-based）
	PortSegments    int      `json:"port_segments"`
	SubnetsTotal    int      `json:"subnets_total"`
	SubnetsDone     []string `json:"subnets_done"`      // 已完整扫过的 /24 前缀
	SubnetCurrent   string   `json:"subnet_current"`    // 当前正在扫的 /24 前缀
	CompletedTasks  int64    `json:"completed_tasks"`
	TotalTasks      int64    `json:"total_tasks"`
}

// buildSegmentProgress 由迭代器当前位置与任务空间推导网段维度进度。
// O(hosts) 计算，仅在每个记录周期（segmentProgressInterval 批次）调用一次。
func buildSegmentProgress(iter *taskIterator, ts *taskSpaceCheckpoint, completed, total int64) *SegmentProgress {
	if iter == nil {
		return nil
	}
	hosts := iterInputHosts(iter)
	ports := iterPorts(iter)
	hostIdx, portIdx := iter.Position()

	p := &SegmentProgress{
		Version:        resumeStateVersion,
		CompletedTasks: completed,
		TotalTasks:     total,
	}

	chunkSize := defaultHostChunkSize
	segSize := defaultPortSegmentSize
	if ts != nil && ts.Segment != nil {
		if ts.Segment.HostChunkSize > 0 {
			chunkSize = ts.Segment.HostChunkSize
		}
		if ts.Segment.PortSegmentSize > 0 {
			segSize = ts.Segment.PortSegmentSize
		}
		p.HostChunks = ts.Segment.HostChunks
		p.PortSegments = ts.Segment.PortSegments
		p.SubnetsTotal = len(ts.Segment.PerSubnet)
	}
	if len(hosts) > 0 {
		p.HostChunks = (len(hosts) + chunkSize - 1) / chunkSize
	}
	if len(ports) > 0 {
		p.PortSegments = (len(ports) + segSize - 1) / segSize
	}
	p.HostChunk = hostIdx/chunkSize + 1
	p.PortSegment = portIdx/segSize + 1
	if p.HostChunk > p.HostChunks {
		p.HostChunk = p.HostChunks
	}

	// 网段维度：某 /24 全部主机都在当前位置之前才算"已完整扫过"；
	// 当前位置所在 /24 为"正在扫"。
	type subnetInfo struct{ first, last int }
	subnetOrder := map[string]*subnetInfo{}
	var order []string
	for i, h := range hosts {
		prefix := subnetPrefix(h)
		if prefix == "" {
			continue
		}
		if si, ok := subnetOrder[prefix]; ok {
			si.last = i
		} else {
			subnetOrder[prefix] = &subnetInfo{first: i, last: i}
			order = append(order, prefix)
		}
		if i == hostIdx && p.SubnetCurrent == "" {
			p.SubnetCurrent = prefix
		}
	}
	if p.SubnetCurrent == "" && len(order) > 0 {
		p.SubnetCurrent = order[len(order)-1]
	}
	for _, prefix := range order {
		si := subnetOrder[prefix]
		if si.last < hostIdx {
			p.SubnetsDone = append(p.SubnetsDone, prefix)
		}
	}
	return p
}

// saveSegmentProgress 把网段维度进度写入 segmentStage checkpoint（查询用，不参与恢复决策）。
func saveSegmentProgress(ctx *pipeline.Context, iter *taskIterator, ts *taskSpaceCheckpoint, completed, total int64) {
	if ctx.Store == nil || ctx.ScanID <= 0 || iter == nil {
		return
	}
	p := buildSegmentProgress(iter, ts, completed, total)
	if p == nil {
		return
	}
	stateJSON, err := json.Marshal(p)
	if err != nil {
		return
	}
	_ = ctx.Store.SaveCheckpoint(ctx.ScanID, segmentStage,
		map[string]any{"completed": completed},
		map[string]any{"remaining": total - completed},
		json.RawMessage(stateJSON))
}

// GetSegmentProgress 查询入口（CLI/报告用）：读取最近一次分段进度 checkpoint。
func GetSegmentProgress(db *store.DB, scanID int64) (*SegmentProgress, error) {
	if db == nil || scanID <= 0 {
		return nil, fmt.Errorf("invalid query args")
	}
	row, err := db.GetLatestCheckpointByStage(scanID, segmentStage)
	if err != nil || row == nil {
		return nil, fmt.Errorf("no segment progress for scan #%d", scanID)
	}
	var p SegmentProgress
	if err := json.Unmarshal([]byte(row.State), &p); err != nil {
		return nil, fmt.Errorf("corrupt segment progress: %w", err)
	}
	return &p, nil
}
