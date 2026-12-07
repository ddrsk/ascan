package portscan

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"ascan/internal/pipeline"
	"ascan/internal/store"
)

// newTestDB 创建临时 SQLite 库（恢复链路端到端验证用）。
func newTestDB(t *testing.T) *store.DB {
	t.Helper()
	dir := t.TempDir()
	db, err := store.Open(filepath.Join(dir, "resume_test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

// TestResumeCheckpointRoundTrip 端到端验证恢复链路：
//  1. 写 TaskSpace + 逐批坐标 checkpoint（模拟扫描中断）
//  2. LoadResumeState 读回构造 ResumeState
//  3. 新迭代器 Seek 到恢复坐标后继续消费
//  4. 前缀 + 恢复段 == 全量任务序列（不重扫、不漏扫）
func TestResumeCheckpointRoundTrip(t *testing.T) {
	db := newTestDB(t)
	scanID, err := db.CreateScan("test", "10.0.0.0/24", "{}")
	if err != nil {
		t.Fatalf("create scan: %v", err)
	}

	hosts := []string{"10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"}
	ports := []int{22, 80, 443, 8080}
	totalTasks := int64(len(hosts) * len(ports))
	batchSize := defaultBatchSize
	totalBatch := countBatches(totalTasks, int64(batchSize))

	// ---- 阶段 1：模拟一次扫描（写 TaskSpace + 消费 5 个任务后保存坐标）----
	ctx := &pipeline.Context{Store: db, ScanID: scanID}

	// 先写 TaskSpace（与 PrepareResumeTaskSpace 路径一致）
	PrepareResumeTaskSpace(ctx, hosts, ports, totalTasks, batchSize, totalBatch, false)

	iter1 := newTaskIterator(hosts, ports)
	if iter1.Total() != totalTasks {
		t.Fatalf("total = %d, want %d", iter1.Total(), totalTasks)
	}
	const consumed = 5
	for i := 0; i < consumed; i++ {
		if _, _, ok := iter1.Next(); !ok {
			t.Fatalf("Next()=false at %d", i)
		}
	}
	hostIdx, portIdx := iter1.Position()
	// 保存逐批坐标（与 saveCheckpointWithIterator 相同的状态字段）
	state := map[string]any{
		"batch":          1,
		"total_batch":    totalBatch,
		"completed":      int64(consumed),
		"total":          totalTasks,
		"workers":        10,
		"iter_host_idx":  hostIdx,
		"iter_port_idx":  portIdx,
		"iter_remaining": iter1.remaining(),
		"open_ports":     int64(1),
		"errors":         int64(0),
		"timeouts":       int64(0),
	}
	if err := db.SaveCheckpoint(scanID, "PortScan",
		map[string]any{"completed": int64(consumed)},
		map[string]any{"remaining": totalTasks - consumed}, state); err != nil {
		t.Fatalf("save coordinate checkpoint: %v", err)
	}

	// ---- 阶段 2：恢复（LoadResumeState -> Seek -> 继续消费）----
	rs := LoadResumeState(db, scanID)
	if rs == nil {
		t.Fatal("LoadResumeState = nil, want valid resume state")
	}
	if rs.IterHostIdx != hostIdx || rs.IterPortIdx != portIdx {
		t.Fatalf("coordinate mismatch: got (%d,%d), want (%d,%d)",
			rs.IterHostIdx, rs.IterPortIdx, hostIdx, portIdx)
	}
	if rs.CompletedTasks != consumed {
		t.Fatalf("completed = %d, want %d", rs.CompletedTasks, consumed)
	}
	if rs.HostsFingerprint != fingerprintHosts(hosts) {
		t.Fatal("hosts fingerprint mismatch after round trip")
	}
	if rs.PortsFingerprint != fingerprintPorts(ports) {
		t.Fatal("ports fingerprint mismatch after round trip")
	}
	if len(rs.Hosts) != len(hosts) {
		t.Fatalf("hosts = %d, want %d", len(rs.Hosts), len(hosts))
	}

	// 恢复迭代器并继续消费
	resumedIter := newTaskIterator(hosts, ports)
	resumedIter.Seek(rs.IterHostIdx, rs.IterPortIdx)
	var rest []string
	for {
		h, p, ok := resumedIter.Next()
		if !ok {
			break
		}
		rest = append(rest, h+":"+strconv.Itoa(p))
	}

	// 全量序列
	fullIter := newTaskIterator(hosts, ports)
	var all []string
	for {
		h, p, ok := fullIter.Next()
		if !ok {
			break
		}
		all = append(all, h+":"+strconv.Itoa(p))
	}

	if len(all) != int(totalTasks) {
		t.Fatalf("all = %d, want %d", len(all), totalTasks)
	}
	if len(rest) != len(all)-consumed {
		t.Fatalf("rest = %d, want %d (no rescan, no miss)", len(rest), len(all)-consumed)
	}
	for i := 0; i < consumed; i++ {
		for _, r := range rest {
			if r == all[i] {
				t.Fatalf("rescanned task %s (should be skipped)", all[i])
			}
		}
	}
	for i := consumed; i < len(all); i++ {
		if rest[i-consumed] != all[i] {
			t.Fatalf("resume order mismatch at %d: got %s, want %s", i-consumed, rest[i-consumed], all[i])
		}
	}
}

// TestResumeFingerprintMismatch 指纹不一致时拒绝恢复坐标（防目标变化后漏扫）。
// runPortBatches 中按指纹判定后从零开始，这里验证 LoadResumeState 与指纹函数的一致性。
func TestResumeFingerprintMismatch(t *testing.T) {
	db := newTestDB(t)
	scanID, _ := db.CreateScan("test", "10.0.0.0/24", "{}")
	ctx := &pipeline.Context{Store: db, ScanID: scanID}

	hosts := []string{"10.0.0.1", "10.0.0.2"}
	ports := []int{22, 80}
	PrepareResumeTaskSpace(ctx, hosts, ports, 4, defaultBatchSize, 1, false)

	rs := LoadResumeState(db, scanID)
	if rs == nil {
		t.Fatal("resume state = nil")
	}

	// 目标变化后指纹必然不同
	if rs.HostsFingerprint == fingerprintHosts([]string{"10.0.0.9"}) {
		t.Fatal("different targets should produce different fingerprints")
	}
	// 端口顺序变化后指纹不同（指纹含顺序）
	reordered := []int{80, 22}
	if rs.PortsFingerprint == fingerprintPorts(reordered) {
		t.Fatal("reordered ports should produce different fingerprints")
	}
}

// TestBuildResumeStateCoordinateDecoding 验证 state JSON 数值解码（float64 路径）。
func TestBuildResumeStateCoordinateDecoding(t *testing.T) {
	stateJSON := `{"iter_host_idx":2,"iter_port_idx":1,"completed":5,"open_ports":1,"errors":0,"timeouts":0,"batch":1,"total_batch":1}`
	row := &storeCheckpointRow{Stage: "PortScan", State: stateJSON}
	ts := &taskSpaceCheckpoint{Version: resumeStateVersion}

	rs := buildResumeState(ts, row)
	if rs.IterHostIdx != 2 || rs.IterPortIdx != 1 {
		t.Fatalf("coordinate = (%d,%d), want (2,1)", rs.IterHostIdx, rs.IterPortIdx)
	}
	if rs.CompletedTasks != 5 || rs.OpenPorts != 1 {
		t.Fatalf("counters = (completed=%d, open=%d), want (5,1)", rs.CompletedTasks, rs.OpenPorts)
	}
}

// TestSegmentViewConsistency 分段视图与任务空间一致性（恢复日志展示依赖）。
func TestSegmentViewConsistency(t *testing.T) {
	hosts := make([]string, 0, 300)
	for i := 1; i <= 300; i++ {
		hosts = append(hosts, fmt.Sprintf("10.0.1.%d", i))
	}
	ports := make([]int, 0, 2500)
	for p := 1; p <= 2500; p++ {
		ports = append(ports, p)
	}
	view := buildSegmentView(hosts, ports)
	if view.HostChunks != 3 { // ceil(300/128)
		t.Fatalf("host chunks = %d, want 3", view.HostChunks)
	}
	if view.PortSegments != 3 { // ceil(2500/1000)
		t.Fatalf("port segments = %d, want 3", view.PortSegments)
	}
	if view.PerSubnet["10.0.1"] != 300 {
		t.Fatalf("per-subnet count = %d, want 300", view.PerSubnet["10.0.1"])
	}
	if view.Describe() == "" {
		t.Fatal("describe should be non-empty")
	}

	// 序列化/反序列化守恒（checkpoint JSON 路径）
	cp := &taskSpaceCheckpoint{
		Version:          resumeStateVersion,
		Hosts:            hosts,
		HostsFingerprint: fingerprintHosts(hosts),
		PortsFingerprint: fingerprintPorts(ports),
		TotalTasks:       int64(len(hosts) * len(ports)),
		Segment:          view,
	}
	data, err := json.Marshal(cp)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var back taskSpaceCheckpoint
	if err := json.Unmarshal(data, &back); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if back.Segment == nil || back.Segment.HostChunks != view.HostChunks || back.Segment.PortSegments != view.PortSegments {
		t.Fatal("segment view lost after round trip")
	}
	if back.HostsFingerprint != cp.HostsFingerprint {
		t.Fatal("fingerprint changed after round trip")
	}
	_ = os.DevNull
}
