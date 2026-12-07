package portscan

import (
	"ascan/internal/pipeline"
	"ascan/internal/store"
	"testing"
)

// pipelineCtxForTest 构造带 Store 的最小测试上下文。
func pipelineCtxForTest(db *store.DB, scanID int64) *pipeline.Context {
	return &pipeline.Context{Store: db, ScanID: scanID}
}

// TestBuildSegmentProgressCoarse 验证分段进度推导：host chunk / port segment / 子网完成集合。
func TestBuildSegmentProgressCoarse(t *testing.T) {
	var hosts []string
	for i := 1; i <= 200; i++ { // 2 个 C 段
		hosts = append(hosts, "10.0.1."+itoa(i))
		hosts = append(hosts, "10.0.2."+itoa(i))
	}
	ports := []int{80, 443, 22}
	iter := newTaskIterator(hosts, ports)
	ts := buildSegmentView(hosts, ports)

	// 消费 300 个任务后：hostIdx ≈ 150（端口喷洒：先扫完 80 端口的 400 主机？不，
	// 喷洒顺序是先所有主机的 80，再 443...实际 300 个任务 = 300 个 host 的 80 端口）
	for i := 0; i < 300; i++ {
		if _, _, ok := iter.Next(); !ok {
			t.Fatalf("Next()=false at %d", i)
		}
	}

	p := buildSegmentProgress(iter, &taskSpaceCheckpoint{Segment: ts}, 300, int64(len(hosts)*len(ports)))
	if p == nil {
		t.Fatal("progress nil")
	}
	if p.HostChunks != 4 { // 400 主机 / 128 = 4 块
		t.Fatalf("host_chunks = %d, want 4", p.HostChunks)
	}
	if p.PortSegments != 1 {
		t.Fatalf("port_segments = %d, want 1", p.PortSegments)
	}
	if p.SubnetsTotal != 2 {
		t.Fatalf("subnets_total = %d, want 2", p.SubnetsTotal)
	}
	if p.CompletedTasks != 300 {
		t.Fatalf("completed = %d, want 300", p.CompletedTasks)
	}
	if p.SubnetCurrent == "" {
		t.Fatal("subnet_current 不应为空")
	}
	// 端口喷洒下前 300 任务跨两个子网（每个子网前 150 主机），
	// 因此不应有"已完整扫过"的子网。
	if len(p.SubnetsDone) != 0 {
		t.Fatalf("subnets_done = %v, want 空（喷洒顺序下 300 任务未扫完任何 /24）", p.SubnetsDone)
	}
}

// TestSegmentProgressRoundTrip 分段进度写入 checkpoint 后可查询还原。
func TestSegmentProgressRoundTrip(t *testing.T) {
	db := newTestDB(t)
	scanID, err := db.CreateScan("test", "10.0.0.0/24", "{}")
	if err != nil {
		t.Fatalf("create scan: %v", err)
	}

	hosts := []string{"10.0.0.1", "10.0.0.2", "10.0.0.3"}
	ports := []int{22, 80}
	iter := newTaskIterator(hosts, ports)
	ts := buildSegmentView(hosts, ports)

	// 模拟扫描中途写入分段进度
	for i := 0; i < 3; i++ {
		iter.Next()
	}
	saveSegmentProgress(pipelineCtxForTest(db, scanID), iter, &taskSpaceCheckpoint{Segment: ts}, 3, 6)

	got, err := GetSegmentProgress(db, scanID)
	if err != nil {
		t.Fatalf("GetSegmentProgress: %v", err)
	}
	if got.CompletedTasks != 3 || got.TotalTasks != 6 {
		t.Fatalf("got = %+v, want completed=3 total=6", got)
	}
	if got.HostChunks != 1 || got.PortSegments != 1 {
		t.Fatalf("chunks/segments = %d/%d, want 1/1", got.HostChunks, got.PortSegments)
	}
}

// TestGetSegmentProgressEmpty 无记录时返回错误（而非 panic）。
func TestGetSegmentProgressEmpty(t *testing.T) {
	db := newTestDB(t)
	scanID, _ := db.CreateScan("empty", "10.0.0.0/24", "{}")
	if _, err := GetSegmentProgress(db, scanID); err == nil {
		t.Fatal("无分段进度时应返回错误")
	}
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for i > 0 {
		b = append([]byte{byte('0' + i%10)}, b...)
		i /= 10
	}
	return string(b)
}
