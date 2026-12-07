package store

import (
	"path/filepath"
	"testing"
)

// TestDeleteResequence 回归: 删除扫描后剩余 ID 必须连续重排（1,2,3...）
// 且关联表外键同步更新，新建记录 ID 紧接最大值
func TestDeleteResequence(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "t.db")
	db, err := Open(dbPath)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer db.Close()

	// 建 3 条扫描，每条带 1 个 host + 1 个 vuln
	for i := 1; i <= 3; i++ {
		id, err := db.CreateScan("proj", "10.0.0.0/24", "")
		if err != nil {
			t.Fatalf("create: %v", err)
		}
		db.InsertHost(id, "10.0.0."+string(rune('0'+i)), []int{80}, map[int]string{80: "http"}, 1.0)
		db.InsertVuln(id, "10.0.0."+string(rune('0'+i)), 80, "http", "test", 5.0, "d")
	}

	scans, _ := db.ListScans(100)
	if len(scans) != 3 {
		t.Fatalf("期望 3 条扫描, 实际 %d", len(scans))
	}

	// 删除中间的 #2 -> 期望剩余重排为 1,2
	if err := db.DeleteScan(2); err != nil {
		t.Fatalf("delete: %v", err)
	}
	scans, _ = db.ListScans(100)
	if len(scans) != 2 {
		t.Fatalf("删除后期望 2 条, 实际 %d", len(scans))
	}
	gotIDs := []int64{scans[0].ID, scans[1].ID}
	// ListScans 按 id DESC，应为 [2,1]
	if gotIDs[0] != 2 || gotIDs[1] != 1 {
		t.Fatalf("ID 未连续重排, 实际 %v (期望 [2 1])", gotIDs)
	}

	// 新建一条 -> 应为 ID 3（紧接重排后最大值），而非累积的 4
	newID, _ := db.CreateScan("proj", "1.2.3.4", "")
	if newID != 3 {
		t.Fatalf("新建 ID = %d, 期望 3 (不应累积)", newID)
	}

	// 外键完整性: 原 #3 的 host/vuln 现应归属重排后的 #2
	hosts, _ := db.GetScanHosts(2)
	if len(hosts) != 1 {
		t.Fatalf("重排后 scan#2 应有 1 个 host, 实际 %d", len(hosts))
	}
	vulns, _ := db.GetScanVulns(2)
	if len(vulns) != 1 {
		t.Fatalf("重排后 scan#2 应有 1 个 vuln, 实际 %d", len(vulns))
	}

	// 清空后新建应从 1 开始
	if err := db.DeleteAllScans(); err != nil {
		t.Fatalf("deleteAll: %v", err)
	}
	id, _ := db.CreateScan("proj", "x", "")
	if id != 1 {
		t.Fatalf("清空后新建 ID = %d, 期望 1", id)
	}
}
