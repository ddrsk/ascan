package portscan

import (
	"testing"
)

// TestSortPortsByPriorityDefaultTable 验证默认高价值端口表排序：
// 表端口按优先级排前，非表端口保持输入顺序排后。
func TestSortPortsByPriorityDefaultTable(t *testing.T) {
	// 输入混排：8080(11), 22(3), 9999(非表), 80(1), 443(2), 12345(非表), 3306(6)
	in := []int{8080, 22, 9999, 80, 443, 12345, 3306}
	got := sortPortsByPriority(in, nil)

	want := []int{80, 443, 22, 3306, 8080, 9999, 12345}
	if len(got) != len(want) {
		t.Fatalf("len = %d, want %d: %v", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("sorted[%d] = %d, want %d (full: %v)", i, got[i], want[i], got)
		}
	}

	// 输入不被修改
	inWant := []int{8080, 22, 9999, 80, 443, 12345, 3306}
	for i := range in {
		if in[i] != inWant[i] {
			t.Fatalf("input modified at %d: %v", i, in)
		}
	}
}

// TestSortPortsByPriorityCustomOverride 验证自定义优先级表覆盖默认表。
func TestSortPortsByPriorityCustomOverride(t *testing.T) {
	// 自定义表：6379 第一优先、8080 第二；均覆盖默认表中的相对位置
	custom := buildPriorityTable([]int{6379, 8080})
	in := []int{80, 8080, 6379, 22}
	got := sortPortsByPriority(in, custom)

	// 6379、8080 按自定义优先级排前；80、22 为表端口按默认表相对顺序跟随
	want := []int{6379, 8080, 80, 22}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("sorted[%d] = %d, want %d (full: %v)", i, got[i], want[i], got)
		}
	}
}

// TestSortPortsByPriorityStableForNonTable 验证非表端口保持输入顺序
// （保护 Top100/Top1000 等人工频次有序列表）。
func TestSortPortsByPriorityStableForNonTable(t *testing.T) {
	// 全部为非表端口：顺序必须完全保持
	in := []int{9001, 1234, 555, 40000}
	got := sortPortsByPriority(in, nil)
	for i := range in {
		if got[i] != in[i] {
			t.Fatalf("non-table order changed at %d: got %v, want %v", i, got, in)
		}
	}
}

// TestSortPortsByPriorityTierListKeepsFrequencyOrder 验证分级列表
// （如 Top1000 频次序）非表端口不被破坏，表端口被提前。
func TestSortPortsByPriorityTierListKeepsFrequencyOrder(t *testing.T) {
	// 模拟 Top1000 列表片段：80 在最前（频次序），表端口 3389 在后，非表端口夹在中间
	in := []int{80, 199, 3389, 543, 3306, 1001}
	got := sortPortsByPriority(in, nil)

	// 表端口 80(1) 3389(4) 3306(6) 按优先级提前，非表 199,543,1001 保持输入顺序
	want := []int{80, 3389, 3306, 199, 543, 1001}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("sorted[%d] = %d, want %d (full: %v)", i, got[i], want[i], got)
		}
	}
}

// TestParseCustomPriority 验证配置解析：非法项跳过、空返回 nil。
func TestParseCustomPriority(t *testing.T) {
	got := parseCustomPriority("6379, 8080 , abc, 0, 70000, 22")
	if got == nil {
		t.Fatal("parseCustomPriority = nil, want table")
	}
	if _, ok := got[6379]; !ok {
		t.Errorf("6379 missing: %v", got)
	}
	if _, ok := got[8080]; !ok {
		t.Errorf("8080 missing: %v", got)
	}
	if _, ok := got[22]; !ok {
		t.Errorf("22 missing: %v", got)
	}
	if len(got) != 3 {
		t.Errorf("table size = %d, want 3 (invalid entries skipped): %v", len(got), got)
	}
	// 顺序：6379 首现优先级最高
	if got[6379] != 1 || got[8080] != 2 || got[22] != 3 {
		t.Errorf("priority order wrong: %v", got)
	}

	if parseCustomPriority("") != nil {
		t.Error("empty input should return nil")
	}
	if parseCustomPriority("   ") != nil {
		t.Error("blank input should return nil")
	}
	if parseCustomPriority("abc,def") != nil {
		t.Error("all-invalid input should return nil")
	}
}

// TestBuildPriorityTableDedup 验证重复端口取首次出现位置。
func TestBuildPriorityTableDedup(t *testing.T) {
	got := buildPriorityTable([]int{80, 22, 80})
	if got == nil {
		t.Fatal("table = nil, want non-nil")
	}
	if len(got) != 2 {
		t.Fatalf("table size = %d, want 2: %v", len(got), got)
	}
	if got[80] != 1 || got[22] != 2 {
		t.Fatalf("priority wrong: %v", got)
	}
	if buildPriorityTable(nil) != nil {
		t.Error("nil input should return nil")
	}
}

// TestTaskIteratorRespectsPriorityOrder 端到端验证：
// 排序后的端口列表经 taskIterator 端口喷洒生成任务顺序。
func TestTaskIteratorRespectsPriorityOrder(t *testing.T) {
	hosts := []string{"10.0.0.1", "10.0.0.2"}
	sorted := sortPortsByPriority([]int{9999, 22, 80, 3306}, nil)

	iter := newTaskIterator(hosts, sorted)
	if iter.Len() != 4 {
		t.Fatalf("Len = %d, want 4", iter.Len())
	}

	// 第一个端口应为最高优先级 80，且先扫完两台主机（端口喷洒）
	h1, p1, _ := iter.Next()
	h2, p2, _ := iter.Next()
	if p1 != 80 || p2 != 80 {
		t.Fatalf("first two tasks ports = %d,%d, want 80,80 (high-value first)", p1, p2)
	}
	if h1 != "10.0.0.1" || h2 != "10.0.0.2" {
		t.Fatalf("first two tasks hosts = %s,%s, want spray order", h1, h2)
	}

	// 第二个端口应为 22
	_, p3, _ := iter.Next()
	if p3 != 22 {
		t.Fatalf("third task port = %d, want 22", p3)
	}
}
