package portscan

import (
	"runtime"
	"strconv"
	"testing"
)

// buildC segmentHosts 生成 10 个 C 段的主机列表（每个 /24 的 .1-.254，共 2540 台）。
func buildCSegmentHosts(subnetCount int) []string {
	hosts := make([]string, 0, subnetCount*254)
	for c := 1; c <= subnetCount; c++ {
		for last := 1; last <= 254; last++ {
			hosts = append(hosts, "10.0."+strconv.Itoa(c)+"."+strconv.Itoa(last))
		}
	}
	return hosts
}

// fullPortTaskCount 10 个 C 段全端口的任务总数（2540 × 65535）。
var fullPortTaskCount = int64(10 * 254) * int64(65535)

// TestTaskIteratorMemoryBoundedFullPort 模拟 P14 基准场景（10 个 C 段全端口）：
// 全量消费流式迭代器，验证内存峰值与任务总数无关。
//
// 验收标准（ROADMAP 10.9 L1）：任务生成阶段内存峰值 < 200MB。
// 对比：旧 makeBatches 在该规模下仅任务结构即需数 GB（1.66 亿 × ~24B ≈ 4GB）。
//
// 全量消费 1.66 亿次 Next() 约需 10 秒级，-short 模式跳过。
func TestTaskIteratorMemoryBoundedFullPort(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping full-scale memory test in -short mode")
	}

	const memBudgetBytes = 200 << 20 // 200MB

	hosts := buildCSegmentHosts(10)
	ports := make([]int, 0, 65535)
	for p := 1; p <= 65535; p++ {
		ports = append(ports, p)
	}

	ForceGC := func() int64 {
		runtime.GC()
		runtime.GC()
		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)
		return int64(ms.HeapAlloc)
	}

	base := ForceGC()

	iter := newTaskIterator(hosts, ports)
	if iter.Total() != fullPortTaskCount {
		t.Fatalf("Total = %d, want %d", iter.Total(), fullPortTaskCount)
	}

	scanner := newTaskBatchScanner(iter, defaultBatchSize)
	var consumed int64
	var peak int64 = base
	for {
		batch, ok := scanner.Next()
		if !ok {
			break
		}
		consumed += int64(len(batch))
		// 每 2000 批（约 820 万任务）采样一次堆内存
		if consumed%(defaultBatchSize*2000) < int64(defaultBatchSize) {
			if cur := ForceGC(); cur > peak {
				peak = cur
			}
		}
	}

	if consumed != fullPortTaskCount {
		t.Fatalf("consumed = %d, want %d (must be exact: no loss, no duplication)", consumed, fullPortTaskCount)
	}

	peakAfter := ForceGC()
	if peakAfter > peak {
		peak = peakAfter
	}

	growth := peak - base
	t.Logf("base=%d bytes, peak=%d bytes, growth=%d bytes (%.1f MB), tasks=%d",
		base, peak, growth, float64(growth)/(1<<20), consumed)

	if growth > memBudgetBytes {
		t.Fatalf("memory growth = %.1f MB, budget %.1f MB — task generation is not O(1)",
			float64(growth)/(1<<20), float64(memBudgetBytes)/(1<<20))
	}
}

// BenchmarkTaskIteratorNext 单任务生成成本基准（用于回归对比）。
func BenchmarkTaskIteratorNext(b *testing.B) {
	hosts := buildCSegmentHosts(1) // 254 hosts
	ports := []int{22, 80, 443, 3389, 8080, 6379, 3306, 445}
	iter := newTaskIterator(hosts, ports)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, ok := iter.Next(); !ok {
			iter.hostIdx = 0
			iter.portIdx = 0
		}
	}
}

// BenchmarkTaskBatchScannerConsume 批次消费成本基准。
func BenchmarkTaskBatchScannerConsume(b *testing.B) {
	hosts := buildCSegmentHosts(1)
	ports := make([]int, 0, 1000)
	for p := 1; p <= 1000; p++ {
		ports = append(ports, p)
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		b.StopTimer()
		iter := newTaskIterator(hosts, ports)
		scanner := newTaskBatchScanner(iter, defaultBatchSize)
		b.StartTimer()

		for {
			_, ok := scanner.Next()
			if !ok {
				break
			}
		}
	}
}
