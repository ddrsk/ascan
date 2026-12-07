package scanopt

import (
	"testing"
	"time"
)

func TestNewConnPool(t *testing.T) {
	pool := NewConnPool(100)
	if pool == nil {
		t.Fatal("expected non-nil pool")
	}
	if pool.Active() != 0 {
		t.Errorf("expected 0 active connections, got %d", pool.Active())
	}
}

func TestConnPoolStats(t *testing.T) {
	pool := NewConnPool(100)
	defer pool.Close()

	stats := pool.Stats()
	if stats.Hits != 0 || stats.Misses != 0 {
		t.Errorf("expected zero stats, got hits=%d misses=%d", stats.Hits, stats.Misses)
	}
}

func TestDNSCache(t *testing.T) {
	cache := NewDNSCache(100, 5*time.Minute)
	if cache == nil {
		t.Fatal("expected non-nil cache")
	}

	// 测试空缓存
	if cache.Size() != 0 {
		t.Errorf("expected size 0, got %d", cache.Size())
	}

	// 测试 Clear
	cache.Clear()
	if cache.Size() != 0 {
		t.Errorf("expected size 0 after clear, got %d", cache.Size())
	}
}

func TestDNSCacheEviction(t *testing.T) {
	cache := NewDNSCache(3, 5*time.Minute)

	// 添加条目直到超过容量
	cache.mu.Lock()
	for i := 0; i < 5; i++ {
		cache.entries[string(rune('a'+i))] = &dnsEntry{
			addresses: []string{"127.0.0.1"},
			createdAt: time.Now(),
		}
	}
	cache.mu.Unlock()

	// 手动触发淘汰
	cache.mu.Lock()
	cache.evictOldest()
	size := len(cache.entries)
	cache.mu.Unlock()

	// 应该淘汰了 1 个条目（从 5 减到 4）
	if size != 4 {
		t.Errorf("expected 4 entries after eviction, got %d", size)
	}
}

func TestPluginScheduler(t *testing.T) {
	scheduler := NewPluginScheduler()
	if scheduler == nil {
		t.Fatal("expected non-nil scheduler")
	}

	// 注册插件
	scheduler.Register(PluginPriority{
		Name:     "test-plugin",
		Tier:     TierVulnDetection,
		Priority: 10,
		Ports:    []int{8080},
	})

	// 获取分级插件
	plugins := scheduler.GetPluginsByTier(TierVulnDetection)
	if len(plugins) != 1 {
		t.Fatalf("expected 1 plugin, got %d", len(plugins))
	}
	if plugins[0].Name != "test-plugin" {
		t.Errorf("expected plugin name 'test-plugin', got '%s'", plugins[0].Name)
	}

	// 测试执行记录
	if !scheduler.ShouldExecute("test-plugin", "10.0.0.1", 8080) {
		t.Error("expected ShouldExecute to return true before execution")
	}

	scheduler.MarkExecuted("test-plugin", "10.0.0.1", 8080)

	if scheduler.ShouldExecute("test-plugin", "10.0.0.1", 8080) {
		t.Error("expected ShouldExecute to return false after execution")
	}
	if !scheduler.ShouldExecute("test-plugin", "10.0.0.2", 8080) {
		t.Error("expected ShouldExecute to keep a different host executable")
	}

	// 重置
	scheduler.Reset()
	if !scheduler.ShouldExecute("test-plugin", "10.0.0.1", 8080) {
		t.Error("expected ShouldExecute to return true after reset")
	}
}

func TestPluginSchedulerTierConfig(t *testing.T) {
	scheduler := NewPluginScheduler()

	config := scheduler.GetTierConfig(TierVulnDetection)
	if config == nil {
		t.Fatal("expected non-nil config")
	}
	if config.MaxConcurrency != 200 {
		t.Errorf("expected MaxConcurrency=200, got %d", config.MaxConcurrency)
	}

	// 更新配置
	scheduler.SetTierConfig(TierVulnDetection, &SchedTierConfig{
		Tier:           TierVulnDetection,
		MaxConcurrency: 300,
		GlobalTimeout:  60 * time.Second,
		PluginTimeout:  5 * time.Second,
	})

	config = scheduler.GetTierConfig(TierVulnDetection)
	if config.MaxConcurrency != 300 {
		t.Errorf("expected MaxConcurrency=300 after update, got %d", config.MaxConcurrency)
	}
}

func TestDefaultPluginPriorities(t *testing.T) {
	if len(DefaultPluginPriorities) == 0 {
		t.Error("expected non-empty default priorities")
	}

	// 验证每个分级都有插件
	tiers := map[PluginTier]bool{}
	for _, p := range DefaultPluginPriorities {
		tiers[p.Tier] = true
	}

	expectedTiers := []PluginTier{TierInfoCollection, TierVulnDetection, TierBruteForce, TierDeepFingerprint}
	for _, tier := range expectedTiers {
		if !tiers[tier] {
			t.Errorf("no plugins registered for tier %d", tier)
		}
	}
}

func TestStreamWriter(t *testing.T) {
	// 使用临时文件测试
	tmpFile := t.TempDir() + "/test_stream.json"

	sw, err := NewStreamWriter(tmpFile)
	if err != nil {
		t.Fatalf("failed to create stream writer: %v", err)
	}
	defer sw.Close()

	// 写入测试数据
	for i := 0; i < 10; i++ {
		err := sw.Write(StreamResult{
			Time:   time.Now(),
			Type:   "test",
			Host:   "192.168.1.1",
			Port:   80 + i,
			Status: "open",
		})
		if err != nil {
			t.Errorf("failed to write result: %v", err)
		}
	}

	// 等待刷新
	time.Sleep(100 * time.Millisecond)

	stats := sw.Stats()
	if stats.Written != 10 {
		t.Errorf("expected 10 written, got %d", stats.Written)
	}
}

func TestCheckpointManager(t *testing.T) {
	tmpFile := t.TempDir() + "/test_checkpoint.json"

	cm := NewCheckpointManager(tmpFile)
	if cm == nil {
		t.Fatal("expected non-nil checkpoint manager")
	}

	// 保存检查点
	cp := ScanCheckpoint{
		ScanID:     1,
		Stage:      "PortScan",
		Completed:  500,
		Total:      1000,
		LastBatch:  10,
		TotalBatch: 20,
	}
	err := cm.Save(cp)
	if err != nil {
		t.Fatalf("failed to save checkpoint: %v", err)
	}

	// 加载检查点
	loaded, ok := cm.Load(1)
	if !ok {
		t.Fatal("expected to find checkpoint")
	}
	if loaded.Completed != 500 {
		t.Errorf("expected Completed=500, got %d", loaded.Completed)
	}

	// 恢复扫描
	lastBatch, ok := cm.ResumeFrom(1)
	if !ok {
		t.Fatal("expected to resume from checkpoint")
	}
	if lastBatch != 10 {
		t.Errorf("expected lastBatch=10, got %d", lastBatch)
	}

	// 标记完成
	cm.MarkCompleted(1)
	_, ok = cm.Load(1)
	if ok {
		t.Error("expected checkpoint to be removed after completion")
	}
}
