package vuln

import (
	"ascan/internal/config"
	"ascan/internal/log"
	"ascan/internal/pipeline"
	"ascan/internal/result"
	"io"
	"os"
	"testing"
)

type fakeMetaPlugin struct{ name string }

func (p *fakeMetaPlugin) Name() string        { return p.name }
func (p *fakeMetaPlugin) Ports() []int        { return nil }
func (p *fakeMetaPlugin) Protocols() []string { return nil }
func (p *fakeMetaPlugin) Types() []string     { return []string{TypeLocal} }
func (p *fakeMetaPlugin) Run(*PluginContext) error {
	return nil
}
func (p *fakeMetaPlugin) PluginCapability() string { return CapCredential }
func (p *fakeMetaPlugin) PluginWeight() int        { return 7 }
func (p *fakeMetaPlugin) PluginRisky() bool        { return true }

func TestPluginMetadataHelpers(t *testing.T) {
	p := &fakeMetaPlugin{name: "x"}
	if PluginCapability(p) != CapCredential {
		t.Fatalf("capability 读取失败: %s", PluginCapability(p))
	}
	if PluginWeight(p) != 7 {
		t.Fatalf("weight 读取失败: %d", PluginWeight(p))
	}
	if !PluginRisky(p) {
		t.Fatal("risky 读取失败")
	}

	// 未实现元数据的插件走默认值
	plain := &LegacyPlugin{PluginName: "plain"}
	if PluginCapability(plain) != "" {
		t.Fatalf("默认 capability 应为空: %s", PluginCapability(plain))
	}
	if PluginWeight(plain) != 1 {
		t.Fatalf("默认 weight 应为 1: %d", PluginWeight(plain))
	}
	if PluginRisky(plain) {
		t.Fatal("默认 risky 应为 false")
	}
}

func TestQuarantine(t *testing.T) {
	q := newPluginQuarantine()
	// 前两次失败尚未达到阈值
	for i := 0; i < quarantineThreshold-1; i++ {
		if q.record("slow", true) {
			t.Fatalf("第 %d 次失败不应达到阈值", i+1)
		}
	}
	// 第 3 次失败达到阈值
	if !q.record("slow", true) {
		t.Fatal("达到阈值时 record 应返回 true")
	}
	if !q.quarantined("slow") {
		t.Fatal("达到阈值后应进入降级")
	}
	q.record("slow", false)
	if q.quarantined("slow") {
		t.Fatal("成功后应解除降级")
	}
	if q.record("other", true) || q.quarantined("other") {
		t.Fatal("单次失败不应触发降级")
	}
}

func TestSaveFindingStoresExploitMarkers(t *testing.T) {
	collector, err := result.NewCollector(os.DevNull, "txt")
	if err != nil {
		t.Fatal(err)
	}
	defer collector.Close()

	logger := log.New("ALL", true, true, io.Discard)
	ctx := &PluginContext{
		Target:     pipeline.ServiceResult{Host: "127.0.0.1", Port: 6379, Service: "redis"},
		Config:     config.DefaultConfig(),
		Logger:     logger,
		Collector:  collector,
		PluginName: "redis",
	}

	SaveExploit(ctx, "redis-write-key", "127.0.0.1", 6379, true, "file written", "写入目标文件系统")
	results := collector.Results()
	if len(results) != 1 {
		t.Fatalf("应保存 1 条结果, got %d", len(results))
	}
	r := results[0]
	if r.Details["source"] != "exploit" {
		t.Errorf("exploit 结果应标记 source=exploit")
	}
	if r.Details["exploit_attempted"] != true || r.Details["exploit_success"] != true {
		t.Errorf("缺少利用标记: %+v", r.Details)
	}
	if r.Details["exploit_id"] != "redis-write-key" {
		t.Errorf("缺少 exploit_id: %+v", r.Details)
	}
	if r.Details["severity"] != "critical" {
		t.Errorf("成功利用 severity 应为 critical: %+v", r.Details)
	}
}
