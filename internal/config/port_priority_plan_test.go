package config

import (
	"strings"
	"testing"
)

// TestScanPlanPortOrderDefault 验证默认 PortOrder 展示高价值优先 + 端口喷洒。
func TestScanPlanPortOrderDefault(t *testing.T) {
	cfg := DefaultConfig()
	plan := FormatScanPlan(cfg)
	if !strings.Contains(plan, "PortOrder: high-value-first") {
		t.Errorf("scan plan missing default PortOrder line:\\n%s", plan)
	}
	if !strings.Contains(plan, "port-spray scheduling") {
		t.Errorf("scan plan missing port-spray scheduling hint:\\n%s", plan)
	}
}

// TestScanPlanPortOrderCustom 验证自定义优先级在扫描计划中可见。
func TestScanPlanPortOrderCustom(t *testing.T) {
	cfg := DefaultConfig()
	cfg.RawPortPriority = "6379,8080,22"
	plan := FormatScanPlan(cfg)
	if !strings.Contains(plan, "PortOrder: custom priority (6379,8080,22)") {
		t.Errorf("scan plan missing custom PortOrder:\\n%s", plan)
	}
}

// TestScanPlanPortOrderCustomTruncated 验证长自定义列表在扫描计划中截断展示。
func TestScanPlanPortOrderCustomTruncated(t *testing.T) {
	cfg := DefaultConfig()
	cfg.RawPortPriority = "1,2,3,4,5,6,7,8,9,10,11,12"
	plan := FormatScanPlan(cfg)
	if !strings.Contains(plan, "total 12") {
		t.Errorf("scan plan should truncate long priority list:\\n%s", plan)
	}
}
