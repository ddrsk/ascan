package scanopt

import (
	"testing"
)

func TestTop10PortList(t *testing.T) {
	if len(Top10PortList) != 10 {
		t.Errorf("expected 10 ports, got %d", len(Top10PortList))
	}

	// 验证包含关键端口
	expected := map[int]bool{80: true, 443: true, 22: true, 21: true, 3389: true, 445: true}
	for _, port := range Top10PortList {
		if expected[port] {
			delete(expected, port)
		}
	}
	if len(expected) > 0 {
		t.Errorf("missing expected ports: %v", expected)
	}
}

func TestTop100PortList(t *testing.T) {
	if len(Top100PortList) < 90 {
		t.Errorf("expected at least 90 ports in Top100, got %d", len(Top100PortList))
	}
}

func TestTop1000PortList(t *testing.T) {
	if len(Top1000PortList) < 900 {
		t.Errorf("expected at least 900 ports in Top1000, got %d", len(Top1000PortList))
	}
}

func TestGenerateFullPortList(t *testing.T) {
	ports := GenerateFullPortList()
	if len(ports) != 65535 {
		t.Errorf("expected 65535 ports, got %d", len(ports))
	}
	if ports[0] != 1 || ports[65534] != 65535 {
		t.Errorf("port range incorrect: first=%d, last=%d", ports[0], ports[65534])
	}
}

func TestGetNextTier(t *testing.T) {
	tests := []struct {
		current PortTier
		next    PortTier
	}{
		{TierTop10, TierTop100},
		{TierTop100, TierTop1000},
		{TierTop1000, TierAll},
		{TierAll, 0},
	}

	for _, tt := range tests {
		next := GetNextTier(tt.current)
		if next != tt.next {
			t.Errorf("GetNextTier(%d) = %d, want %d", tt.current, next, tt.next)
		}
	}
}

func TestDefaultTierConfig(t *testing.T) {
	cfg := DefaultTierConfig()
	if !cfg.EnableTieredScan {
		t.Error("expected EnableTieredScan=true")
	}
	if cfg.MinOpenThreshold != 3 {
		t.Errorf("expected MinOpenThreshold=3, got %d", cfg.MinOpenThreshold)
	}
	if len(cfg.Top10Ports) != 10 {
		t.Errorf("expected 10 Top10 ports, got %d", len(cfg.Top10Ports))
	}
}

func TestShouldContinueToNextTier(t *testing.T) {
	cfg := DefaultTierConfig()

	// 应该继续：open ports >= threshold
	if !cfg.ShouldContinueToNextTier(TierTop10, 5, 1) {
		t.Error("expected to continue with 5 open ports")
	}

	// 不应该继续：open ports < threshold
	if cfg.ShouldContinueToNextTier(TierTop10, 1, 1) {
		t.Error("expected not to continue with 1 open port")
	}

	// 不应该继续：达到最大阶段数
	cfg.MaxPhase = 2
	if cfg.ShouldContinueToNextTier(TierTop100, 5, 2) {
		t.Error("expected not to continue at max phase")
	}
}

func TestGetPortsForTier(t *testing.T) {
	cfg := DefaultTierConfig()

	tests := []struct {
		tier      PortTier
		minPorts  int
	}{
		{TierTop10, 10},
		{TierTop100, 90},
		{TierTop1000, 900},
		{TierAll, 65535},
	}

	for _, tt := range tests {
		ports := cfg.GetPortsForTier(tt.tier)
		if len(ports) < tt.minPorts {
			t.Errorf("GetPortsForTier(%d) returned %d ports, expected at least %d",
				tt.tier, len(ports), tt.minPorts)
		}
	}
}
