package config

import (
	"os"
	"reflect"
	"testing"
)

func TestParsePorts(t *testing.T) {
	tests := []struct {
		in   string
		want []int
	}{
		{"80", []int{80}},
		{"80,443,8080", []int{80, 443, 8080}},
		{"80-82", []int{80, 81, 82}},
		{"82-80", []int{80, 81, 82}},   // 反向区间归一
		{"80,80,443", []int{80, 443}},  // 去重
		{"0,80,70000", []int{80}},      // 越界过滤
		{"", nil},                      // 空
		{" 80 , 443 ", []int{80, 443}}, // 空白容错
		{"65535", []int{65535}},        // 边界
		{"1-3,2-4", []int{1, 2, 3, 4}}, // 区间去重合并
	}
	for _, tt := range tests {
		got := ParsePorts(tt.in)
		if !reflect.DeepEqual(got, tt.want) {
			t.Errorf("ParsePorts(%q) = %v, want %v", tt.in, got, tt.want)
		}
	}
}

func TestParseSingleIP(t *testing.T) {
	tests := []struct {
		in      string
		wantLen int
		first   string // 期望首个元素（部分场景）
	}{
		{"192.168.1.1", 1, "192.168.1.1"},
		{"192.168.1.1-3", 3, "192.168.1.1"},
		{"10.0.0.0/30", 4, "10.0.0.0"},
		{"example.com", 1, "example.com"},
		{"not-an-ip-$%", 0, ""},
		{"256.1.1.1", 0, ""}, // 非法 IP
	}
	for _, tt := range tests {
		got := parseSingleIP(tt.in)
		if len(got) != tt.wantLen {
			t.Errorf("parseSingleIP(%q) len = %d, want %d (got=%v)", tt.in, len(got), tt.wantLen, got)
			continue
		}
		if tt.wantLen > 0 && got[0] != tt.first {
			t.Errorf("parseSingleIP(%q)[0] = %q, want %q", tt.in, got[0], tt.first)
		}
	}
}

func TestPrivateShorthand(t *testing.T) {
	// 内网段简写不应 panic，且应展开为非空列表
	for _, s := range []string{"10", "172", "192"} {
		got := parseSingleIP(s)
		if len(got) == 0 {
			t.Errorf("parseSingleIP(%q) 展开为空", s)
		}
	}
}

func TestParseIPRangeFull(t *testing.T) {
	got := parseFullRange("192.168.1.254", "192.168.2.1")
	want := []string{"192.168.1.254", "192.168.1.255", "192.168.2.0", "192.168.2.1"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("parseFullRange 跨段 = %v, want %v", got, want)
	}
}

func TestParseTargetsInlineHostPort(t *testing.T) {
	hosts, endpoints := ParseTargets("10.0.0.1:8080,10.0.0.2,10.0.0.0/30", "", "", "")
	if len(endpoints) != 1 || endpoints[0] != "10.0.0.1:8080" {
		t.Fatalf("inline host:port lost: hosts=%v endpoints=%v", hosts, endpoints)
	}
	foundHost := false
	for _, h := range hosts {
		if h == "10.0.0.1" {
			foundHost = true
		}
	}
	if !foundHost {
		t.Fatalf("inline host missing from hosts: %v", hosts)
	}
}

func TestParseTargetsExcludesEndpoints(t *testing.T) {
	path := t.TempDir() + "/ips.txt"
	if err := os.WriteFile(path, []byte("10.0.0.1\n10.0.0.1:22\n10.0.0.1:80\n10.0.0.2:443\n"), 0600); err != nil {
		t.Fatal(err)
	}
	hosts, endpoints := ParseTargets("", path, "10.0.0.2,10.0.0.1:22", "")
	if len(hosts) != 1 || hosts[0] != "10.0.0.1" {
		t.Fatalf("excluded hosts = %v", hosts)
	}
	if len(endpoints) != 1 || endpoints[0] != "10.0.0.1:80" {
		t.Fatalf("excluded endpoints = %v, want only 10.0.0.1:80", endpoints)
	}
}

func TestParsePortsRejectsHugeRangeQuickly(t *testing.T) {
	got := ParsePorts("80,1-99999999")
	if len(got) != 65535 {
		t.Fatalf("huge range length = %d, want 65535 (clamped)", len(got))
	}
	if got[0] != 1 || got[len(got)-1] != 65535 {
		t.Fatalf("huge range first/last = %d/%d", got[0], got[len(got)-1])
	}
	if got := ParsePorts("abc-80,-5,70000-80000"); len(got) != 0 {
		t.Fatalf("invalid range handling = %d ports, want 0", len(got))
	}
}

func TestParseCIDRRejectsIPv6(t *testing.T) {
	if got := parseSingleIP("2001:db8::/126"); len(got) != 0 {
		t.Fatalf("IPv6 CIDR produced %d addresses, want 0", len(got))
	}
}

func TestParsePasswordListDefault(t *testing.T) {
	// 不传任何密码时应回退到内置字典且非空
	got := parsePasswordList("", "")
	if len(got) == 0 {
		t.Fatal("parsePasswordList 默认字典为空")
	}
	// 自定义密码应去重
	custom := parsePasswordList("a,b,a,c", "")
	if !reflect.DeepEqual(custom, []string{"a", "b", "c"}) {
		t.Errorf("parsePasswordList 自定义去重 = %v", custom)
	}
}
