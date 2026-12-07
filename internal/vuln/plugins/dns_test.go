package Plugins

import (
	"encoding/binary"
	"testing"
)

func TestBuildDNSRootNSQuery(t *testing.T) {
	id := uint16(0x1234)
	query := buildDNSRootNSQuery(id)

	if len(query) != 17 {
		t.Fatalf("expected query length 17, got %d", len(query))
	}

	// 验证 Transaction ID
	if binary.BigEndian.Uint16(query[0:2]) != id {
		t.Errorf("Transaction ID mismatch: got %d, want %d", binary.BigEndian.Uint16(query[0:2]), id)
	}

	// 验证 Flags
	flags := binary.BigEndian.Uint16(query[2:4])
	if flags != 0x0100 {
		t.Errorf("Flags mismatch: got 0x%04x, want 0x0100", flags)
	}

	// 验证 Questions
	qd := binary.BigEndian.Uint16(query[4:6])
	if qd != 1 {
		t.Errorf("Questions count mismatch: got %d, want 1", qd)
	}

	// 验证 Type NS
	qtype := binary.BigEndian.Uint16(query[13:15])
	if qtype != 2 {
		t.Errorf("Query type mismatch: got %d, want 2 (NS)", qtype)
	}
}

func TestParseDNSResponse(t *testing.T) {
	id := uint16(0xABCD)

	// 构建一个有效的 DNS 响应
	response := make([]byte, 12)
	binary.BigEndian.PutUint16(response[0:2], id)   // Transaction ID
	binary.BigEndian.PutUint16(response[2:4], 0x8180) // Flags: response, recursion desired, recursion available
	binary.BigEndian.PutUint16(response[4:6], 1)    // Questions: 1
	binary.BigEndian.PutUint16(response[6:8], 2)    // Answers: 2
	binary.BigEndian.PutUint16(response[8:10], 0)   // Authority: 0
	binary.BigEndian.PutUint16(response[10:12], 0)  // Additional: 0

	banner, ok := parseDNSResponse(response, id)
	if !ok {
		t.Fatal("expected parseDNSResponse to succeed")
	}
	if banner == "" {
		t.Error("expected non-empty banner")
	}
	t.Logf("DNS banner: %s", banner)
}

func TestParseDNSResponseWrongID(t *testing.T) {
	id := uint16(0xABCD)
	wrongID := uint16(0xFFFF)

	response := make([]byte, 12)
	binary.BigEndian.PutUint16(response[0:2], wrongID)
	binary.BigEndian.PutUint16(response[2:4], 0x8180)

	_, ok := parseDNSResponse(response, id)
	if ok {
		t.Error("expected parseDNSResponse to fail with wrong ID")
	}
}

func TestParseDNSResponseNotResponse(t *testing.T) {
	id := uint16(0xABCD)

	response := make([]byte, 12)
	binary.BigEndian.PutUint16(response[0:2], id)
	binary.BigEndian.PutUint16(response[2:4], 0x0100) // Query, not response

	_, ok := parseDNSResponse(response, id)
	if ok {
		t.Error("expected parseDNSResponse to fail for query packet")
	}
}

func TestParseDNSResponseTooShort(t *testing.T) {
	_, ok := parseDNSResponse([]byte{0, 1, 2}, 0x1234)
	if ok {
		t.Error("expected parseDNSResponse to fail for short data")
	}
}

func TestExtractDNSVersion(t *testing.T) {
	tests := []struct {
		name     string
		data     []byte
		expected string
	}{
		{
			name:     "BIND version with space",
			data:     []byte("some data BIND 9.16.1-Ubuntu some more"),
			expected: "BIND",
		},
		{
			name:     "dnsmasq version",
			data:     []byte("response dnsmasq-2.80 footer"),
			expected: "dnsmasq",
		},
		{
			name:     "PowerDNS version",
			data:     []byte("PowerDNS 4.5.3 running"),
			expected: "PowerDNS",
		},
		{
			name:     "no version found",
			data:     []byte("just some random data"),
			expected: "",
		},
		{
			name:     "BIND standalone",
			data:     []byte("BIND detected"),
			expected: "BIND",
		},
		{
			name:     "CoreDNS",
			data:     []byte("CoreDNS-1.8.7"),
			expected: "CoreDNS",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := extractDNSVersion(tt.data)
			if result != tt.expected {
				t.Errorf("extractDNSVersion() = %q, want %q", result, tt.expected)
			}
		})
	}
}
