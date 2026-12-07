package discovery

import (
	"fmt"
	"net"
	"testing"
	"time"
)

func TestTcpAlive(t *testing.T) {
	// Start a test TCP server
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to start test server: %v", err)
	}
	defer listener.Close()

	// Accept connections in background
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			conn.Close()
		}
	}()

	// Test alive host
	addr := listener.Addr().String()
	host, portStr, _ := net.SplitHostPort(addr)
	var port int
	fmt.Sscanf(portStr, "%d", &port)

	if !tcpAlive(host, port, 1*time.Second) {
		t.Errorf("tcpAlive should return true for listening port")
	}

	closedListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to reserve closed port: %v", err)
	}
	_, closedPortStr, _ := net.SplitHostPort(closedListener.Addr().String())
	var closedPort int
	fmt.Sscanf(closedPortStr, "%d", &closedPort)
	closedListener.Close()

	if tcpAlive("127.0.0.1", closedPort, 100*time.Millisecond) {
		t.Errorf("tcpAlive should return false for non-listening port")
	}
}

func TestMakeICMP(t *testing.T) {
	msg := makeICMP("127.0.0.1")
	if msg == nil {
		t.Fatal("makeICMP returned nil")
	}

	// ICMP Echo Request should be at least 8 bytes (header)
	if len(msg) < 8 {
		t.Errorf("ICMP message too short: %d bytes", len(msg))
	}

	// Check ICMP type (Echo Request = 8)
	if msg[0] != 8 {
		t.Errorf("expected ICMP type 8 (Echo Request), got %d", msg[0])
	}

	// Check ICMP code (should be 0)
	if msg[1] != 0 {
		t.Errorf("expected ICMP code 0, got %d", msg[1])
	}
}

func TestPortsPreview(t *testing.T) {
	tests := []struct {
		name     string
		ports    []int
		expected string
	}{
		{
			name:     "empty",
			ports:    []int{},
			expected: "[]",
		},
		{
			name:     "single port",
			ports:    []int{80},
			expected: "[80]",
		},
		{
			name:     "few ports",
			ports:    []int{80, 443, 22},
			expected: "[80 443 22]",
		},
		{
			name:     "many ports",
			ports:    []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
			expected: "[1 2 3 4 5 6 7 8 9 10 11 12]...(+3)",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := portsPreview(tt.ports)
			if result != tt.expected {
				t.Errorf("portsPreview(%v) = %q, want %q", tt.ports, result, tt.expected)
			}
		})
	}
}

func TestExecPing(t *testing.T) {
	// Test ping to localhost (should succeed)
	// Note: This test may fail in CI environments without network access
	if testing.Short() {
		t.Skip("skipping ping test in short mode")
	}

	// Test command injection prevention
	maliciousInputs := []string{
		"127.0.0.1; rm -rf /",
		"127.0.0.1 && cat /etc/passwd",
		"127.0.0.1 | ls",
		"127.0.0.1`id`",
		"127.0.0.1$(id)",
	}

	for _, input := range maliciousInputs {
		if execPing(input) {
			t.Errorf("execPing should return false for malicious input: %s", input)
		}
	}
}
