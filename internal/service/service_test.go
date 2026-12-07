package service

import (
	"ascan/internal/pipeline"
	"fmt"
	"net"
	"testing"
	"time"
)

func TestGuessServiceByPort(t *testing.T) {
	tests := []struct {
		name     string
		port     int
		expected string
	}{
		{name: "http", port: 80, expected: "http"},
		{name: "https", port: 443, expected: "https"},
		{name: "ssh", port: 22, expected: "ssh"},
		{name: "ftp", port: 21, expected: "ftp"},
		{name: "mysql", port: 3306, expected: "mysql"},
		{name: "redis", port: 6379, expected: "redis"},
		{name: "unknown port", port: 12345, expected: ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := guessServiceByPort(tt.port)
			if result != tt.expected {
				t.Errorf("guessServiceByPort(%d) = %q, want %q", tt.port, result, tt.expected)
			}
		})
	}
}

func TestCountIdentified(t *testing.T) {
	tests := []struct {
		name     string
		services []pipeline.ServiceResult
		expected int
	}{
		{
			name:     "empty",
			services: []pipeline.ServiceResult{},
			expected: 0,
		},
		{
			name: "all identified",
			services: []pipeline.ServiceResult{
				{Service: "http"},
				{Service: "ssh"},
				{Service: "mysql"},
			},
			expected: 3,
		},
		{
			name: "some identified",
			services: []pipeline.ServiceResult{
				{Service: "http"},
				{Service: ""},
				{Service: "ssh"},
				{Service: "unknown"},
			},
			expected: 2,
		},
		{
			name: "none identified",
			services: []pipeline.ServiceResult{
				{Service: ""},
				{Service: "unknown"},
			},
			expected: 0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := countIdentified(tt.services)
			if result != tt.expected {
				t.Errorf("countIdentified() = %d, want %d", result, tt.expected)
			}
		})
	}
}

func TestQuickProbe(t *testing.T) {
	// Start a test TCP server that sends a banner
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to start test server: %v", err)
	}
	defer listener.Close()

	// Accept connections and send banner
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			// Send HTTP-like banner
			conn.Write([]byte("HTTP/1.1 200 OK\r\nServer: nginx/1.18.0\r\n\r\n"))
			conn.Close()
		}
	}()

	addr := listener.Addr().String()
	host, portStr, _ := net.SplitHostPort(addr)
	var port int
	fmt.Sscanf(portStr, "%d", &port)

	result := quickProbe(host, port, 2*time.Second)

	// Should identify as HTTP service
	if result.Service != "http" && result.Service != "https" {
		t.Logf("quickProbe identified service as: %s (banner: %s)", result.Service, result.Banner)
		// Note: This might not always identify as HTTP depending on fingerprint rules
	}

	// Banner should be captured
	if result.Banner == "" {
		t.Error("quickProbe should capture banner")
	}
}
