package Plugins

import (
	"testing"
)

func TestParseMQTTConnack(t *testing.T) {
	tests := []struct {
		name     string
		data     []byte
		expected string
		ok       bool
	}{
		{
			name:     "accepted",
			data:     []byte{0x20, 0x02, 0x00, 0x00},
			expected: "MQTT CONNACK accepted (clean session)",
			ok:       true,
		},
		{
			name:     "unacceptable protocol version",
			data:     []byte{0x20, 0x02, 0x00, 0x01},
			expected: "MQTT CONNACK unacceptable protocol version",
			ok:       true,
		},
		{
			name:     "identifier rejected",
			data:     []byte{0x20, 0x02, 0x00, 0x02},
			expected: "MQTT CONNACK identifier rejected",
			ok:       true,
		},
		{
			name:     "server unavailable",
			data:     []byte{0x20, 0x02, 0x00, 0x03},
			expected: "MQTT CONNACK server unavailable",
			ok:       true,
		},
		{
			name:     "bad username or password",
			data:     []byte{0x20, 0x02, 0x00, 0x04},
			expected: "MQTT CONNACK bad username or password",
			ok:       true,
		},
		{
			name:     "not authorized",
			data:     []byte{0x20, 0x02, 0x00, 0x05},
			expected: "MQTT CONNACK not authorized",
			ok:       true,
		},
		{
			name:     "unknown return code",
			data:     []byte{0x20, 0x02, 0x00, 0xFF},
			expected: "MQTT CONNACK return_code=255",
			ok:       true,
		},
		{
			name:     "wrong packet type",
			data:     []byte{0x30, 0x02, 0x00, 0x00},
			expected: "",
			ok:       false,
		},
		{
			name:     "too short",
			data:     []byte{0x20, 0x02},
			expected: "",
			ok:       false,
		},
		{
			name:     "empty",
			data:     []byte{},
			expected: "",
			ok:       false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			banner, ok := parseMQTTConnack(tt.data)
			if ok != tt.ok {
				t.Errorf("parseMQTTConnack() ok = %v, want %v", ok, tt.ok)
			}
			if banner != tt.expected {
				t.Errorf("parseMQTTConnack() = %q, want %q", banner, tt.expected)
			}
		})
	}
}

func TestMQTTConnectPacket(t *testing.T) {
	// 验证 CONNECT 包格式
	if len(mqttConnectPacket) != 14 {
		t.Fatalf("expected CONNECT packet length 14, got %d", len(mqttConnectPacket))
	}

	// 验证包类型: CONNECT = 0x10
	if mqttConnectPacket[0] != 0x10 {
		t.Errorf("expected packet type 0x10, got 0x%02x", mqttConnectPacket[0])
	}

	// 验证协议名 "MQTT"
	if string(mqttConnectPacket[4:8]) != "MQTT" {
		t.Errorf("expected protocol name 'MQTT', got '%s'", string(mqttConnectPacket[4:8]))
	}

	// 验证协议级别: 4 (MQTT 3.1.1)
	if mqttConnectPacket[8] != 4 {
		t.Errorf("expected protocol level 4, got %d", mqttConnectPacket[8])
	}

	// 验证连接标志: Clean Session
	if mqttConnectPacket[9] != 0x02 {
		t.Errorf("expected connect flags 0x02, got 0x%02x", mqttConnectPacket[9])
	}
}
