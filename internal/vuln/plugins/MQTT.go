package Plugins

import (
	"ascan/Common"
	"ascan/internal/vuln"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"
)

// MQTT CONNECT packet (MQTT 3.1.1, clean session, keepalive 0)
var mqttConnectPacket = []byte{
	0x10, 0x0c, // Fixed header: CONNECT, remaining length 12
	0x00, 0x04, 'M', 'Q', 'T', 'T', // Protocol Name: "MQTT"
	0x04,       // Protocol Level: 4 (MQTT 3.1.1)
	0x02,       // Connect Flags: Clean Session
	0x00, 0x00, // Keep Alive: 0
	0x00, 0x00, // Client ID: empty
}

// MqttScan 检测 MQTT 服务
func MqttScan(info *Common.HostInfo) error {
	target := fmt.Sprintf("%s:%v", info.Host, info.Ports)
	port, _ := strconv.Atoi(info.Ports)

	// 创建 TCP 连接
	ctx, cancel := context.WithTimeout(Common.ScanContext(), time.Duration(Common.Timeout)*time.Second)
	defer cancel()

	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "tcp", target)
	if err != nil {
		Common.LogDebug(fmt.Sprintf("MQTT 连接失败 %s: %v", target, err))
		return err
	}
	defer conn.Close()

	// 端口 8883 通常为 MQTT over TLS
	if port == 8883 {
		tlsConn := tls.Client(conn, &tls.Config{InsecureSkipVerify: true})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			Common.LogDebug(fmt.Sprintf("MQTT TLS 握手失败 %s: %v", target, err))
			return err
		}
		conn = tlsConn
	}

	// 设置超时
	_ = conn.SetDeadline(time.Now().Add(time.Duration(Common.Timeout) * time.Second))

	// 发送 CONNECT 包
	if _, err := conn.Write(mqttConnectPacket); err != nil {
		Common.LogDebug(fmt.Sprintf("MQTT 发送 CONNECT 失败 %s: %v", target, err))
		return err
	}

	// 读取 CONNACK 响应
	header := make([]byte, 4)
	if _, err := io.ReadFull(conn, header); err != nil {
		Common.LogDebug(fmt.Sprintf("MQTT 读取 CONNACK 失败 %s: %v", target, err))
		return err
	}

	// 解析 CONNACK
	banner, ok := parseMQTTConnack(header)
	if !ok {
		Common.LogDebug(fmt.Sprintf("MQTT CONNACK 解析失败 %s", target))
		return fmt.Errorf("MQTT CONNACK parse failed")
	}

	Common.LogSuccess(fmt.Sprintf("MQTT 服务 %s %s", target, banner))

	// 保存结果
	Common.SaveResult(&Common.ScanResult{
		Time:   time.Now(),
		Type:   Common.SERVICE,
		Target: info.Host,
		Status: "mqtt",
		Details: map[string]interface{}{
			"port":    info.Ports,
			"service": "mqtt",
			"banner":  banner,
		},
	})

	return nil
}

// parseMQTTConnack 解析 MQTT CONNACK 响应
func parseMQTTConnack(data []byte) (string, bool) {
	// CONNACK 最小长度: 4 bytes (2 fixed header + 2 variable header)
	if len(data) < 4 {
		return "", false
	}

	// 验证包类型: CONNACK = 0x20
	if data[0] != 0x20 {
		return "", false
	}

	// 验证剩余长度: 0x02
	if data[1] != 0x02 {
		return "", false
	}

	// data[2] = Session Present (忽略)
	// data[3] = Return Code
	switch data[3] {
	case 0x00:
		return "MQTT CONNACK accepted (clean session)", true
	case 0x01:
		return "MQTT CONNACK unacceptable protocol version", true
	case 0x02:
		return "MQTT CONNACK identifier rejected", true
	case 0x03:
		return "MQTT CONNACK server unavailable", true
	case 0x04:
		return "MQTT CONNACK bad username or password", true
	case 0x05:
		return "MQTT CONNACK not authorized", true
	default:
		return fmt.Sprintf("MQTT CONNACK return_code=%d", data[3]), true
	}
}

func init() {
	vuln.RegisterLegacy("mqtt", []int{1883, 8883}, []string{"mqtt"}, []string{vuln.TypeService},
		wrap(MqttScan))
}
