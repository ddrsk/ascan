package portscan

/*
udp_scan.go - UDP 扫描引擎

解决的问题：
- 仅支持 TCP 扫描，无法发现 UDP 服务
- DNS/SNMP/TFTP 等 UDP 服务漏检率高

设计原则：
- 使用 UDP Connect 探测
- 对无响应端口进行重试
- 支持常见 UDP 服务的响应识别
*/

import (
	"context"
	"fmt"
	"net"
	"time"
)

// UDPScanEngine UDP 扫描引擎
type UDPScanEngine struct {
	retries int
}

// NewUDPScanEngine 创建 UDP 扫描引擎
func NewUDPScanEngine(retries int) *UDPScanEngine {
	if retries <= 0 {
		retries = 2
	}
	return &UDPScanEngine{retries: retries}
}

func (e *UDPScanEngine) Name() string { return "udp" }

// ScanPort 扫描 UDP 端口。
// 拨号、每次写入/读取与重试都继承 ctx：预算耗尽或任务取消后不再继续等待。
func (e *UDPScanEngine) ScanPort(ctx context.Context, host string, port int, timeout time.Duration) ScanResult {
	if ctx == nil {
		ctx = context.Background()
	}
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	addr := net.JoinHostPort(host, fmt.Sprint(port))

	// 尝试连接 UDP
	dialer := net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "udp", addr)
	if err != nil {
		// UDP 连接失败可能意味着端口不可达或被过滤
		return ScanResult{Host: host, Port: port, Open: false, Error: err}
	}
	defer conn.Close()

	probe := getUDPProbe(port)
	buf := make([]byte, 1500)

	// 首次发送 + 最多 e.retries 次重试。超时可能是端口开放但无响应。
	for attempt := 0; attempt <= e.retries; attempt++ {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ScanResult{Host: host, Port: port, Open: false, Error: ctxErr}
		}
		if _, err := conn.Write(probe); err != nil {
			return ScanResult{Host: host, Port: port, Open: false, Error: err}
		}

		deadline := time.Now().Add(timeout)
		if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
			deadline = ctxDeadline
		}
		_ = conn.SetReadDeadline(deadline)

		start := time.Now()
		n, readErr := conn.Read(buf)
		rtt := time.Since(start)
		if readErr == nil && n > 0 {
			return ScanResult{Host: host, Port: port, Open: true, RTT: rtt}
		}
		if readErr != nil && !isTimeout(readErr) {
			return ScanResult{Host: host, Port: port, Error: readErr, RTT: rtt}
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ScanResult{Host: host, Port: port, Error: ctxErr, RTT: rtt}
		}
		lastRTT := rtt
		if attempt == e.retries {
			return ScanResult{Host: host, Port: port, Timeout: true, RTT: lastRTT}
		}
	}

	return ScanResult{Host: host, Port: port, Timeout: true}
}

// getUDPProbe 根据端口返回探测数据
func getUDPProbe(port int) []byte {
	switch port {
	case 53: // DNS
		// DNS 查询：example.com A 记录
		return []byte{
			0x00, 0x01, // Transaction ID
			0x01, 0x00, // Flags: Standard query
			0x00, 0x01, // Questions: 1
			0x00, 0x00, // Answer RRs: 0
			0x00, 0x00, // Authority RRs: 0
			0x00, 0x00, // Additional RRs: 0
			0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
			0x03, 'c', 'o', 'm',
			0x00,       // Root
			0x00, 0x01, // Type: A
			0x00, 0x01, // Class: IN
		}
	case 161, 162: // SNMP
		// SNMPv1 GetRequest
		return []byte{
			0x30, 0x26, 0x02, 0x01, 0x00, 0x04, 0x06, 0x70, 0x75, 0x62, 0x6c, 0x69, 0x63,
			0xa0, 0x19, 0x02, 0x04, 0x00, 0x00, 0x00, 0x01, 0x02, 0x01, 0x00, 0x02, 0x01,
			0x00, 0x30, 0x0b, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x06, 0x01, 0x02, 0x01, 0x05, 0x00,
		}
	case 69: // TFTP
		// TFTP Read Request
		return []byte{
			0x00, 0x01, // Read Request
			't', 'e', 's', 't', 0x00, // Filename
			'o', 'c', 't', 'e', 't', 0x00, // Mode
		}
	case 123: // NTP
		// NTP Client Request
		return []byte{
			0x1b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
			0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
			0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
			0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
			0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
			0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		}
	default:
		// 通用探测：空数据
		return []byte{0x00}
	}
}

// CommonUDPPorts 常见 UDP 端口列表
var CommonUDPPorts = []int{
	53,    // DNS
	67,    // DHCP Server
	68,    // DHCP Client
	69,    // TFTP
	123,   // NTP
	161,   // SNMP
	162,   // SNMP Trap
	389,   // LDAP
	500,   // IKE
	514,   // Syslog
	520,   // RIP
	623,   // IPMI
	1900,  // UPnP
	5353,  // mDNS
	5355,  // LLMNR
	6379,  // Redis (UDP)
	27017, // MongoDB
}
