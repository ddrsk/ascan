//go:build windows && pcap

package portscan

/*
syn_scan_pcap.go - Npcap/WinPcap SYN 扫描引擎（Windows 专用）

解决的问题：
- Windows 上无法使用原始套接字进行 SYN 扫描
- 需要 Npcap 驱动支持

设计原则：
- 通过 build tag (windows && pcap) 控制编译
- 需要安装 Npcap 驱动
- 回退到 Connect 扫描（未安装 Npcap 时）
*/

import (
	"context"
	"fmt"
	"net"
	"time"
)

// NpcapSynScanEngine 基于 Npcap 的 SYN 扫描引擎（Windows）
type NpcapSynScanEngine struct {
	useRaw bool
}

// NewNpcapSynEngine 创建 Npcap SYN 扫描引擎
// 检测 Npcap 驱动是否可用
func NewNpcapSynEngine() *NpcapSynScanEngine {
	// 尝试检测 Npcap 是否安装
	// 实际实现需要 cgo 和 pcap 库
	// 这里提供接口框架，具体 pcap 绑定需要:
	//   go get github.com/google/gopacket/pcap
	return &NpcapSynScanEngine{useRaw: false}
}

func (e *NpcapSynScanEngine) Name() string            { return "npcap-syn" }
func (e *NpcapSynScanEngine) RequiresRawSocket() bool { return true }

func (e *NpcapSynScanEngine) ScanPort(ctx context.Context, host string, port int, timeout time.Duration) ScanResult {
	if !e.useRaw {
		// 回退到 Connect 扫描
		engine := &ConnectScanEngine{}
		return engine.ScanPort(ctx, host, port, timeout)
	}

	// TODO: 使用 gopacket/pcap 实现真正的 SYN 扫描
	// 需要:
	// 1. 打开 Npcap 设备
	// 2. 构造 SYN 包
	// 3. 发送并等待 SYN-ACK
	// 4. 解析响应

	addr := net.JoinHostPort(host, fmt.Sprint(port))
	dialer := net.Dialer{Timeout: timeout}
	start := time.Now()
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	rtt := time.Since(start)

	if err == nil {
		conn.Close()
		return ScanResult{Host: host, Port: port, Open: true, RTT: rtt}
	}

	if ctx.Err() != nil {
		return ScanResult{Host: host, Port: port, Timeout: true, RTT: rtt}
	}

	if isTimeout(err) {
		return ScanResult{Host: host, Port: port, Timeout: true, RTT: rtt}
	}

	return ScanResult{Host: host, Port: port, Error: err, RTT: rtt}
}
