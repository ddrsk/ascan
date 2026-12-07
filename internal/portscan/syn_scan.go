package portscan

/*
syn_scan.go - SYN 半开扫描引擎

解决的问题：
- TCP Connect 扫描需要完成三次握手，开销大
- 大规模扫描时速度受限

设计原则：
- 优先使用原始套接字 SYN 扫描（需要管理员权限）
- 权限不足时自动回退到 Connect 扫描
- 支持自适应并发和超时控制
*/

import (
	"context"
	"encoding/binary"
	"fmt"
	"math/rand"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
)

// ScanEngine 扫描引擎接口
type ScanEngine interface {
	// ScanPort 扫描单个端口，返回是否开放
	ScanPort(ctx context.Context, host string, port int, timeout time.Duration) ScanResult
	// Name 引擎名称
	Name() string
	// RequiresRawSocket 是否需要原始套接字
	RequiresRawSocket() bool
}

// ScanResult 扫描结果
type ScanResult struct {
	Host    string
	Port    int
	Open    bool
	Timeout bool
	Error   error
	RTT     time.Duration
}

// ConnectScanEngine TCP Connect 扫描引擎
type ConnectScanEngine struct{}

func (e *ConnectScanEngine) Name() string            { return "connect" }
func (e *ConnectScanEngine) RequiresRawSocket() bool { return false }

func (e *ConnectScanEngine) ScanPort(ctx context.Context, host string, port int, timeout time.Duration) ScanResult {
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

// SynScanEngine SYN 半开扫描引擎
type SynScanEngine struct {
	srcIP    net.IP
	srcPort  uint16
	rawConn  net.PacketConn
	useRaw   bool
	mu       sync.Mutex
	seqNum   uint32
}

// NewSynScanEngine 创建 SYN 扫描引擎
// 尝试创建原始套接字，失败则返回 nil（回退到 Connect 扫描）
func NewSynScanEngine() *SynScanEngine {
	if runtime.GOOS == "windows" {
		// Windows 平台使用专门的实现
		return newWindowsSynScanEngine()
	}

	// Unix 平台
	return newUnixSynScanEngine()
}

func (e *SynScanEngine) Name() string            { return "syn" }
func (e *SynScanEngine) RequiresRawSocket() bool { return true }

func (e *SynScanEngine) ScanPort(ctx context.Context, host string, port int, timeout time.Duration) ScanResult {
	if !e.useRaw {
		// 回退到 Connect 扫描
		engine := &ConnectScanEngine{}
		return engine.ScanPort(ctx, host, port, timeout)
	}

	start := time.Now()

	// 构造 SYN 包
	dstIP := net.ParseIP(host)
	if dstIP == nil {
		return ScanResult{Host: host, Port: port, Error: fmt.Errorf("invalid IP: %s", host)}
	}

	synPacket := buildSYNPacket(e.srcIP, dstIP, e.srcPort, uint16(port), uint16(atomic.AddUint32(&e.seqNum, 1)))

	// 发送 SYN 包
	_, err := e.rawConn.WriteTo(synPacket, &net.IPAddr{IP: dstIP})
	if err != nil {
		return ScanResult{Host: host, Port: port, Error: err, RTT: time.Since(start)}
	}

	// 等待 SYN-ACK 或 RST
	buf := make([]byte, 1500)
	e.rawConn.SetReadDeadline(time.Now().Add(timeout))

	n, _, err := e.rawConn.ReadFrom(buf)
	rtt := time.Since(start)

	if err != nil {
		if isTimeout(err) {
			return ScanResult{Host: host, Port: port, Timeout: true, RTT: rtt}
		}
		return ScanResult{Host: host, Port: port, Error: err, RTT: rtt}
	}

	if n < 20 {
		return ScanResult{Host: host, Port: port, Error: fmt.Errorf("packet too short: %d", n)}
	}

	// 解析 TCP 头部
	tcpFlags := buf[13]
	synAck := tcpFlags & 0x12 // SYN+ACK
	rst := tcpFlags & 0x04    // RST

	if synAck == 0x12 {
		// 收到 SYN-ACK，端口开放，发送 RST 关闭连接
		rstPacket := buildRSTPacket(e.srcIP, dstIP, e.srcPort, uint16(port), uint16(atomic.AddUint32(&e.seqNum, 1)))
		e.rawConn.WriteTo(rstPacket, &net.IPAddr{IP: dstIP})
		return ScanResult{Host: host, Port: port, Open: true, RTT: rtt}
	}

	if rst == 0x04 {
		// 收到 RST，端口关闭
		return ScanResult{Host: host, Port: port, Open: false, RTT: rtt}
	}

	return ScanResult{Host: host, Port: port, Error: fmt.Errorf("unexpected flags: 0x%02x", tcpFlags), RTT: rtt}
}

// Close 关闭引擎
func (e *SynScanEngine) Close() {
	if e.rawConn != nil {
		e.rawConn.Close()
	}
}

// getOutboundIP 获取出口 IP
func getOutboundIP() net.IP {
	conn, err := net.DialTimeout("udp4", "8.8.8.8:53", 1*time.Second)
	if err != nil {
		return nil
	}
	defer conn.Close()

	localAddr := conn.LocalAddr().(*net.UDPAddr)
	return localAddr.IP
}

// isTimeout 判断是否为超时错误
func isTimeout(err error) bool {
	if err == nil {
		return false
	}
	if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
		return true
	}
	return false
}

// buildSYNPacket 构造 TCP SYN 包
func buildSYNPacket(srcIP, dstIP net.IP, srcPort, dstPort uint16, seqNum uint16) []byte {
	// IP 头部 (20 bytes)
	ipHeader := make([]byte, 20)
	ipHeader[0] = 0x45 // IPv4, 5*4=20 bytes
	ipHeader[1] = 0x00 // DSCP
	binary.BigEndian.PutUint16(ipHeader[2:4], 40) // Total length: 20 (IP) + 20 (TCP)
	ipHeader[4] = 0x00                             // ID
	ipHeader[5] = 0x00
	ipHeader[6] = 0x40 // Flags: Don't Fragment
	ipHeader[7] = 0x00 // Fragment offset
	ipHeader[8] = 0x40 // TTL: 64
	ipHeader[9] = 0x06 // Protocol: TCP
	copy(ipHeader[12:16], srcIP.To4())
	copy(ipHeader[16:20], dstIP.To4())

	// TCP 头部 (20 bytes)
	tcpHeader := make([]byte, 20)
	binary.BigEndian.PutUint16(tcpHeader[0:2], srcPort)
	binary.BigEndian.PutUint16(tcpHeader[2:4], dstPort)
	binary.BigEndian.PutUint32(tcpHeader[4:8], uint32(seqNum))
	binary.BigEndian.PutUint32(tcpHeader[8:12], 0) // ACK number
	tcpHeader[12] = 0x50                             // Data offset: 5*4=20 bytes
	tcpHeader[13] = 0x02                             // Flags: SYN
	binary.BigEndian.PutUint16(tcpHeader[14:16], 65535) // Window
	tcpHeader[16] = 0x00                             // Checksum (filled by kernel)
	tcpHeader[17] = 0x00
	tcpHeader[18] = 0x00                             // Urgent pointer
	tcpHeader[19] = 0x00

	// 计算 TCP 校验和
	tcpChecksum := tcpChecksum(srcIP, dstIP, tcpHeader)
	binary.BigEndian.PutUint16(tcpHeader[16:18], tcpChecksum)

	// 组合包
	packet := make([]byte, 40)
	copy(packet[:20], ipHeader)
	copy(packet[20:], tcpHeader)
	return packet
}

// buildRSTPacket 构造 TCP RST 包
func buildRSTPacket(srcIP, dstIP net.IP, srcPort, dstPort uint16, seqNum uint16) []byte {
	// IP 头部
	ipHeader := make([]byte, 20)
	ipHeader[0] = 0x45
	binary.BigEndian.PutUint16(ipHeader[2:4], 40)
	ipHeader[8] = 0x40
	ipHeader[9] = 0x06
	copy(ipHeader[12:16], srcIP.To4())
	copy(ipHeader[16:20], dstIP.To4())

	// TCP 头部
	tcpHeader := make([]byte, 20)
	binary.BigEndian.PutUint16(tcpHeader[0:2], srcPort)
	binary.BigEndian.PutUint16(tcpHeader[2:4], dstPort)
	binary.BigEndian.PutUint32(tcpHeader[4:8], uint32(seqNum))
	tcpHeader[12] = 0x50
	tcpHeader[13] = 0x04 // Flags: RST
	binary.BigEndian.PutUint16(tcpHeader[14:16], 0)

	tcpChecksum := tcpChecksum(srcIP, dstIP, tcpHeader)
	binary.BigEndian.PutUint16(tcpHeader[16:18], tcpChecksum)

	packet := make([]byte, 40)
	copy(packet[:20], ipHeader)
	copy(packet[20:], tcpHeader)
	return packet
}

// tcpChecksum 计算 TCP 校验和
func tcpChecksum(srcIP, dstIP net.IP, tcpHeader []byte) uint16 {
	// 伪头部
	pseudoHeader := make([]byte, 12)
	copy(pseudoHeader[0:4], srcIP.To4())
	copy(pseudoHeader[4:8], dstIP.To4())
	pseudoHeader[8] = 0x00
	pseudoHeader[9] = 0x06 // TCP
	binary.BigEndian.PutUint16(pseudoHeader[10:12], uint16(len(tcpHeader)))

	// 计算校验和
	sum := uint32(0)
	data := append(pseudoHeader, tcpHeader...)
	for i := 0; i < len(data)-1; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(data[i : i+2]))
	}
	if len(data)%2 == 1 {
		sum += uint32(data[len(data)-1]) << 8
	}
	for sum > 0xffff {
		sum = (sum >> 16) + (sum & 0xffff)
	}
	return ^uint16(sum)
}

// newUnixSynScanEngine 创建 Unix 平台 SYN 扫描引擎
func newUnixSynScanEngine() *SynScanEngine {
	e := &SynScanEngine{
		srcPort: uint16(rand.Intn(65535-1024) + 1024),
		seqNum:  rand.Uint32(),
	}

	// 尝试获取本地出口 IP
	if localIP := getOutboundIP(); localIP != nil {
		e.srcIP = localIP
	} else {
		return nil
	}

	// 尝试创建原始套接字（需要管理员权限）
	conn, err := net.ListenPacket("ip4:tcp", "0.0.0.0")
	if err != nil {
		// 权限不足，回退到 Connect 扫描
		return nil
	}

	e.rawConn = conn
	e.useRaw = true
	return e
}
