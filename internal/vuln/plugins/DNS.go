package Plugins

import (
	"ascan/Common"
	"ascan/internal/vuln"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"time"
)

// DnsScan 检测 DNS 服务
func DnsScan(info *Common.HostInfo) error {
	target := fmt.Sprintf("%s:%v", info.Host, info.Ports)

	// 构建 DNS Root NS 查询
	queryID := randomUint16()
	query := buildDNSRootNSQuery(queryID)

	// UDP 探测
	conn, err := net.DialTimeout("udp", target, time.Duration(Common.Timeout)*time.Second)
	if err != nil {
		Common.LogDebug(fmt.Sprintf("DNS UDP 连接失败 %s: %v", target, err))
		return err
	}
	defer conn.Close()

	// 设置读写超时
	deadline := time.Now().Add(time.Duration(Common.Timeout) * time.Second)
	_ = conn.SetDeadline(deadline)

	// 发送查询
	if _, err = conn.Write(query); err != nil {
		Common.LogDebug(fmt.Sprintf("DNS 发送查询失败 %s: %v", target, err))
		return err
	}

	// 读取响应
	buf := make([]byte, 1500)
	n, err := conn.Read(buf)
	if err != nil {
		Common.LogDebug(fmt.Sprintf("DNS 读取响应失败 %s: %v", target, err))
		return err
	}

	if n < 12 {
		Common.LogDebug(fmt.Sprintf("DNS 响应过短 %s: %d bytes", target, n))
		return fmt.Errorf("DNS response too short: %d bytes", n)
	}

	// 解析响应
	banner, ok := parseDNSResponse(buf[:n], queryID)
	if !ok {
		Common.LogDebug(fmt.Sprintf("DNS 响应解析失败 %s", target))
		return fmt.Errorf("DNS response parse failed")
	}

	Common.LogSuccess(fmt.Sprintf("DNS 服务 %s %s", target, banner))

	// 保存结果
	Common.SaveResult(&Common.ScanResult{
		Time:   time.Now(),
		Type:   Common.SERVICE,
		Target: info.Host,
		Status: "dns",
		Details: map[string]interface{}{
			"port":    info.Ports,
			"service": "dns",
			"banner":  banner,
		},
	})

	return nil
}

// randomUint16 生成随机 uint16
func randomUint16() uint16 {
	var b [2]byte
	if _, err := rand.Read(b[:]); err == nil {
		return binary.BigEndian.Uint16(b[:])
	}
	return uint16(time.Now().UnixNano())
}

// buildDNSRootNSQuery 构建 DNS Root NS 查询包
func buildDNSRootNSQuery(id uint16) []byte {
	query := make([]byte, 17)
	// Header
	binary.BigEndian.PutUint16(query[0:2], id)   // Transaction ID
	binary.BigEndian.PutUint16(query[2:4], 0x0100) // Flags: standard query, recursion desired
	binary.BigEndian.PutUint16(query[4:6], 1)    // Questions: 1
	binary.BigEndian.PutUint16(query[6:8], 0)    // Answer RRs: 0
	binary.BigEndian.PutUint16(query[8:10], 0)   // Authority RRs: 0
	binary.BigEndian.PutUint16(query[10:12], 0)  // Additional RRs: 0
	// Question: root (.) NS
	query[12] = 0x00                             // Root label
	binary.BigEndian.PutUint16(query[13:15], 2)  // Type: NS
	binary.BigEndian.PutUint16(query[15:17], 1)  // Class: IN
	return query
}

// parseDNSResponse 解析 DNS 响应
func parseDNSResponse(data []byte, id uint16) (string, bool) {
	if len(data) < 12 {
		return "", false
	}

	// 验证 Transaction ID
	if binary.BigEndian.Uint16(data[0:2]) != id {
		return "", false
	}

	flags := binary.BigEndian.Uint16(data[2:4])

	// 检查 QR 位（响应标志）
	if flags&0x8000 == 0 {
		return "", false
	}

	// 解析 Header 字段
	rcode := flags & 0x000F
	qd := binary.BigEndian.Uint16(data[4:6])
	an := binary.BigEndian.Uint16(data[6:8])
	ns := binary.BigEndian.Uint16(data[8:10])
	ar := binary.BigEndian.Uint16(data[10:12])

	// 尝试提取版本信息（从响应数据中扫描常见 DNS 服务器标识）
	version := extractDNSVersion(data)

	if version != "" {
		return fmt.Sprintf("DNS rcode=%d qd=%d an=%d ns=%d ar=%d version=%s", rcode, qd, an, ns, ar, version), true
	}
	return fmt.Sprintf("DNS rcode=%d qd=%d an=%d ns=%d ar=%d", rcode, qd, an, ns, ar), true
}

// extractDNSVersion 尝试从 DNS 响应中提取服务器类型标识
func extractDNSVersion(data []byte) string {
	str := string(data)
	identifiers := []string{"BIND", "dnsmasq", "PowerDNS", "Unbound", "NSD", "Knot", "CoreDNS"}
	for _, id := range identifiers {
		for i := 0; i <= len(str)-len(id); i++ {
			if str[i:i+len(id)] == id {
				return id
			}
		}
	}
	return ""
}

func init() {
	vuln.RegisterLegacy("dns", []int{53}, []string{"dns"}, []string{vuln.TypeService},
		wrap(DnsScan))
}
