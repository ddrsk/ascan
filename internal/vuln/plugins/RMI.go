package Plugins

import (
	"ascan/Common"
	"ascan/internal/vuln"
	"fmt"
	"io"
	"net"
	"time"
)

// Java RMI protocol magic: "JRMI" + version 2 + StreamProtocol
var rmiHandshake = []byte{0x4a, 0x52, 0x4d, 0x49, 0x00, 0x02, 0x4b}

// RmiScan 扫描Java RMI服务
func RmiScan(info *Common.HostInfo) error {
	target := fmt.Sprintf("%v:%v", info.Host, info.Ports)
	Common.LogDebug(fmt.Sprintf("开始RMI扫描: %s", target))

	timeout := time.Duration(Common.Timeout) * time.Second
	if timeout <= 0 {
		timeout = 3 * time.Second
	}

	// 连接目标
	conn, err := Common.WrapperTcpWithTimeout("tcp", target, timeout)
	if err != nil {
		Common.LogDebug(fmt.Sprintf("RMI连接失败: %v", err))
		return err
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(timeout))

	// 发送RMI握手
	if _, err := conn.Write(rmiHandshake); err != nil {
		Common.LogDebug(fmt.Sprintf("RMI握手失败: %v", err))
		return err
	}

	// 读取响应 - RMI server responds with ProtocolAck (0x4e)
	ack := make([]byte, 1)
	if _, err := io.ReadFull(conn, ack); err != nil {
		Common.LogDebug(fmt.Sprintf("RMI读取响应失败: %v", err))
		return err
	}
	if ack[0] != 0x4e {
		return fmt.Errorf("not an RMI service")
	}

	// 读取endpoint信息
	endpoint := readRMIEndpoint(conn)

	result := fmt.Sprintf("Java RMI/JMX服务暴露 %s %s", target, endpoint)
	Common.LogSuccess(result)

	// 保存漏洞结果
	scanResult := &Common.ScanResult{
		Time:   time.Now(),
		Type:   Common.VULN,
		Target: info.Host,
		Status: "vulnerable",
		Details: map[string]interface{}{
			"port":     info.Ports,
			"service":  "rmi",
			"type":     "service-exposed",
			"endpoint": endpoint,
		},
	}
	Common.SaveResult(scanResult)

	return nil
}

// readRMIEndpoint 读取RMI端点信息
func readRMIEndpoint(conn net.Conn) string {
	header := make([]byte, 2)
	if _, err := io.ReadFull(conn, header); err != nil {
		return "Java RMI"
	}
	hostLen := int(header[0])<<8 | int(header[1])
	if hostLen <= 0 || hostLen > 249 {
		return "Java RMI"
	}
	payload := make([]byte, hostLen+4)
	if _, err := io.ReadFull(conn, payload); err != nil {
		return "Java RMI"
	}
	data := append(header, payload...)
	return parseRMIEndpoint(data)
}

// parseRMIEndpoint 解析RMI端点
func parseRMIEndpoint(data []byte) string {
	if len(data) < 4 {
		return "Java RMI"
	}
	// Skip 2 bytes (host length big-endian)
	hostLen := int(data[0])<<8 | int(data[1])
	if hostLen <= 0 || hostLen+2 > len(data) {
		return "Java RMI"
	}
	host := string(data[2 : 2+hostLen])
	offset := 2 + hostLen
	if offset+4 > len(data) {
		return fmt.Sprintf("Java RMI endpoint=%s", host)
	}
	port := int(data[offset])<<24 | int(data[offset+1])<<16 | int(data[offset+2])<<8 | int(data[offset+3])
	return fmt.Sprintf("Java RMI endpoint=%s:%d", host, port)
}

// init 注册RMI插件
func init() {
	vuln.RegisterLegacy("rmi", []int{1099, 1098, 9999, 4444}, []string{"rmi"}, []string{vuln.TypeService},
		wrap(RmiScan))
}
