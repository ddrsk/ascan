package Plugins

import (
	"ascan/Common"
	"ascan/internal/vuln"
	"fmt"
	"net"
	"strings"
	"time"
)

// JDWP handshake: "JDWP-Handshake"
var jdwpHandshake = []byte("JDWP-Handshake")

// JdwpScan 扫描Java JDWP调试服务
func JdwpScan(info *Common.HostInfo) error {
	target := fmt.Sprintf("%v:%v", info.Host, info.Ports)
	Common.LogDebug(fmt.Sprintf("开始JDWP扫描: %s", target))

	timeout := time.Duration(Common.Timeout) * time.Second
	if timeout <= 0 {
		timeout = 3 * time.Second
	}

	// 连接目标
	conn, err := Common.WrapperTcpWithTimeout("tcp", target, timeout)
	if err != nil {
		Common.LogDebug(fmt.Sprintf("JDWP连接失败: %v", err))
		return err
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(timeout))

	// 发送JDWP握手
	if _, err := conn.Write(jdwpHandshake); err != nil {
		Common.LogDebug(fmt.Sprintf("JDWP握手失败: %v", err))
		return err
	}

	// 读取响应
	buf := make([]byte, 256)
	n, err := conn.Read(buf)
	if err != nil || n == 0 {
		Common.LogDebug(fmt.Sprintf("JDWP读取响应失败: %v", err))
		return fmt.Errorf("JDWP service not detected")
	}

	// 验证响应是否为JDWP-Handshake
	response := string(buf[:n])
	if !strings.Contains(response, "JDWP-Handshake") {
		return fmt.Errorf("not a JDWP service")
	}

	result := fmt.Sprintf("Java JDWP调试服务暴露 %s (Remote Code Execution possible)", target)
	Common.LogSuccess(result)

	// 保存漏洞结果
	scanResult := &Common.ScanResult{
		Time:   time.Now(),
		Type:   Common.VULN,
		Target: info.Host,
		Status: "vulnerable",
		Details: map[string]interface{}{
			"port":    info.Ports,
			"service": "jdwp",
			"type":    "service-exposed",
			"detail":  "Java Debug Wire Protocol exposed (RCE possible)",
		},
	}
	Common.SaveResult(scanResult)

	return nil
}

// init 注册JDWP插件
func init() {
	vuln.RegisterLegacy("jdwp", []int{8000, 8001, 8002, 8003, 50000}, []string{"jdwp"}, []string{vuln.TypeService},
		wrap(JdwpScan))
}

// 确保 net 被使用
var _ = net.DialTimeout
