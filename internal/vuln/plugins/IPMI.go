package Plugins

import (
	"ascan/Common"
	"ascan/internal/vuln"
	"fmt"
	"net"
	"time"
)

// IpmiScan 扫描IPMI服务
func IpmiScan(info *Common.HostInfo) error {
	target := fmt.Sprintf("%v:%v", info.Host, info.Ports)
	Common.LogDebug(fmt.Sprintf("开始IPMI扫描: %s", target))

	timeout := time.Duration(Common.Timeout) * time.Second
	if timeout <= 0 {
		timeout = 3 * time.Second
	}

	// IPMI使用UDP协议 (RMCP)
	conn, err := net.DialTimeout("udp", target, timeout)
	if err != nil {
		Common.LogDebug(fmt.Sprintf("IPMI连接失败: %v", err))
		return err
	}
	defer conn.Close()

	// RMCP Ping请求
	ping := []byte{
		0x06, 0x00, 0xff, 0x06,
		0x00, 0x00, 0x11, 0xbe,
		0x80, 0x00, 0x00, 0x00,
	}

	// 设置读写超时
	_ = conn.SetDeadline(time.Now().Add(timeout))

	// 发送Ping
	if _, err := conn.Write(ping); err != nil {
		Common.LogDebug(fmt.Sprintf("IPMI发送Ping失败: %v", err))
		return err
	}

	// 读取响应
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil || n < 12 {
		Common.LogDebug(fmt.Sprintf("IPMI读取响应失败: %v", err))
		return fmt.Errorf("IPMI service not detected")
	}

	// 验证RMCP响应
	if buf[0] != 0x06 || buf[3] != 0x06 {
		return fmt.Errorf("invalid RMCP response")
	}
	if buf[8] != 0x40 {
		return fmt.Errorf("not an IPMI response")
	}

	banner := "IPMI/RMCP服务检测成功"
	if n >= 16 {
		banner = fmt.Sprintf("IPMI/RMCP检测成功 (supported entities: 0x%02x)", buf[15])
		if buf[15]&0x80 != 0 {
			banner += " [IPMI supported]"
		}
	}

	Common.LogSuccess(fmt.Sprintf("%s %s", banner, target))

	// 保存漏洞结果
	scanResult := &Common.ScanResult{
		Time:   time.Now(),
		Type:   Common.VULN,
		Target: info.Host,
		Status: "vulnerable",
		Details: map[string]interface{}{
			"port":    info.Ports,
			"service": "ipmi",
			"type":    "service-exposed",
			"detail":  "IPMI Service Exposed (hash dump possible with rakp)",
		},
	}
	Common.SaveResult(scanResult)

	return nil
}

// init 注册IPMI插件
func init() {
	vuln.RegisterLegacy("ipmi", []int{623}, []string{"ipmi"}, []string{vuln.TypeService},
		wrap(IpmiScan))
}
