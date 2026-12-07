package Plugins

import (
	"ascan/Common"
	"ascan/internal/vuln"
	"fmt"
	"net"
	"time"
)

// S7commCOTPConnectionRequest COTP Connection Request (ISO 8073)
var s7commCOTPConnectionRequest = []byte{
	0x03, 0x00, 0x00, 0x16, // TPKT Header
	0x11, 0xD0, 0x00, 0x01, // COTP Header: CR, CR urgent, SRC-REF
	0x00, 0x01, 0x00, 0xC1, 0x02, 0x01, 0x00, // COTP Parameter: DST-REF
	0xC2, 0x02, 0x01, 0x02, // COTP Parameter: CLASS 1
	0xC0, 0x01, 0x09,       // COTP Parameter: TPDU Size
	0xC1, 0x02, 0x00, 0x00, // COTP Parameter: SRC-TSAP
	0xC2, 0x02, 0x00, 0x01, // COTP Parameter: DST-TSAP (S7)
}

// S7commScan 检测 Siemens S7 PLC (S7comm 协议)
func S7commScan(info *Common.HostInfo) error {
	target := fmt.Sprintf("%s:%v", info.Host, info.Ports)

	conn, err := net.DialTimeout("tcp", target, time.Duration(Common.Timeout)*time.Second)
	if err != nil {
		Common.LogDebug(fmt.Sprintf("S7comm 连接失败 %s: %v", target, err))
		return err
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(time.Duration(Common.Timeout) * time.Second))

	// 发送 COTP Connection Request
	if _, err := conn.Write(s7commCOTPConnectionRequest); err != nil {
		Common.LogDebug(fmt.Sprintf("S7comm 发送 COTP CR 失败 %s: %v", target, err))
		return err
	}

	// 读取响应
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil {
		Common.LogDebug(fmt.Sprintf("S7comm 读取响应失败 %s: %v", target, err))
		return err
	}

	// 解析响应
	banner, ok := parseS7commResponse(buf[:n])
	if !ok {
		Common.LogDebug(fmt.Sprintf("S7comm 响应解析失败 %s", target))
		return fmt.Errorf("S7comm response parse failed")
	}

	Common.LogSuccess(fmt.Sprintf("Siemens S7 PLC %s %s", target, banner))

	Common.SaveResult(&Common.ScanResult{
		Time:   time.Now(),
		Type:   Common.VULN,
		Target: info.Host,
		Status: "vulnerable",
		Details: map[string]interface{}{
			"port":    info.Ports,
			"service": "s7comm",
			"type":    "ics-exposed",
			"banner":  banner,
			"detail":  "Siemens S7 PLC 暴露，可读取/修改 PLC 程序和数据",
		},
	})

	return nil
}

// parseS7commResponse 解析 S7comm 响应
func parseS7commResponse(data []byte) (string, bool) {
	if len(data) < 7 {
		return "", false
	}

	// 检查 TPKT 头部
	if data[0] != 0x03 || data[1] != 0x00 {
		return "", false
	}

	// 检查 COTP CR 响应 (0x0D = Connection Confirm)
	if len(data) > 5 && data[5] == 0x0D {
		return "Siemens S7 PLC (S7comm/COTP CC)", true
	}

	// 检查是否为 S7 协议数据
	if len(data) > 1 && data[0] == 0x03 {
		return "Siemens S7 PLC (S7comm protocol detected)", true
	}

	return "", false
}

func init() {
	vuln.RegisterLegacy("s7comm", []int{102}, []string{"s7comm", "modbus"}, []string{vuln.TypeService},
		wrap(S7commScan))
}
