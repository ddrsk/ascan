package Plugins

import (
	"ascan/Common"
	"ascan/internal/vuln"
	"fmt"
	"net"
	"strings"
	"time"
)

// TftpScan 检测 TFTP 服务
func TftpScan(info *Common.HostInfo) error {
	target := fmt.Sprintf("%s:%v", info.Host, info.Ports)

	conn, err := net.DialTimeout("udp", target, time.Duration(Common.Timeout)*time.Second)
	if err != nil {
		Common.LogDebug(fmt.Sprintf("TFTP UDP 连接失败 %s: %v", target, err))
		return err
	}
	defer conn.Close()

	deadline := time.Now().Add(time.Duration(Common.Timeout) * time.Second)
	_ = conn.SetDeadline(deadline)

	// 发送 TFTP Read Request (RRQ)
	req := buildTFTPReadRequest("probe")
	if _, err := conn.Write(req); err != nil {
		Common.LogDebug(fmt.Sprintf("TFTP 发送 RRQ 失败 %s: %v", target, err))
		return err
	}

	// 读取响应
	buf := make([]byte, 516)
	n, err := conn.Read(buf)
	if err != nil {
		Common.LogDebug(fmt.Sprintf("TFTP 读取响应失败 %s: %v", target, err))
		return err
	}

	if n < 4 {
		Common.LogDebug(fmt.Sprintf("TFTP 响应过短 %s: %d bytes", target, n))
		return fmt.Errorf("TFTP response too short: %d bytes", n)
	}

	banner, ok := parseTFTPResponse(buf[:n])
	if !ok {
		Common.LogDebug(fmt.Sprintf("TFTP 响应解析失败 %s", target))
		return fmt.Errorf("TFTP response parse failed")
	}

	Common.LogSuccess(fmt.Sprintf("TFTP 服务 %s %s", target, banner))

	Common.SaveResult(&Common.ScanResult{
		Time:   time.Now(),
		Type:   Common.SERVICE,
		Target: info.Host,
		Status: "tftp",
		Details: map[string]interface{}{
			"port":    info.Ports,
			"service": "tftp",
			"banner":  banner,
		},
	})

	return nil
}

// buildTFTPReadRequest 构建 TFTP 读请求包
func buildTFTPReadRequest(filename string) []byte {
	// Opcode: 0x01 = RRQ
	req := []byte{0x00, 0x01}
	req = append(req, filename...)
	req = append(req, 0x00) // null terminator
	req = append(req, "octet"...)
	req = append(req, 0x00) // null terminator
	return req
}

// parseTFTPResponse 解析 TFTP 响应
func parseTFTPResponse(data []byte) (string, bool) {
	if len(data) < 4 || data[0] != 0x00 {
		return "", false
	}

	opcode := data[1]
	switch opcode {
	case 0x03: // DATA
		return "TFTP DATA response (service confirmed)", true
	case 0x05: // ERROR
		msg := strings.TrimRight(string(data[4:]), "\x00")
		if len(msg) > 160 {
			msg = msg[:160] + "..."
		}
		if msg == "" {
			msg = "error response"
		}
		return fmt.Sprintf("TFTP error: %s", msg), true
	default:
		return "", false
	}
}

func init() {
	vuln.RegisterLegacy("tftp", []int{69}, []string{"tftp"}, []string{vuln.TypeService},
		wrap(TftpScan))
}
