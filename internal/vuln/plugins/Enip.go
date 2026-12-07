package Plugins

import (
	"ascan/Common"
	"ascan/internal/vuln"
	"encoding/binary"
	"fmt"
	"net"
	"time"
)

// EnipListIdentity EtherNet/IP List Identity 命令
var enipListIdentity = []byte{
	0x63, 0x00, // Command: List Identity (0x0063)
	0x04, 0x00, // Length: 4
	0x00, 0x00, 0x00, 0x00, // Session Handle: 0
	0x00, 0x00, 0x00, 0x00, // Status: Success
	0x00, 0x00, 0x00, 0x00, // Sender Context
	0x00, 0x00, 0x00, 0x00, // Options: 0
}

// EnipScan 检测 EtherNet/IP (CIP) 工控服务
func EnipScan(info *Common.HostInfo) error {
	target := fmt.Sprintf("%s:%v", info.Host, info.Ports)

	conn, err := net.DialTimeout("tcp", target, time.Duration(Common.Timeout)*time.Second)
	if err != nil {
		Common.LogDebug(fmt.Sprintf("Enip 连接失败 %s: %v", target, err))
		return err
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(time.Duration(Common.Timeout) * time.Second))

	// 发送 List Identity 命令
	if _, err := conn.Write(enipListIdentity); err != nil {
		Common.LogDebug(fmt.Sprintf("Enip 发送 List Identity 失败 %s: %v", target, err))
		return err
	}

	// 读取响应
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil {
		Common.LogDebug(fmt.Sprintf("Enip 读取响应失败 %s: %v", target, err))
		return err
	}

	banner, ok := parseEnipResponse(buf[:n])
	if !ok {
		Common.LogDebug(fmt.Sprintf("Enip 响应解析失败 %s", target))
		return fmt.Errorf("Enip response parse failed")
	}

	Common.LogSuccess(fmt.Sprintf("EtherNet/IP %s %s", target, banner))

	Common.SaveResult(&Common.ScanResult{
		Time:   time.Now(),
		Type:   Common.VULN,
		Target: info.Host,
		Status: "vulnerable",
		Details: map[string]interface{}{
			"port":    info.Ports,
			"service": "enip",
			"type":    "ics-exposed",
			"banner":  banner,
			"detail":  "EtherNet/IP (CIP) 工控服务暴露，可读取/修改 PLC 数据",
		},
	})

	return nil
}

// parseEnipResponse 解析 EtherNet/IP 响应
func parseEnipResponse(data []byte) (string, bool) {
	if len(data) < 24 {
		return "", false
	}

	// 验证命令: List Identity Response (0x0063)
	cmd := binary.LittleEndian.Uint16(data[0:2])
	if cmd != 0x0063 {
		return "", false
	}

	// 验证状态
	status := binary.LittleEndian.Uint32(data[8:12])
	if status != 0 {
		return "", false
	}

	length := binary.LittleEndian.Uint16(data[2:4])
	if int(length)+24 > len(data) {
		return "EtherNet/IP List Identity response (truncated)", true
	}

	// 尝试从响应中提取设备信息
	banner := "EtherNet/IP List Identity response"

	// 解析 Item 区域
	offset := 24
	for offset+4 < len(data) {
		itemType := binary.LittleEndian.Uint16(data[offset : offset+2])
		itemLength := int(binary.LittleEndian.Uint16(data[offset+2 : offset+4]))
		offset += 4

		if offset+itemLength > len(data) {
			break
		}

		// Item Type 0x00C1 = List Identity Item
		if itemType == 0x00C1 && itemLength > 26 {
			// 提取设备信息
			cipItem := data[offset : offset+itemLength]
			if len(cipItem) > 26 {
				// 设备类型
				deviceType := binary.LittleEndian.Uint16(cipItem[0:2])
				// 产品代码
				productCode := binary.LittleEndian.Uint16(cipItem[2:4])
				// 产品名称（偏移24开始，UTF-16编码）
				if len(cipItem) > 46 {
					nameBytes := cipItem[26:]
					name := make([]byte, 0, len(nameBytes)/2)
					for i := 0; i+1 < len(nameBytes) && i < 32; i += 2 {
						if nameBytes[i] != 0 {
							name = append(name, nameBytes[i])
						}
					}
					if len(name) > 0 {
						banner = fmt.Sprintf("EtherNet/IP device type=%d product=%d name=%s",
							deviceType, productCode, string(name))
					}
				}
			}
		}

		offset += itemLength
	}

	return banner, true
}

func init() {
	vuln.RegisterLegacy("enip", []int{44818}, []string{"enip", "cip"}, []string{vuln.TypeService},
		wrap(EnipScan))
}
