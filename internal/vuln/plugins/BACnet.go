package Plugins

import (
	"ascan/Common"
	"ascan/internal/vuln"
	"encoding/binary"
	"fmt"
	"net"
	"time"
)

// BACnet Who-Is 广播包
var bacnetWhoIs = []byte{0x81, 0x0a, 0x00, 0x0c, 0x01, 0x20, 0xff, 0xff, 0x00, 0xff, 0x10, 0x08}

// BACnetScan 检测 BACnet 楼宇自控服务
func BACnetScan(info *Common.HostInfo) error {
	target := fmt.Sprintf("%s:%v", info.Host, info.Ports)

	conn, err := net.DialTimeout("udp", target, time.Duration(Common.Timeout)*time.Second)
	if err != nil {
		Common.LogDebug(fmt.Sprintf("BACnet UDP 连接失败 %s: %v", target, err))
		return err
	}
	defer conn.Close()

	deadline := time.Now().Add(time.Duration(Common.Timeout) * time.Second)
	_ = conn.SetDeadline(deadline)

	// 发送 Who-Is 广播
	if _, err := conn.Write(bacnetWhoIs); err != nil {
		Common.LogDebug(fmt.Sprintf("BACnet 发送 Who-Is 失败 %s: %v", target, err))
		return err
	}

	// 读取 I-Am 响应
	buf := make([]byte, 1476)
	n, err := conn.Read(buf)
	if err != nil {
		Common.LogDebug(fmt.Sprintf("BACnet 读取响应失败 %s: %v", target, err))
		return err
	}

	banner, ok := parseBACnetResponse(buf[:n])
	if !ok {
		Common.LogDebug(fmt.Sprintf("BACnet 响应解析失败 %s", target))
		return fmt.Errorf("BACnet response parse failed")
	}

	Common.LogSuccess(fmt.Sprintf("BACnet 服务 %s %s", target, banner))

	Common.SaveResult(&Common.ScanResult{
		Time:   time.Now(),
		Type:   Common.SERVICE,
		Target: info.Host,
		Status: "bacnet",
		Details: map[string]interface{}{
			"port":    info.Ports,
			"service": "bacnet",
			"banner":  banner,
		},
	})

	return nil
}

// parseBACnetResponse 解析 BACnet I-Am 响应
func parseBACnetResponse(data []byte) (string, bool) {
	if len(data) < 6 {
		return "", false
	}

	// 验证 BACnet MS/TP 帧类型: 0x81 = BVLC (BACnet Virtual Link Control)
	if data[0] != 0x81 {
		return "", false
	}

	// 验证长度
	length := int(binary.BigEndian.Uint16(data[2:4]))
	if length != len(data) {
		return "", false
	}

	// 搜索 I-Am (0x10 0x00) NPDU 类型
	for i := 4; i+1 < len(data); i++ {
		if data[i] == 0x10 && data[i+1] == 0x00 {
			return "BACnet I-Am response (building automation)", true
		}
	}

	return "", false
}

func init() {
	vuln.RegisterLegacy("bacnet", []int{47808}, []string{"bacnet"}, []string{vuln.TypeService},
		wrap(BACnetScan))
}
