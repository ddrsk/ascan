package Plugins

import (
	"ascan/Common"
	"ascan/internal/vuln"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

// NfsScan 扫描NFS服务并检测导出的共享目录
func NfsScan(info *Common.HostInfo) error {
	target := fmt.Sprintf("%v:%v", info.Host, info.Ports)
	Common.LogDebug(fmt.Sprintf("开始NFS扫描: %s", target))

	timeout := time.Duration(Common.Timeout) * time.Second
	if timeout <= 0 {
		timeout = 3 * time.Second
	}

	// 连接目标
	conn, err := Common.WrapperTcpWithTimeout("tcp", target, timeout)
	if err != nil {
		Common.LogDebug(fmt.Sprintf("NFS连接失败: %v", err))
		return err
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(timeout))

	// 尝试NFS v3 NULL call确认服务
	if err := rpcNullCall(conn, 100003, 3); err != nil {
		// 尝试NFS v4
		conn.Close()
		conn2, err2 := Common.WrapperTcpWithTimeout("tcp", target, timeout)
		if err2 != nil {
			return err2
		}
		defer conn2.Close()
		_ = conn2.SetDeadline(time.Now().Add(timeout))

		if err := rpcNullCall(conn2, 100003, 4); err != nil {
			Common.LogDebug(fmt.Sprintf("NFS服务检测失败: %v", err))
			return fmt.Errorf("NFS service not detected")
		}
	}

	// 尝试获取导出列表
	exports := getNFSExports(target, timeout)

	if len(exports) > 0 {
		result := fmt.Sprintf("NFS导出共享: %v", exports)
		Common.LogSuccess(result)

		// 保存漏洞结果
		scanResult := &Common.ScanResult{
			Time:   time.Now(),
			Type:   Common.VULN,
			Target: info.Host,
			Status: "vulnerable",
			Details: map[string]interface{}{
				"port":    info.Ports,
				"service": "nfs",
				"type":    "exported-shares",
				"shares":  exports,
			},
		}
		Common.SaveResult(scanResult)
	} else {
		result := fmt.Sprintf("NFS服务检测成功 %s", target)
		Common.LogSuccess(result)
	}

	return nil
}

// rpcNullCall 发送RPC NULL调用
func rpcNullCall(conn net.Conn, program, version uint32) error {
	xid := uint32(0x12340000 + program)
	rpcCall := buildRPCCall(xid, program, version, 0, nil)
	rpcFragment := wrapRPCFragment(rpcCall)

	if _, err := conn.Write(rpcFragment); err != nil {
		return err
	}

	reply, err := readRPCFragment(conn, 512)
	if err != nil || len(reply) < 24 {
		return fmt.Errorf("short response")
	}

	replyXID := binary.BigEndian.Uint32(reply[0:4])
	if replyXID != xid {
		return fmt.Errorf("xid mismatch")
	}
	msgType := binary.BigEndian.Uint32(reply[4:8])
	if msgType != 1 {
		return fmt.Errorf("not a reply")
	}
	return nil
}

// getNFSExports 获取NFS导出列表
func getNFSExports(target string, timeout time.Duration) []string {
	conn, err := Common.WrapperTcpWithTimeout("tcp", target, timeout)
	if err != nil {
		return nil
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(timeout))

	// Sun RPC call: program=MOUNT(100005), version=3, procedure=EXPORT(5)
	xid := uint32(0x12345678)
	rpcCall := buildRPCCall(xid, 100005, 3, 5, nil)
	rpcFragment := wrapRPCFragment(rpcCall)

	if _, err := conn.Write(rpcFragment); err != nil {
		return nil
	}

	reply, err := readRPCFragment(conn, 4096)
	if err != nil || len(reply) < 24 {
		return nil
	}

	replyXID := binary.BigEndian.Uint32(reply[0:4])
	if replyXID != xid {
		return nil
	}
	msgType := binary.BigEndian.Uint32(reply[4:8])
	if msgType != 1 {
		return nil
	}
	replyStatus := binary.BigEndian.Uint32(reply[8:12])
	if replyStatus != 0 {
		return nil
	}

	// Skip auth verifier
	offset := 12
	if offset+8 > len(reply) {
		return nil
	}
	verifierLen := binary.BigEndian.Uint32(reply[offset+4 : offset+8])
	if verifierLen > uint32(len(reply)-offset-8) {
		return nil
	}
	offset += 8 + int(verifierLen)
	if pad := (4 - verifierLen%4) % 4; pad > 0 {
		offset += int(pad)
	}

	// Accept status
	if offset+4 > len(reply) {
		return nil
	}
	acceptStatus := binary.BigEndian.Uint32(reply[offset : offset+4])
	if acceptStatus != 0 {
		return nil
	}
	offset += 4

	return parseExportList(reply[offset:])
}

// parseExportList 解析导出列表
func parseExportList(data []byte) []string {
	var exports []string
	offset := 0
	for offset+4 <= len(data) {
		valueFollows := binary.BigEndian.Uint32(data[offset : offset+4])
		offset += 4
		if valueFollows == 0 {
			break
		}
		if offset+4 > len(data) {
			break
		}
		strLen := binary.BigEndian.Uint32(data[offset : offset+4])
		offset += 4
		if int(strLen) > len(data)-offset {
			break
		}
		exports = append(exports, string(data[offset:offset+int(strLen)]))
		offset += int(strLen)
		// Align to 4 bytes
		if pad := (4 - strLen%4) % 4; pad > 0 {
			offset += int(pad)
		}
		// Skip group list
		for offset+4 <= len(data) {
			groupFollows := binary.BigEndian.Uint32(data[offset : offset+4])
			offset += 4
			if groupFollows == 0 {
				break
			}
			if offset+4 > len(data) {
				break
			}
			groupLen := binary.BigEndian.Uint32(data[offset : offset+4])
			offset += 4
			if groupLen > uint32(len(data)-offset) {
				break
			}
			offset += int(groupLen)
			if pad := (4 - groupLen%4) % 4; pad > 0 {
				offset += int(pad)
			}
		}
	}
	return exports
}

func readRPCFragment(conn net.Conn, maxPayload int) ([]byte, error) {
	var header [4]byte
	if _, err := io.ReadFull(conn, header[:]); err != nil {
		return nil, fmt.Errorf("short fragment header: %w", err)
	}
	size := int(binary.BigEndian.Uint32(header[:]) & 0x7fffffff)
	if size <= 0 || size > maxPayload {
		return nil, fmt.Errorf("invalid fragment size: %d", size)
	}
	payload := make([]byte, size)
	if _, err := io.ReadFull(conn, payload); err != nil {
		return nil, fmt.Errorf("short fragment payload: %w", err)
	}
	return payload, nil
}

func buildRPCCall(xid, program, version, procedure uint32, data []byte) []byte {
	authNone := []byte{0, 0, 0, 0, 0, 0, 0, 0} // AUTH_NONE flavor=0, len=0

	buf := make([]byte, 0, 40+len(data))
	buf = binary.BigEndian.AppendUint32(buf, xid)
	buf = binary.BigEndian.AppendUint32(buf, 0) // CALL
	buf = binary.BigEndian.AppendUint32(buf, 2) // RPC version
	buf = binary.BigEndian.AppendUint32(buf, program)
	buf = binary.BigEndian.AppendUint32(buf, version)
	buf = binary.BigEndian.AppendUint32(buf, procedure)
	buf = append(buf, authNone...) // credentials
	buf = append(buf, authNone...) // verifier
	buf = append(buf, data...)
	return buf
}

func wrapRPCFragment(data []byte) []byte {
	header := make([]byte, 4)
	binary.BigEndian.PutUint32(header, uint32(len(data))|0x80000000) // last fragment
	return append(header, data...)
}

// init 注册NFS插件
func init() {
	vuln.RegisterLegacy("nfs", []int{2049}, []string{"nfs"}, []string{vuln.TypeService},
		wrap(NfsScan))
}

// 确保 strings 被使用
var _ = strings.Contains
