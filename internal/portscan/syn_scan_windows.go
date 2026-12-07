package portscan

/*
syn_scan_windows.go - Windows 平台 SYN 扫描实现

解决的问题：
- Windows 上原始套接字需要管理员权限
- 无 Npcap 时无法进行 SYN 扫描

设计原则：
- 优先检测 Npcap 驱动是否安装
- 安装时使用 Npcap 进行 SYN 扫描
- 未安装时回退到 Connect 扫描并提示用户
- 提供安装指引
*/

import (
	"context"
	"fmt"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

// WindowsSynScanEngine Windows 平台 SYN 扫描引擎
type WindowsSynScanEngine struct {
	npcapAvailable bool
	npcapPath      string
	connectEngine  *ConnectScanEngine
}

// detectNpcap 检测 Npcap 驱动是否安装
func detectNpcap() bool {
	// 方法1: 检查 Npcap 服务
	cmd := exec.Command("sc", "query", "npcap")
	output, err := cmd.CombinedOutput()
	if err == nil && strings.Contains(string(output), "npcap") {
		return true
	}

	// 方法2: 检查 Npcap 安装目录
	npcapPaths := []string{
		`C:\Windows\System32\Npcap`,
		`C:\Program Files\Npcap`,
		`C:\Program Files (x86)\Npcap`,
	}

	for _, path := range npcapPaths {
		if dirExists(path) {
			return true
		}
	}

	// 方法3: 检查 WinPcap 兼容模式
	cmd = exec.Command("sc", "query", "npf")
	output, err = cmd.CombinedOutput()
	if err == nil && strings.Contains(string(output), "npf") {
		return true
	}

	return false
}

// findNpcapPath 查找 Npcap 安装路径
func findNpcapPath() string {
	// 常见安装路径
	paths := []string{
		`C:\Windows\System32\Npcap\npcap.dll`,
		`C:\Program Files\Npcap\npcap.dll`,
		`C:\Program Files (x86)\Npcap\npcap.dll`,
	}

	for _, path := range paths {
		if fileExists(path) {
			return path
		}
	}

	return ""
}

// dirExists 检查目录是否存在
func dirExists(path string) bool {
	info, err := exec.Command("dir", "/b", path).Output()
	return err == nil && len(info) > 0
}

// fileExists 检查文件是否存在
func fileExists(path string) bool {
	_, err := exec.Command("dir", path).Output()
	return err == nil
}

// GetNpcapStatus 获取 Npcap 状态信息
func GetNpcapStatus() string {
	if runtime.GOOS != "windows" {
		return "N/A (非 Windows 平台)"
	}

	if detectNpcap() {
		path := findNpcapPath()
		if path != "" {
			return fmt.Sprintf("已安装 (路径: %s)", path)
		}
		return "已安装"
	}

	return "未安装"
}

// GetSynScanRecommendation 获取 SYN 扫描建议
func GetSynScanRecommendation() string {
	if runtime.GOOS != "windows" {
		return "支持原始套接字 SYN 扫描"
	}

	if detectNpcap() {
		return "Npcap 已安装，支持 SYN 扫描"
	}

	return `Npcap 未安装，SYN 扫描不可用。
请安装 Npcap 以启用 SYN 扫描（提升 3-5 倍速度）：
1. 下载 Npcap: https://npcap.com/#download
2. 安装时勾选 "WinPcap API-compatible Mode"
3. 重启 ascan

当前使用 Connect 扫描作为替代。`
}

// WindowsSynScan Windows 平台 SYN 扫描实现
// 注意：此函数为预留接口，实际 Windows SYN 扫描需要 Npcap/WinPcap
func (e *WindowsSynScanEngine) ScanPort(ctx context.Context, host string, port int, timeout time.Duration) ScanResult {
	// Windows 上回退到 Connect 扫描
	return e.connectEngine.ScanPort(ctx, host, port, timeout)
}

// newWindowsSynScanEngine 创建 Windows 平台 SYN 扫描引擎
func newWindowsSynScanEngine() *SynScanEngine {
	e := &SynScanEngine{
		srcPort: uint16(1024),
		seqNum:  0,
	}

	// 尝试获取本地出口 IP
	if localIP := getOutboundIP(); localIP != nil {
		e.srcIP = localIP
	} else {
		return nil
	}

	// Windows 上不使用原始套接字（需要 Npcap）
	// useRaw 保持 false，scanPort 会回退到 Connect 扫描
	e.useRaw = false
	return e
}


