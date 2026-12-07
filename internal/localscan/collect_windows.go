//go:build windows

package localscan

import (
	"fmt"
	"os"
	"sort"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// collectSystemLines Windows：系统信息。
func collectSystemLines() []string {
	var lines []string
	host, _ := os.Hostname()
	lines = append(lines, "os=windows")
	if host != "" {
		lines = append(lines, "hostname="+host)
	}
	lines = append(lines, cpuArchLine())
	// 基础环境变量
	for _, key := range []string{"PROCESSOR_ARCHITECTURE", "PROCESSOR_IDENTIFIER", "NUMBER_OF_PROCESSORS", "USERDOMAIN"} {
		if v := os.Getenv(key); v != "" {
			lines = append(lines, key+"="+v)
		}
	}
	// 内存（GlobalMemoryStatusEx）
	if mem, ok := queryMemoryStatus(); ok {
		lines = append(lines, fmt.Sprintf("mem_total=%.1fGB", float64(mem.TotalPhys)/(1024*1024*1024)))
	}
	if len(lines) == 0 {
		lines = append(lines, "system: unavailable")
	}
	return lines
}

// collectNetworkLines Windows：网卡 + DNS（读注册表）。
func collectNetworkLines() []string {
	var lines []string
	lines = append(lines, interfaceLines()...)
	lines = append(lines, "dns="+queryWindowsDNS())
	return lines
}

// collectProcessLines Windows：通过 Toolhelp 快照枚举进程。
func collectProcessLines() (display []string, secHits []string) {
	snapshot, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return []string{"processes: unavailable"}, nil
	}
	defer windows.CloseHandle(snapshot)

	var names []string
	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	err = windows.Process32First(snapshot, &entry)
	for err == nil {
		name := strings.TrimRight(syscall.UTF16ToString(entry.ExeFile[:]), "\x00")
		if name != "" {
			names = append(names, name)
		}
		err = windows.Process32Next(snapshot, &entry)
	}
	sort.Strings(names)
	secHits = securityHits(names)
	display = append(display, fmt.Sprintf("process_count=%d", len(names)))
	for _, name := range names {
		display = append(display, name)
	}
	return display, secHits
}

type memoryStatusEx struct {
	Length               uint32
	MemoryLoad           uint32
	TotalPhys            uint64
	AvailPhys            uint64
	TotalPageFile        uint64
	AvailPageFile        uint64
	TotalVirtual         uint64
	AvailVirtual         uint64
	AvailExtendedVirtual uint64
}

func queryMemoryStatus() (memoryStatusEx, bool) {
	var ms memoryStatusEx
	ms.Length = uint32(unsafe.Sizeof(ms))
	mod, err := windows.LoadDLL("kernel32.dll")
	if err != nil {
		return ms, false
	}
	proc, err := mod.FindProc("GlobalMemoryStatusEx")
	if err != nil {
		return ms, false
	}
	r1, _, _ := proc.Call(uintptr(unsafe.Pointer(&ms)))
	return ms, r1 != 0
}

func queryWindowsDNS() string {
	// 从注册表读取主 DNS 服务器（IPv4 首项），失败返回空
	var key windows.Handle
	err := windows.RegOpenKeyEx(windows.HKEY_LOCAL_MACHINE,
		syscall.StringToUTF16Ptr(`SYSTEM\CurrentControlSet\Services\Tcpip\Parameters`),
		0, windows.KEY_READ, &key)
	if err != nil {
		return ""
	}
	defer windows.RegCloseKey(key)
	buf := make([]uint16, 512)
	var typ uint32
	var size uint32 = uint32(len(buf) * 2)
	err = windows.RegQueryValueEx(key, syscall.StringToUTF16Ptr("NameServer"), nil, &typ,
		(*byte)(unsafe.Pointer(&buf[0])), &size)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(syscall.UTF16ToString(buf[:size/2]))
}
