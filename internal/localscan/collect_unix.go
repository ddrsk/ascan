//go:build !windows

package localscan

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// collectSystemLines Unix：系统信息（os-release、kernel、cpu、内存、uptime）。
func collectSystemLines() []string {
	var lines []string
	if data, err := os.ReadFile("/etc/os-release"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			if strings.HasPrefix(line, "PRETTY_NAME=") {
				pretty := strings.Trim(strings.TrimPrefix(line, "PRETTY_NAME="), "\"")
				lines = append(lines, "os="+pretty)
				break
			}
		}
	}
	kernel := readTrim("/proc/sys/kernel/ostype") + " " + readTrim("/proc/sys/kernel/osrelease")
	if strings.TrimSpace(kernel) != " " {
		lines = append(lines, "kernel="+strings.TrimSpace(kernel))
	}
	lines = append(lines, cpuArchLine())
	if data, err := os.ReadFile("/proc/meminfo"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			if strings.HasPrefix(line, "MemTotal:") {
				fields := strings.Fields(line)
				if len(fields) >= 2 {
					if kb, err := strconv.ParseInt(fields[1], 10, 64); err == nil {
						lines = append(lines, fmt.Sprintf("mem_total=%.1fGB", float64(kb)/1024/1024))
					}
				}
				break
			}
		}
	}
	if data, err := os.ReadFile("/proc/uptime"); err == nil {
		fields := strings.Fields(string(data))
		if len(fields) >= 1 {
			if secs, err := strconv.ParseFloat(fields[0], 64); err == nil {
				lines = append(lines, fmt.Sprintf("uptime=%.0fs", secs))
			}
		}
	}
	lines = append(lines, "env_count="+strconv.Itoa(len(os.Environ())))
	if len(lines) == 0 {
		lines = append(lines, "system: unavailable")
	}
	return lines
}

// collectNetworkLines Unix：网卡 + 默认网关 + DNS。
func collectNetworkLines() []string {
	var lines []string
	lines = append(lines, interfaceLines()...)
	// 默认网关
	if data, err := os.ReadFile("/proc/net/route"); err == nil {
		scanner := bufio.NewScanner(bytes.NewReader(data))
		first := true
		for scanner.Scan() {
			fields := strings.Fields(scanner.Text())
			if first {
				first = false
				continue
			}
			if len(fields) >= 3 && fields[1] == "00000000" {
				lines = append(lines, fmt.Sprintf("gateway: iface=%s", fields[0]))
			}
		}
	}
	// DNS
	if data, err := os.ReadFile("/etc/resolv.conf"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "nameserver") {
				fields := strings.Fields(line)
				if len(fields) >= 2 {
					lines = append(lines, "dns="+fields[1])
				}
			}
		}
	}
	return lines
}

// collectProcessLines Unix：从 /proc 枚举进程，返回展示行与安全软件命中。
func collectProcessLines() (display []string, secHits []string) {
	var names []string
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return []string{"processes: unavailable"}, nil
	}
	var count int
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		if _, err := strconv.Atoi(entry.Name()); err != nil {
			continue
		}
		count++
		name := strings.TrimSpace(readTrim(filepath.Join("/proc", entry.Name(), "comm")))
		if name == "" {
			if cmdline, err := os.ReadFile(filepath.Join("/proc", entry.Name(), "cmdline")); err == nil {
				cmd := strings.ReplaceAll(string(cmdline), "\x00", " ")
				if cmd = strings.TrimSpace(cmd); cmd != "" {
					parts := strings.Fields(cmd)
					name = filepath.Base(parts[0])
				}
			}
		}
		if name != "" {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	secHits = securityHits(names)
	display = append(display, fmt.Sprintf("process_count=%d", count))
	for _, name := range names {
		display = append(display, name)
	}
	return display, secHits
}

func readTrim(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}
