package localscan

import (
	"fmt"
	"net"
	"runtime"
	"sort"
	"strings"
)

// interfaceLines 收集网卡/地址信息（跨平台公共部分）。
func interfaceLines() []string {
	var lines []string
	ifaces, err := net.Interfaces()
	if err != nil {
		return []string{"interfaces: unavailable"}
	}
	for _, iface := range ifaces {
		flags := iface.Flags.String()
		var addrs []string
		if list, err := iface.Addrs(); err == nil {
			for _, a := range list {
				addrs = append(addrs, a.String())
			}
		}
		line := fmt.Sprintf("%s [%s] mac=%s addrs=%s", iface.Name, flags, iface.HardwareAddr, strings.Join(addrs, ","))
		lines = append(lines, line)
	}
	return lines
}

// securityProcessKeywords 常见安全软件/EDR 进程关键字（用于安全软件识别提示）。
func securityProcessKeywords() []string {
	return []string{
		// Windows AV/EDR
		"msmpeng", "defender", "sysmon", "norton", "symantec", "sep",
		"mcafee", "kav", "avp", "kaspersky", "ekrn", "360safe", "360tray",
		"qqpctray", "kxescore", "hipstray", "usafe", "baidusdtray",
		"cb", "parity", "falcon", "crowdstrike", "cylance", "sentinel",
		"carbonblack", "elastic-endpoint", "xagt", "sysdiag",
		// Linux HIDS/EDR
		"wazuh", "ossec", "falcon-sensor", "csfalconservice", "tripwire",
		"aide", "auditd", "rkhunter", "chkrootkit", "yunsuo", "aegis",
		"cloudwalker", "hostguard", "sysguard", "klib", "ssp",
	}
}

// securityHits 在进程名/命令行中识别常见安全软件进程。
func securityHits(names []string) []string {
	keywords := securityProcessKeywords()
	var hits []string
	for _, name := range names {
		lower := strings.ToLower(name)
		for _, kw := range keywords {
			if strings.Contains(lower, kw) {
				hits = append(hits, name)
				break
			}
		}
	}
	sort.Strings(hits)
	return hits
}

// cpuArchLine 返回 CPU/架构行。
func cpuArchLine() string {
	return fmt.Sprintf("cpu_cores=%d arch=%s goos=%s", runtime.NumCPU(), runtime.GOARCH, runtime.GOOS)
}
