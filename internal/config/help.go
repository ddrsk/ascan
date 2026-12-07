package config

import (
	"fmt"
	"strings"
)

func handleHelpArgs(args []string) bool {
	if len(args) == 0 {
		return false
	}
	first := strings.ToLower(strings.TrimSpace(args[0]))
	if first == "--version" || first == "version" {
		fmt.Printf("ASCAN v%s\n", version)
		return true
	}
	if first != "--help" && first != "help" && first != "-help" {
		return false
	}
	topic := ""
	if len(args) > 1 {
		topic = strings.ToLower(strings.TrimSpace(args[1]))
	}
	printHelp(topic)
	return true
}

func printHelp(topic string) {
	switch topic {
	case "profile", "profiles":
		printProfileHelp()
	case "examples", "example":
		printExamplesHelp()
	case "advanced", "adv":
		printAdvancedHelp()
	case "nuclei":
		printNucleiHelp()
	case "local", "localscan":
		printLocalHelp()
	case "exploit", "exploits":
		printExploitHelp()
	default:
		printCommonHelp()
	}
}

func printCommonHelp() {
	Banner()
	printCommonHelpBody()
}

// printCommonHelpBody 不含 Banner，供 flag.Usage 回调复用
// （ParseFlags 已先打印 Banner，未知参数提示不应重复输出 Banner）。
func printCommonHelpBody() {
	fmt.Println("用法:")
	fmt.Println("  ascan -target 10.0.1.0/24 -profile quick")
	fmt.Println("  ascan -config scan.yaml")
	fmt.Println()
	fmt.Println("常用参数:")
	fmt.Println("  -target, -h             目标主机、CIDR、范围，多个目标用逗号分隔")
	fmt.Println("  -project                项目名称，用于区分扫描记录")
	fmt.Println("  -profile                扫描预设: quick/default/deep/full/stealth/web")
	fmt.Println("  -config                 YAML/JSON 配置文件")
	fmt.Println("  -ports, -p              端口列表或端口组: main/web/db/service/all")
	fmt.Println("  -threads, -t            端口扫描并发")
	fmt.Println("  -timeout, -time         单连接超时（秒）")
	fmt.Println("  -global-timeout, -gt    全局超时（秒）")
	fmt.Println("  -fast-alive             快速探活，适合多 C 段快速摸底")
	fmt.Println("  -no-alive, -np          跳过探活，直接扫描目标")
	fmt.Println("  -no-brute, -nobr        禁用弱口令")
	fmt.Println("  -no-poc, -nopoc         禁用 POC (同时禁用 WebPoc)")
	fmt.Println("  -webpoc                 启用 WebPoc 明显漏洞检测 (默认关闭，deep/full 或显式开启)")
	fmt.Println("  -webpoc-level           检测深度: safe/default/deep")
	fmt.Println("  -local                  本地扫描模式（默认只跑 info 类插件）")
	fmt.Println("  -m                      插件模式: all 或插件名列表（本地插件如 localinfo/dcinfo）")
	fmt.Println("  -o                      输出文件")
	fmt.Println("  -f                      输出格式: txt/json/csv")
	fmt.Println("  -sp                     显示最终扫描计划")
	fmt.Println()
	fmt.Println("更多帮助:")
	fmt.Println("  ascan --help profile")
	fmt.Println("  ascan --help examples")
	fmt.Println("  ascan --help advanced")
	fmt.Println("  ascan --help nuclei")
	fmt.Println("  ascan --help local")
	fmt.Println("  ascan --help exploit")
}

func printProfileHelp() {
	Banner()
	fmt.Println("Profile 说明:")
	fmt.Println("  quick    大批量快速摸底：快速探活、常见端口、禁用弱口令/POC、短超时")
	fmt.Println("  default  日常内网扫描：默认端口组、服务识别、常规插件")
	fmt.Println("  deep     重点资产深度排查：更多端口、主动 Web 指纹、启用深度 POC")
	fmt.Println("  full     全端口扫描：自动使用 all 端口、分级扫描、较长全局超时")
	fmt.Println("  stealth  低速低扰动扫描：低并发、限速、较长超时")
	fmt.Println("  web      Web 资产识别：Web 端口、Wappalyzer、受控主动指纹、禁用弱口令")
	fmt.Println()
	fmt.Println("覆盖规则:")
	fmt.Println("  内置默认值 < profile < config 文件 < CLI 显式参数")
}

func printExamplesHelp() {
	Banner()
	fmt.Println("示例:")
	fmt.Println("  ascan -target 192.168.1.1 -profile default")
	fmt.Println("  ascan -target 10.0.1.0/24,10.0.2.0/24 -profile quick -project 内网摸底")
	fmt.Println("  ascan -target 10.0.5.10 -profile deep -user admin -pwd 'admin,Passw0rd'")
	fmt.Println("  ascan -target 10.0.1.0/24 -profile full -global-timeout 7200")
	fmt.Println("  ascan -target 10.0.0.0/16 -profile stealth -rate 80")
	fmt.Println("  ascan -config scan.yaml -target 10.0.9.0/24 -sp")
}

func printAdvancedHelp() {
	Banner()
	fmt.Println("高级参数分组:")
	fmt.Println("  目标:       -hf -eh")
	fmt.Println("  端口:       -pa -ep -pf -tiered -syn -udp -udp-ports")
	fmt.Println("  探活:       -ping -fast-alive-ports")
	fmt.Println("  性能:       -mt -module-threads -adaptive -adaptive-timeout -rate -iface -retry")
	fmt.Println("  服务漏洞:   -m -fingerprint -full -pocpath -pocname -num")
	fmt.Println("  Web指纹POC: -fp-rules -wappalyzer -webpoc -webpoc-level")
	fmt.Println("  凭据:       -user -pwd -usera -pwda -userf -pwdf -hash -hashf -domain -sshkey")
	fmt.Println("  Web:        -u -uf -cookie -proxy -socks5 -wt")
	fmt.Println("  Redis:      -rf -rs -rwp -rwc -rwf -noredis")
	fmt.Println("  本地扫描:   -local (配合 -m 选择本地插件，默认 systeminfo/netinfo/procinfo)")
	fmt.Println("  受控利用:   -exploit (redis-write-key, ms17010；写入/执行动作需显式授权)")
	fmt.Println("  输出恢复:   -db -report -resume -pg -silent -nocolor -log -lang -slow")
	fmt.Println("  API:        -api -secret")
	fmt.Println()
	fmt.Println("  ascan --help local / ascan --help exploit 查看详细说明")
}

func printLocalHelp() {
	Banner()
	fmt.Println("本地扫描模式 (P9):")
	fmt.Println("  ascan -local                   只执行 info 类插件: systeminfo/netinfo/procinfo")
	fmt.Println("  ascan -local -m localinfo     显式执行敏感文件探测 (credential)")
	fmt.Println("  ascan -local -m systeminfo,dcinfo")
	fmt.Println()
	fmt.Println("能力分类:")
	fmt.Println("  info         低风险信息收集，默认允许: systeminfo/netinfo/procinfo/dcinfo")
	fmt.Println("  credential   凭据/敏感信息: localinfo(敏感文件), minidump(内存转储)")
	fmt.Println("  persistence  权限维持类（规划中）")
	fmt.Println("  shell        命令执行类（规划中）")
	fmt.Println("  cleanup      痕迹清理类（规划中）")
	fmt.Println()
	fmt.Println("非 info 类插件必须 -m 显式指定，执行前输出风险提示；结果进入统一报告并标记 local 来源。")
}

func printExploitHelp() {
	Banner()
	fmt.Println("受控利用能力 (P10):")
	fmt.Println("  -exploit redis-write-key          Redis 写入利用（需配合 -rf/-rs/-rwp+-rwc/-rwf）")
	fmt.Println("  -exploit ms17010                  MS17-010 利用（需配合 -sc shellcode）")
	fmt.Println()
	fmt.Println("安全规则:")
	fmt.Println("  - 所有利用能力默认关闭；只做无副作用检测/验证。")
	fmt.Println("  - 利用动作会真实写入/执行，目标必须获得授权，执行前输出明确风险提示。")
	fmt.Println("  - 每次利用尝试记录 目标/参数/结果/证据/副作用，写入日志与报告。")
	fmt.Println("  - 未启用对应 -exploit 时，即使提供 -rf/-rs/-sc 等参数也只会检测，不会利用。")
}

func printNucleiHelp() {
	Banner()
	fmt.Println("Nuclei 参数:")
	fmt.Println("  -nuclei                    启用外部 nuclei 扫描")
	fmt.Println("  -nuclei-bin <path>          nuclei 可执行文件路径，默认使用 PATH 中的 nuclei")
	fmt.Println("  -nuclei-templates <dir>     nuclei-templates 目录")
	fmt.Println("  -nuclei-path <path>         兼容旧参数；目录视为模板目录，文件视为可执行文件")
	fmt.Println()
	fmt.Println("建议:")
	fmt.Println("  nuclei 是可选外部能力，路径不可用时会给出明确提示，不影响基础端口/服务扫描。")
}
