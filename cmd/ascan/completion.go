package main

import (
	"fmt"
	"os"
	"strings"
)

// generateCompletion 生成 Shell 补全脚本
func generateCompletion(shell string) string {
	switch strings.ToLower(shell) {
	case "bash":
		return bashCompletion()
	case "zsh":
		return zshCompletion()
	case "powershell", "ps1":
		return powershellCompletion()
	default:
		return bashCompletion()
	}
}

func bashCompletion() string {
	return `#!/bin/bash
# ASCAN Bash 补全脚本
# 用法: source ascan-completion.bash

_ascan_completions()
{
    local cur prev opts
    COMPREPLY=()
    cur="${COMP_WORDS[COMP_CWORD]}"
    prev="${COMP_WORDS[COMP_CWORD-1]}"

    # 所有可用选项
    opts="-h -target -project -profile -config -eh -p -ports -ep -pa -hf -pf -m -t -threads -mt -module-threads -time -timeout -gt -global-timeout -top -np -no-alive -ping -fingerprint -local -retry -fast-alive -fast-alive-ports -adaptive -tiered -syn -udp -udp-ports -adaptive-timeout -rate -iface -no-fingerprint -user -pwd -usera -pwda -userf -pwdf -hashf -hash -domain -sshkey -u -uf -cookie -wt -proxy -socks5 -pocpath -pocname -full -dns -num -nopoc -no-poc -nuclei -nuclei-path -nuclei-bin -nuclei-templates -rf -rs -noredis -rwp -rwc -rwf -nobr -no-brute -sc -o -f -no -silent -nocolor -log -pg -sp -slow -lang -api -secret -db -report -resume --help --version"

    # 端口选项补全
    case "${prev}" in
        -profile)
            COMPREPLY=( $(compgen -W "quick default deep full stealth web" -- "${cur}") )
            return 0
            ;;
        -p|-ports|-ep|-pa|-fast-alive-ports|-udp-ports)
            COMPREPLY=( $(compgen -W "main web db service all" -- "${cur}") )
            return 0
            ;;
        -m)
            COMPREPLY=( $(compgen -W "all ftp ssh telnet smb rdp vnc mysql mssql postgresql oracle mongodb redis elasticsearch" -- "${cur}") )
            return 0
            ;;
        -f)
            COMPREPLY=( $(compgen -W "txt json csv" -- "${cur}") )
            return 0
            ;;
        -lang)
            COMPREPLY=( $(compgen -W "zh en" -- "${cur}") )
            return 0
            ;;
        -log)
            COMPREPLY=( $(compgen -W "DEBUG INFO SUCCESS ERROR" -- "${cur}") )
            return 0
            ;;
    esac

    # 默认补全文件和目录
    COMPREPLY=( $(compgen -f -- "${cur}") )
    return 0
}
complete -F _ascan_completions ascan
`
}

func zshCompletion() string {
	return `#compdef ascan
# ASCAN Zsh 补全脚本
# 用法: ascan-completion.zsh -> ~/.zsh/completions/_ascan

_ascan() {
    local -a commands
    local -a options

    options=(
        '-h[目标主机 (IP/CIDR/范围)]'
        '-target[目标主机 (IP/CIDR/范围)]'
        '-project[项目名称]'
        '-profile[扫描预设]: :_profiles'
        '-config[配置文件]: :_files'
        '-eh[排除主机]'
        '-p[端口列表]: :_ports'
        '-ports[端口列表]: :_ports'
        '-ep[排除端口]'
        '-pa[追加端口]'
        '-hf[主机文件]: :_files'
        '-pf[端口文件]: :_files'
        '-m[扫描模式]: :_scan_modes'
        '-t[并发线程数]:number'
        '-threads[并发线程数]:number'
        '-mt[模块线程数]:number'
        '-module-threads[模块线程数]:number'
        '-time[超时(秒)]:number'
        '-timeout[超时(秒)]:number'
        '-gt[全局超时(秒)]:number'
        '-global-timeout[全局超时(秒)]:number'
        '-np[禁用存活检测]'
        '-no-alive[禁用存活检测]'
        '-ping[使用Ping]'
        '-fingerprint[启用指纹识别]'
        '-local[本地模式]'
        '-retry[最大重试次数]:number'
        '-fast-alive[快速探活模式]'
        '-syn[启用SYN半开扫描]'
        '-udp[启用UDP扫描]'
        '-rate[扫描速率限制]:number'
        '-iface[网络接口绑定]: :_net_interfaces'
        '-user[用户名]'
        '-pwd[密码]'
        '-u[目标URL]'
        '-cookie[Cookie]'
        '-proxy[HTTP代理]'
        '-socks5[SOCKS5代理]'
        '-pocpath[POC路径]: :_files -/'
        '-nopoc[禁用POC]'
        '-no-poc[禁用POC]'
        '-nuclei[启用Nuclei]'
        '-nuclei-path[Nuclei路径]: :_files -/'
        '-nuclei-bin[Nuclei可执行文件]: :_files'
        '-nuclei-templates[Nuclei模板目录]: :_files -/'
        '-no-brute[禁用暴破]'
        '-o[输出文件]: :_files'
        '-f[输出格式]: :_output_formats'
        '-silent[静默模式]'
        '-nocolor[无颜色]'
        '-lang[语言]: :_languages'
        '-db[SQLite数据库路径]: :_files'
        '-report[HTML报告路径]: :_files'
        '-resume[恢复扫描ID]:number'
    )

    _arguments -s -S $options[@]
}

_ports() {
    local -a port_lists
    port_lists=(
        'main:常用端口'
        'web:Web服务端口'
        'db:数据库端口'
        'service:服务端口'
        'all:全端口(1-65535)'
    )
    _describe 'port list' port_lists
}

_profiles() {
    local -a profiles
    profiles=(
        'quick:大批量快速摸底'
        'default:日常内网扫描'
        'deep:重点资产深度排查'
        'full:全端口扫描'
        'stealth:低速低扰动扫描'
        'web:Web资产识别'
    )
    _describe 'profile' profiles
}

_scan_modes() {
    local -a modes
    modes=(
        'all:全部插件'
        'ftp:FTP爆破'
        'ssh:SSH爆破'
        'telnet:Telnet爆破'
        'smb:SMB检测'
        'rdp:RDP爆破'
        'mysql:MySQL爆破'
        'redis:Redis检测'
    )
    _describe 'scan mode' modes
}

_output_formats() {
    local -a formats
    formats=(
        'txt:文本格式'
        'json:JSON格式'
        'csv:CSV格式'
    )
    _describe 'output format' formats
}

_languages() {
    local -a langs
    langs=(
        'zh:中文'
        'en:English'
    )
    _describe 'language' langs
}

_ascan "$@"
`
}

func powershellCompletion() string {
	return `# ASCAN PowerShell 补全脚本
# 用法: . ascan-completion.ps1

Register-ArgumentCompleter -Native -CommandName 'ascan' -ScriptBlock {
    param($wordToComplete, $commandAst, $cursorPosition)

    $commands = @(
        '-h', '-target', '-project', '-profile', '-config', '-eh', '-p', '-ports', '-ep', '-pa', '-hf', '-pf',
        '-m', '-t', '-threads', '-mt', '-module-threads', '-time', '-timeout', '-gt', '-global-timeout', '-top', '-np', '-no-alive', '-ping',
        '-fingerprint', '-local', '-retry', '-fast-alive', '-fast-alive-ports',
        '-adaptive', '-tiered', '-syn', '-udp', '-udp-ports',
        '-adaptive-timeout', '-rate', '-iface', '-no-fingerprint',
        '-user', '-pwd', '-usera', '-pwda', '-userf', '-pwdf',
        '-hashf', '-hash', '-domain', '-sshkey',
        '-u', '-uf', '-cookie', '-wt', '-proxy', '-socks5',
        '-pocpath', '-pocname', '-full', '-dns', '-num', '-nopoc', '-no-poc',
        '-nuclei', '-nuclei-path', '-nuclei-bin', '-nuclei-templates',
        '-rf', '-rs', '-noredis', '-rwp', '-rwc', '-rwf',
        '-nobr', '-no-brute', '-sc', '-o', '-f', '-no', '-silent', '-nocolor',
        '-log', '-pg', '-sp', '-slow', '-lang', '-api', '-secret',
        '-db', '-report', '-resume'
    )

    $completions = @()
    foreach ($cmd in $commands) {
        if ($cmd -like "$wordToComplete*") {
            $completions += [System.Management.Automation.CompletionResult]::new(
                $cmd, $cmd, 'ParameterValue', $cmd)
        }
    }

    return $completions
}
`
}

// printCompletion 打印补全脚本
func printCompletion(shell string) {
	script := generateCompletion(shell)
	fmt.Print(script)
}

// saveCompletion 保存补全脚本到文件
func saveCompletion(shell, outputPath string) error {
	script := generateCompletion(shell)
	return os.WriteFile(outputPath, []byte(script), 0644)
}
