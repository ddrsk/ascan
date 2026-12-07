package portscan

import (
	"sort"
	"strconv"
	"strings"
)

// P14-L2: 高价值端口优先 + 端口喷洒调度。
//
// 参考fscan/core/socket_iterator.go 的 highPriorityPorts：
// 数字越小优先级越高，用户最关心的服务能快速出结果；
// 结合 P14-L1 的端口喷洒（taskIterator 按传入 ports 顺序逐端口喷洒），
// 排序后的端口列表即任务执行顺序。

// defaultHighValuePorts 高价值端口优先级表（数字越小越优先）。
// 在 fscan 基础上补充内网高频服务：1433 MSSQL、5985 WinRM、11211 Memcached、
// 9200 Elasticsearch、27017 MongoDB 等。
var defaultHighValuePorts = map[int]int{
	80:    1,  // HTTP
	443:   2,  // HTTPS
	22:    3,  // SSH
	3389:  4,  // RDP
	445:   5,  // SMB
	3306:  6,  // MySQL
	1433:  7,  // MSSQL
	6379:  8,  // Redis
	21:    9,  // FTP
	23:    10, // Telnet
	8080:  11, // HTTP-Alt
	8443:  12, // HTTPS-Alt
	5432:  13, // PostgreSQL
	27017: 14, // MongoDB
	1521:  15, // Oracle
	5900:  16, // VNC
	25:    17, // SMTP
	110:   18, // POP3
	143:   19, // IMAP
	53:    20, // DNS
	135:   21, // RPC
	5985:  22, // WinRM
	8000:  23, // 常见 HTTP-Alt
	7001:  24, // WebLogic
	9090:  25, // 常见管理台
	11211: 26, // Memcached
	9200:  27, // Elasticsearch
	161:   28, // SNMP
	1883:  29, // MQTT
	5672:  30, // AMQP
}

// nonTablePriority 非表端口的统一优先级：
// 排在所有表端口之后，并在同优先级内保持输入顺序（稳定排序）。
// 这样 Top100/Top1000 等人工整理的频次有序列表，其非表端口不会被破坏频次顺序。
const nonTablePriority = 1 << 30

// customPriorityOffset 自定义优先级键偏移：自定义表端口排序键 = rank - customPriorityOffset，
// 保证自定义条目整体排在默认表（键 >= 1）之前，且内部保持用户给定顺序
// （rank 1 -> 键最小最先，rank 2 次之）。
const customPriorityOffset = 1 << 29

// sortPortsByPriority 按优先级排序端口：
//  1. 自定义优先级表（用户配置，最高优先）；
//  2. 默认高价值端口表；
//  3. 其余端口保持输入顺序（稳定）。
//
// 稳定语义：排序键为 (优先级, 输入位置)，返回新切片，不修改输入。
// 端口在多个表中出现时，自定义表优先。
func sortPortsByPriority(ports []int, customPriority map[int]int) []int {
	if len(ports) <= 1 {
		return ports
	}
	order := newInputOrder(ports)
	sorted := make([]int, len(ports))
	copy(sorted, ports)
	sort.SliceStable(sorted, func(i, j int) bool {
		pi := portRank(sorted[i], order, customPriority)
		pj := portRank(sorted[j], order, customPriority)
		if pi.priority != pj.priority {
			return pi.priority < pj.priority
		}
		return pi.index < pj.index
	})
	return sorted
}

type portRankKey struct {
	priority int
	index    int
}

// portRank 计算端口排序键：
// 自定义表（rank - customPriorityOffset，整体排在默认表之前）> 默认表 > 输入顺序；
// 同优先级内按输入位置稳定排序。
func portRank(port int, order inputOrder, customPriority map[int]int) portRankKey {
	if customPriority != nil {
		if p, ok := customPriority[port]; ok {
			return portRankKey{priority: p - customPriorityOffset, index: order.indexOf(port)}
		}
	}
	if p, ok := defaultHighValuePorts[port]; ok {
		return portRankKey{priority: p, index: order.indexOf(port)}
	}
	return portRankKey{priority: nonTablePriority, index: order.indexOf(port)}
}

// buildPriorityTable 将用户配置的有序端口列表转换为优先级表
// （列表顺序即优先级顺序，第 1 个端口优先级最高）。
// 重复端口取首次出现位置。
func buildPriorityTable(orderedPorts []int) map[int]int {
	if len(orderedPorts) == 0 {
		return nil
	}
	table := make(map[int]int, len(orderedPorts))
	for i, p := range orderedPorts {
		if _, dup := table[p]; !dup {
			table[p] = i + 1
		}
	}
	return table
}

// parseCustomPriority 解析用户配置的有序高价值端口列表（逗号分隔）。
// 非法项（非数字、越界）跳过；全部非法时返回 nil（走默认表）。
func parseCustomPriority(raw string) map[int]int {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	var ports []int
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		p, err := strconv.Atoi(part)
		if err != nil || p < 1 || p > 65535 {
			continue
		}
		ports = append(ports, p)
	}
	return buildPriorityTable(ports)
}

// inputOrder 在排序前记录每个端口的原始位置，保证稳定语义可测。
type inputOrder struct {
	indexes map[int]int
}

func newInputOrder(ports []int) inputOrder {
	m := make(map[int]int, len(ports))
	for i, p := range ports {
		if _, dup := m[p]; !dup {
			m[p] = i
		}
	}
	return inputOrder{indexes: m}
}

func (o inputOrder) indexOf(port int) int {
	if idx, ok := o.indexes[port]; ok {
		return idx
	}
	return 0
}
