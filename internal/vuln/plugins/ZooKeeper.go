package Plugins

import (
	"ascan/Common"
	"ascan/internal/vuln"
	"fmt"
	"net"
	"strings"
	"time"
)

// ZookeeperScan 检测 ZooKeeper 服务
func ZookeeperScan(info *Common.HostInfo) error {
	target := fmt.Sprintf("%s:%v", info.Host, info.Ports)

	conn, err := net.DialTimeout("tcp", target, time.Duration(Common.Timeout)*time.Second)
	if err != nil {
		Common.LogDebug(fmt.Sprintf("ZooKeeper 连接失败 %s: %v", target, err))
		return err
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(time.Duration(Common.Timeout) * time.Second))

	// 发送 ruok 命令（ZooKeeper 四字命令）
	if _, err := conn.Write([]byte("ruok")); err != nil {
		Common.LogDebug(fmt.Sprintf("ZooKeeper 发送 ruok 失败 %s: %v", target, err))
		return err
	}

	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil || n == 0 {
		Common.LogDebug(fmt.Sprintf("ZooKeeper 读取响应失败 %s: %v", target, err))
		return fmt.Errorf("ZooKeeper read failed: %v", err)
	}

	banner, ok := parseZooKeeperResponse(buf[:n])
	if !ok {
		Common.LogDebug(fmt.Sprintf("ZooKeeper 响应解析失败 %s", target))
		return fmt.Errorf("ZooKeeper response parse failed")
	}

	Common.LogSuccess(fmt.Sprintf("ZooKeeper 服务 %s %s", target, banner))

	Common.SaveResult(&Common.ScanResult{
		Time:   time.Now(),
		Type:   Common.SERVICE,
		Target: info.Host,
		Status: "zookeeper",
		Details: map[string]interface{}{
			"port":    info.Ports,
			"service": "zookeeper",
			"banner":  banner,
		},
	})

	return nil
}

// parseZooKeeperResponse 解析 ZooKeeper 响应
func parseZooKeeperResponse(data []byte) (string, bool) {
	resp := strings.TrimSpace(string(data))

	// 标准 ruok 响应
	if resp == "imok" {
		return "ZooKeeper ruok=imok", true
	}

	// 检查其他 ZooKeeper 特征
	lower := strings.ToLower(resp)
	if strings.Contains(lower, "zookeeper") ||
		strings.Contains(lower, "zk_version") ||
		strings.Contains(lower, "mode:") ||
		strings.Contains(lower, "not in the whitelist") ||
		strings.Contains(lower, "zk_server_state") {
		// 截断过长的响应
		if len(resp) > 200 {
			resp = resp[:200] + "..."
		}
		return resp, true
	}

	return "", false
}

func init() {
	vuln.RegisterLegacy("zookeeper", []int{2181}, []string{"zookeeper"}, []string{vuln.TypeService},
		wrap(ZookeeperScan))
}
