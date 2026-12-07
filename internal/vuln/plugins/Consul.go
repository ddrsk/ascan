package Plugins

import (
	"ascan/Common"
	"ascan/internal/vuln"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

// ConsulScan 检测 HashiCorp Consul 未授权访问
func ConsulScan(info *Common.HostInfo) error {
	target := fmt.Sprintf("%s:%v", info.Host, info.Ports)

	client := &http.Client{
		Timeout: time.Duration(Common.Timeout) * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}

	// 尝试访问 Consul 的 /v1/agent/self 端点
	for _, scheme := range []string{"http", "https"} {
		url := fmt.Sprintf("%s://%s/v1/agent/self", scheme, target)

		resp, err := client.Get(url)
		if err != nil {
			continue
		}
		defer resp.Body.Close()

		if resp.StatusCode == 200 {
			body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
			if err != nil {
				continue
			}

			var agentInfo struct {
				Config struct {
					Datacenter string `json:"Datacenter"`
					NodeName   string `json:"NodeName"`
					Server     bool   `json:"Server"`
				} `json:"Config"`
			}

			banner := ""
			if json.Unmarshal(body, &agentInfo) == nil {
				banner = fmt.Sprintf("Consul DC=%s Node=%s Server=%v",
					agentInfo.Config.Datacenter, agentInfo.Config.NodeName, agentInfo.Config.Server)
			} else {
				banner = fmt.Sprintf("Consul agent accessible (response: %d bytes)", len(body))
			}

			Common.LogSuccess(fmt.Sprintf("Consul %s %s %s", scheme, target, banner))

			Common.SaveResult(&Common.ScanResult{
				Time:   time.Now(),
				Type:   Common.VULN,
				Target: info.Host,
				Status: "vulnerable",
				Details: map[string]interface{}{
					"port":    info.Ports,
					"service": "consul",
					"type":    "unauthorized",
					"banner":  banner,
					"detail":  "Consul Agent 未授权访问，可读取服务配置和 KV 存储",
				},
			})

			return nil
		}
	}

	return fmt.Errorf("Consul not accessible")
}

func init() {
	vuln.RegisterLegacy("consul", []int{8500, 8501}, []string{"consul"}, []string{vuln.TypeService},
		wrap(ConsulScan))
}
