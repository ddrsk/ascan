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

// K8sScan 检测 Kubernetes API Server 暴露
func K8sScan(info *Common.HostInfo) error {
	target := fmt.Sprintf("%s:%v", info.Host, info.Ports)

	client := &http.Client{
		Timeout: time.Duration(Common.Timeout) * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}

	// 尝试访问 /api 和 /version 端点
	for _, path := range []string{"/version", "/api", "/api/v1"} {
		url := fmt.Sprintf("https://%s%s", target, path)

		resp, err := client.Get(url)
		if err != nil {
			// 尝试 HTTP
			url = fmt.Sprintf("http://%s%s", target, path)
			resp, err = client.Get(url)
			if err != nil {
				continue
			}
		}
		defer resp.Body.Close()

		if resp.StatusCode == 200 {
			body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
			if err != nil {
				continue
			}

			// 解析版本信息
			var versionInfo struct {
				Major string `json:"major"`
				Minor string `json:"minor"`
			}

			banner := ""
			if path == "/version" && json.Unmarshal(body, &versionInfo) == nil {
				banner = fmt.Sprintf("Kubernetes %s.%s", versionInfo.Major, versionInfo.Minor)
			} else {
				banner = fmt.Sprintf("Kubernetes API accessible at %s (response: %d bytes)", path, len(body))
			}

			Common.LogSuccess(fmt.Sprintf("Kubernetes API %s %s", target, banner))

			Common.SaveResult(&Common.ScanResult{
				Time:   time.Now(),
				Type:   Common.VULN,
				Target: info.Host,
				Status: "vulnerable",
				Details: map[string]interface{}{
					"port":    info.Ports,
					"service": "kubernetes",
					"type":    "information-disclosure",
					"banner":  banner,
					"detail":  "Kubernetes API Server 暴露，可能导致集群信息泄露",
				},
			})

			return nil
		}
	}

	return fmt.Errorf("Kubernetes API not accessible")
}

func init() {
	vuln.RegisterLegacy("kubernetes", []int{6443}, []string{"kubernetes", "k8s"}, []string{vuln.TypeService},
		wrap(K8sScan))
}
