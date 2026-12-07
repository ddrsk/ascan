package Plugins

import (
	"ascan/Common"
	"ascan/internal/vuln"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"time"
)

// EtcdScan 检测 Etcd 未授权访问
func EtcdScan(info *Common.HostInfo) error {
	target := fmt.Sprintf("%s:%v", info.Host, info.Ports)

	client := &http.Client{
		Timeout: time.Duration(Common.Timeout) * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}

	// 尝试访问 Etcd 的 /v2/keys/ 端点
	urls := []string{
		fmt.Sprintf("http://%s/v2/keys/", target),
		fmt.Sprintf("https://%s/v2/keys/", target),
		fmt.Sprintf("http://%s/v3/kv/range", target),
		fmt.Sprintf("https://%s/v3/kv/range", target),
	}

	for _, url := range urls {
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

			banner := fmt.Sprintf("Etcd key-value store accessible (response: %d bytes)", len(body))

			Common.LogSuccess(fmt.Sprintf("Etcd %s %s", target, banner))

			Common.SaveResult(&Common.ScanResult{
				Time:   time.Now(),
				Type:   Common.VULN,
				Target: info.Host,
				Status: "vulnerable",
				Details: map[string]interface{}{
					"port":    info.Ports,
					"service": "etcd",
					"type":    "unauthorized",
					"banner":  banner,
					"detail":  "Etcd 未授权访问，可读取 Kubernetes 密钥和配置",
				},
			})

			return nil
		}
	}

	return fmt.Errorf("Etcd not accessible or requires authentication")
}

func init() {
	vuln.RegisterLegacy("etcd", []int{2379, 2380}, []string{"etcd"}, []string{vuln.TypeService},
		wrap(EtcdScan))
}
