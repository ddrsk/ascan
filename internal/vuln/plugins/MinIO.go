package Plugins

import (
	"ascan/Common"
	"ascan/internal/vuln"
	"crypto/tls"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// MinIOScan 检测 MinIO 对象存储未授权访问
func MinIOScan(info *Common.HostInfo) error {
	target := fmt.Sprintf("%s:%v", info.Host, info.Ports)

	client := &http.Client{
		Timeout: time.Duration(Common.Timeout) * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}

	for _, scheme := range []string{"http", "https"} {
		// 尝试列出所有 bucket
		url := fmt.Sprintf("%s://%s/minio/health/live", scheme, target)

		resp, err := client.Get(url)
		if err != nil {
			continue
		}
		resp.Body.Close()

		if resp.StatusCode == 200 {
			banner := "MinIO object storage (health check passed)"

			// 尝试列出 bucket
			listUrl := fmt.Sprintf("%s://%s/", scheme, target)
			listResp, err := client.Get(listUrl)
			if err == nil {
				defer listResp.Body.Close()
				if listResp.StatusCode == 200 {
					banner += " [list buckets possible]"
				}
			}

			Common.LogSuccess(fmt.Sprintf("MinIO %s %s %s", scheme, target, banner))

			Common.SaveResult(&Common.ScanResult{
				Time:   time.Now(),
				Type:   Common.VULN,
				Target: info.Host,
				Status: "vulnerable",
				Details: map[string]interface{}{
					"port":    info.Ports,
					"service": "minio",
					"type":    "information-disclosure",
					"banner":  banner,
					"detail":  "MinIO 对象存储暴露，可能存在未授权访问",
				},
			})

			return nil
		}

		// 检查 MinIO Console
		consoleUrl := fmt.Sprintf("%s://%s/", scheme, target)
		consoleResp, err := client.Get(consoleUrl)
		if err == nil {
			consoleResp.Body.Close()
			if consoleResp.StatusCode == 200 {
				ct := consoleResp.Header.Get("Content-Type")
				if strings.Contains(ct, "text/html") {
					banner := "MinIO Console (web UI accessible)"
					Common.LogSuccess(fmt.Sprintf("MinIO Console %s %s %s", scheme, target, banner))

					Common.SaveResult(&Common.ScanResult{
						Time:   time.Now(),
						Type:   Common.VULN,
						Target: info.Host,
						Status: "vulnerable",
						Details: map[string]interface{}{
							"port":    info.Ports,
							"service": "minio",
							"type":    "information-disclosure",
							"banner":  banner,
							"detail":  "MinIO Console 暴露，可能存在弱密码",
						},
					})

					return nil
				}
			}
		}
	}

	return fmt.Errorf("MinIO not accessible")
}

func init() {
	vuln.RegisterLegacy("minio", []int{9000, 9001}, []string{"minio"}, []string{vuln.TypeService},
		wrap(MinIOScan))
}
