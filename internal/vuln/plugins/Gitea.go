package Plugins

import (
	"ascan/Common"
	"ascan/internal/vuln"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// GiteaScan 检测 Gogs/Gitea 代码仓库未授权访问
func GiteaScan(info *Common.HostInfo) error {
	target := fmt.Sprintf("%s:%v", info.Host, info.Ports)

	client := &http.Client{
		Timeout: time.Duration(Common.Timeout) * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	for _, scheme := range []string{"http", "https"} {
		// 检查 Gitea/Gogs API
		apiPaths := []string{"/api/v1/repos/search", "/api/v1/version", "/api/v1/settings/api"}
		for _, path := range apiPaths {
			url := fmt.Sprintf("%s://%s%s", scheme, target, path)

			resp, err := client.Get(url)
			if err != nil {
				continue
			}
			resp.Body.Close()

			if resp.StatusCode == 200 {
				body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))

				banner := fmt.Sprintf("Gitea/Gitea API accessible at %s", path)

				// 尝试获取版本
				if strings.Contains(string(body), "version") {
					banner = fmt.Sprintf("Gitea/Gogs accessible (response: %d bytes)", len(body))
				}

				Common.LogSuccess(fmt.Sprintf("Gitea %s %s %s", scheme, target, banner))

				Common.SaveResult(&Common.ScanResult{
					Time:   time.Now(),
					Type:   Common.VULN,
					Target: info.Host,
					Status: "vulnerable",
					Details: map[string]interface{}{
						"port":    info.Ports,
						"service": "gitea",
						"type":    "information-disclosure",
						"banner":  banner,
						"detail":  "Gitea/Gogs 代码仓库 API 暴露，可枚举仓库和用户",
					},
				})

				return nil
			}
		}

		// 检查首页
		url := fmt.Sprintf("%s://%s/", scheme, target)
		resp, err := client.Get(url)
		if err == nil {
			defer resp.Body.Close()
			if resp.StatusCode == 200 {
				body, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
				bodyStr := string(body)

				if strings.Contains(bodyStr, "Gitea") || strings.Contains(bodyStr, "Gogs") {
					banner := "Gitea/Gogs web interface accessible"
					Common.LogSuccess(fmt.Sprintf("Gitea %s %s %s", scheme, target, banner))

					Common.SaveResult(&Common.ScanResult{
						Time:   time.Now(),
						Type:   Common.VULN,
						Target: info.Host,
						Status: "vulnerable",
						Details: map[string]interface{}{
							"port":    info.Ports,
							"service": "gitea",
							"type":    "information-disclosure",
							"banner":  banner,
							"detail":  "Gitea/Gogs Web 界面暴露，可能存在弱密码",
						},
					})

					return nil
				}
			}
		}
	}

	return fmt.Errorf("Gitea/Gogs not accessible")
}

func init() {
	vuln.RegisterLegacy("gitea", []int{3000}, []string{"gitea", "gogs"}, []string{vuln.TypeService},
		wrap(GiteaScan))
}
