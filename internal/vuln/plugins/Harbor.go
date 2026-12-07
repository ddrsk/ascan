package Plugins

import (
	"ascan/Common"
	"ascan/internal/vuln"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// HarborScan 检测 Harbor 容器镜像仓库暴露
func HarborScan(info *Common.HostInfo) error {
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
		// 检查 Harbor API
		url := fmt.Sprintf("%s://%s/api/v2.0/systeminfo", scheme, target)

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

			var sysInfo struct {
				WithNotary   bool   `json:"with_notary"`
				WithTrivy    bool   `json:"with_trivy"`
				HarborVersion string `json:"harbor_version"`
			}

			banner := ""
			if json.Unmarshal(body, &sysInfo) == nil {
				banner = fmt.Sprintf("Harbor %s (Notary=%v Trivy=%v)",
					sysInfo.HarborVersion, sysInfo.WithNotary, sysInfo.WithTrivy)
			} else {
				banner = fmt.Sprintf("Harbor API accessible (response: %d bytes)", len(body))
			}

			Common.LogSuccess(fmt.Sprintf("Harbor %s %s %s", scheme, target, banner))

			Common.SaveResult(&Common.ScanResult{
				Time:   time.Now(),
				Type:   Common.VULN,
				Target: info.Host,
				Status: "vulnerable",
				Details: map[string]interface{}{
					"port":    info.Ports,
					"service": "harbor",
					"type":    "information-disclosure",
					"banner":  banner,
					"detail":  "Harbor 容器镜像仓库暴露，可枚举项目和镜像",
				},
			})

			return nil
		}

		// 检查 Harbor Web UI
		webUrl := fmt.Sprintf("%s://%s/", scheme, target)
		webResp, err := client.Get(webUrl)
		if err == nil {
			webResp.Body.Close()
			if webResp.StatusCode == 200 || webResp.StatusCode == 302 {
				ct := webResp.Header.Get("Content-Type")
				location := webResp.Header.Get("Location")

				if strings.Contains(ct, "text/html") || strings.Contains(location, "/c/login") {
					banner := "Harbor web interface accessible"
					Common.LogSuccess(fmt.Sprintf("Harbor %s %s %s", scheme, target, banner))

					Common.SaveResult(&Common.ScanResult{
						Time:   time.Now(),
						Type:   Common.VULN,
						Target: info.Host,
						Status: "vulnerable",
						Details: map[string]interface{}{
							"port":    info.Ports,
							"service": "harbor",
							"type":    "information-disclosure",
							"banner":  banner,
							"detail":  "Harbor Web 界面暴露，可能存在弱密码",
						},
					})

					return nil
				}
			}
		}
	}

	return fmt.Errorf("Harbor not accessible")
}

func init() {
	vuln.RegisterLegacy("harbor", []int{80, 443, 8080}, []string{"harbor"}, []string{vuln.TypeService},
		wrap(HarborScan))
}
