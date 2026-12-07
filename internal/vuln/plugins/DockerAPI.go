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

// DockerAPIScan 检测 Docker Remote API 未授权访问
func DockerAPIScan(info *Common.HostInfo) error {
	target := fmt.Sprintf("%s:%v", info.Host, info.Ports)

	// 尝试 HTTP 和 HTTPS
	for _, scheme := range []string{"http", "https"} {
		url := fmt.Sprintf("%s://%s/version", scheme, target)
		client := &http.Client{
			Timeout: time.Duration(Common.Timeout) * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			},
		}

		resp, err := client.Get(url)
		if err != nil {
			Common.LogDebug(fmt.Sprintf("Docker API %s 连接失败 %s: %v", scheme, target, err))
			continue
		}
		defer resp.Body.Close()

		if resp.StatusCode != 200 {
			continue
		}

		body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
		if err != nil {
			continue
		}

		var versionInfo struct {
			Version       string `json:"Version"`
			APIVersion    string `json:"ApiVersion"`
			GitCommit     string `json:"GitCommit"`
			GoVersion     string `json:"GoVersion"`
			OS            string `json:"Os"`
			Arch          string `json:"Arch"`
			KernelVersion string `json:"KernelVersion"`
		}

		if err := json.Unmarshal(body, &versionInfo); err != nil {
			continue
		}

		banner := fmt.Sprintf("Docker %s (API %s) %s/%s",
			versionInfo.Version, versionInfo.APIVersion, versionInfo.OS, versionInfo.Arch)

		Common.LogSuccess(fmt.Sprintf("Docker API %s %s %s", scheme, target, banner))

		Common.SaveResult(&Common.ScanResult{
			Time:   time.Now(),
			Type:   Common.VULN,
			Target: info.Host,
			Status: "vulnerable",
			Details: map[string]interface{}{
				"port":    info.Ports,
				"service": "docker-api",
				"type":    "unauthorized",
				"banner":  banner,
				"detail":  "Docker Remote API 未授权访问，可控制容器和主机",
			},
		})

		return nil
	}

	return fmt.Errorf("Docker API not accessible")
}

func init() {
	vuln.RegisterLegacy("docker", []int{2375, 2376}, []string{"docker"}, []string{vuln.TypeService},
		wrap(DockerAPIScan))
}
