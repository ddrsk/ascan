package Plugins

import (
	"ascan/Common"
	"ascan/internal/vuln"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

// HadoopScan 检测 Hadoop YARN ResourceManager 未授权访问
func HadoopScan(info *Common.HostInfo) error {
	target := fmt.Sprintf("%s:%v", info.Host, info.Ports)

	url := fmt.Sprintf("http://%s/ws/v1/cluster/info", target)
	client := &http.Client{
		Timeout: time.Duration(Common.Timeout) * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: skipTLSVerify(),
		},
	}

	resp, err := client.Get(url)
	if err != nil {
		Common.LogDebug(fmt.Sprintf("Hadoop YARN 连接失败 %s: %v", target, err))
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		Common.LogDebug(fmt.Sprintf("Hadoop YARN 响应状态码 %s: %d", target, resp.StatusCode))
		return fmt.Errorf("unexpected status code: %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return err
	}

	// 解析 JSON 响应
	var info_resp struct {
		ClusterInfo struct {
			HadoopVersion   string `json:"hadoopVersion"`
			ResourceManager string `json:"resourceManagerVersion"`
			State           string `json:"state"`
			ID              string `json:"id"`
		} `json:"clusterInfo"`
	}

	if err := json.Unmarshal(body, &info_resp); err != nil {
		Common.LogDebug(fmt.Sprintf("Hadoop YARN JSON 解析失败 %s: %v", target, err))
		return err
	}

	banner := fmt.Sprintf("Hadoop YARN %s state=%s",
		info_resp.ClusterInfo.ResourceManager, info_resp.ClusterInfo.State)

	Common.LogSuccess(fmt.Sprintf("Hadoop YARN %s %s", target, banner))

	// 保存结果 - 标记为高危未授权访问
	Common.SaveResult(&Common.ScanResult{
		Time:   time.Now(),
		Type:   Common.VULN,
		Target: info.Host,
		Status: "vulnerable",
		Details: map[string]interface{}{
			"port":    info.Ports,
			"service": "hadoop-yarn",
			"type":    "unauthorized",
			"banner":  banner,
			"detail":  "YARN ResourceManager 未授权访问，可执行任意命令",
		},
	})

	return nil
}

func init() {
	vuln.RegisterLegacy("hadoop", []int{8088}, []string{"hadoop", "yarn"}, []string{vuln.TypeService},
		wrap(HadoopScan))
}
