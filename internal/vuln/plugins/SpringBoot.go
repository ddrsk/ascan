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

// SpringBootActuator 端点列表
var springBootEndpoints = []string{
	"/actuator",
	"/actuator/env",
	"/actuator/health",
	"/actuator/info",
	"/env",
	"/health",
	"/info",
	"/mappings",
	"/beans",
	"/configprops",
	"/trace",
	"/heapdump",
	"/dump",
	"/jolokia",
}

// SpringBootScan 检测 Spring Boot Actuator 信息泄露
func SpringBootScan(info *Common.HostInfo) error {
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

	var foundEndpoints []string

	for _, endpoint := range springBootEndpoints {
		// 检查 HTTP 和 HTTPS
		for _, scheme := range []string{"http", "https"} {
			url := fmt.Sprintf("%s://%s%s", scheme, target, endpoint)

			resp, err := client.Get(url)
			if err != nil {
				continue
			}
			resp.Body.Close()

			if resp.StatusCode == 200 {
				foundEndpoints = append(foundEndpoints, fmt.Sprintf("%s%s", scheme, endpoint))
				break
			}
		}
	}

	if len(foundEndpoints) == 0 {
		return fmt.Errorf("no Spring Boot Actuator endpoints found")
	}

	banner := fmt.Sprintf("Spring Boot Actuator endpoints: %s", strings.Join(foundEndpoints, ", "))

	Common.LogSuccess(fmt.Sprintf("Spring Boot %s %s", target, banner))

	Common.SaveResult(&Common.ScanResult{
		Time:   time.Now(),
		Type:   Common.VULN,
		Target: info.Host,
		Status: "vulnerable",
		Details: map[string]interface{}{
			"port":      info.Ports,
			"service":   "spring-boot",
			"type":      "information-disclosure",
			"banner":    banner,
			"detail":    "Spring Boot Actuator 端点暴露，可能导致信息泄露或 RCE",
			"endpoints": foundEndpoints,
		},
	})

	return nil
}

func init() {
	vuln.RegisterLegacy("springboot", []int{8080, 8443}, []string{"spring", "http"}, []string{vuln.TypeService},
		wrap(SpringBootScan))
}
