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

// CouchDBScan 检测 CouchDB 未授权访问
func CouchDBScan(info *Common.HostInfo) error {
	target := fmt.Sprintf("%s:%v", info.Host, info.Ports)

	client := &http.Client{
		Timeout: time.Duration(Common.Timeout) * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}

	for _, scheme := range []string{"http", "https"} {
		// 尝试访问 / 获得版本信息
		url := fmt.Sprintf("%s://%s/", scheme, target)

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

			var couchInfo struct {
				CouchDB string `json:"couchdb"`
				Version string `json:"version"`
			}

			banner := ""
			if json.Unmarshal(body, &couchInfo) == nil && couchInfo.CouchDB == "Welcome" {
				banner = fmt.Sprintf("CouchDB %s", couchInfo.Version)
			} else {
				continue
			}

			// 尝试列出数据库
			dbUrl := fmt.Sprintf("%s://%s/_all_dbs", scheme, target)
			dbResp, err := client.Get(dbUrl)
			if err == nil && dbResp.StatusCode == 200 {
				dbBody, _ := io.ReadAll(io.LimitReader(dbResp.Body, 4096))
				dbResp.Body.Close()

				var dbs []string
				if json.Unmarshal(dbBody, &dbs) == nil {
					banner += fmt.Sprintf (", databases: %d", len(dbs))
				}
			}

			Common.LogSuccess(fmt.Sprintf("CouchDB %s %s %s", scheme, target, banner))

			Common.SaveResult(&Common.ScanResult{
				Time:   time.Now(),
				Type:   Common.VULN,
				Target: info.Host,
				Status: "vulnerable",
				Details: map[string]interface{}{
					"port":    info.Ports,
					"service": "couchdb",
					"type":    "unauthorized",
					"banner":  banner,
					"detail":  "CouchDB 未授权访问，可读取和修改数据库",
				},
			})

			return nil
		}
	}

	return fmt.Errorf("CouchDB not accessible")
}

func init() {
	vuln.RegisterLegacy("couchdb", []int{5984, 6984}, []string{"couchdb"}, []string{vuln.TypeService},
		wrap(CouchDBScan))
}
