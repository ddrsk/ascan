package report

import (
	"ascan/internal/aggregator"
	"fmt"
	"html/template"
	"os"
	"strings"
	"time"
)

// GenerateHTML 生成HTML扫描报告
func GenerateHTML(report *aggregator.Report, outputPath string) error {
	f, err := os.Create(outputPath)
	if err != nil {
		return fmt.Errorf("create report file: %w", err)
	}
	defer f.Close()

	tmpl, err := template.New("report").Funcs(template.FuncMap{
		"upper":     strings.ToUpper,
		"formatNum": func(f float64) string { return fmt.Sprintf("%.1f", f) },
		"formatTime": func(t time.Time) string {
			if t.IsZero() {
				return "-"
			}
			return t.Format("2006-01-02 15:04:05")
		},
		"formatDuration": func(d time.Duration) string {
			if d <= 0 {
				return "-"
			}
			d = d.Round(time.Second)
			if d < time.Minute {
				return d.String()
			}
			h := int(d.Hours())
			m := int(d.Minutes()) % 60
			s := int(d.Seconds()) % 60
			if h > 0 {
				return fmt.Sprintf("%dh%dm%ds", h, m, s)
			}
			return fmt.Sprintf("%dm%ds", m, s)
		},
		"riskColor": func(level string) string {
			switch level {
			case "critical":
				return "#dc3545"
			case "high":
				return "#fd7e14"
			case "medium":
				return "#ffc107"
			case "low":
				return "#28a745"
			default:
				return "#6c757d"
			}
		},
		"sevColor": func(sev float64) string {
			switch {
			case sev >= 9.0:
				return "#dc3545"
			case sev >= 7.0:
				return "#fd7e14"
			case sev >= 4.0:
				return "#ffc107"
			default:
				return "#28a745"
			}
		},
		"join": func(s []int, sep string) string {
			parts := make([]string, len(s))
			for i, v := range s {
				parts[i] = fmt.Sprintf("%d", v)
			}
			return strings.Join(parts, sep)
		},
		"joinText": strings.Join,
	}).Parse(htmlTemplate)
	if err != nil {
		return fmt.Errorf("parse template: %w", err)
	}

	return tmpl.Execute(f, report)
}

const htmlTemplate = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>ASCAN 扫描报告</title>
<style>
* { margin: 0; padding: 0; box-sizing: border-box; }
body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #f5f5f5; color: #333; line-height: 1.6; }
.container { max-width: 1200px; margin: 0 auto; padding: 20px; }
.header { background: linear-gradient(135deg, #1a1a2e 0%, #16213e 100%); color: #fff; padding: 40px; border-radius: 12px; margin-bottom: 20px; }
.header h1 { font-size: 28px; margin-bottom: 10px; }
.header .meta { opacity: 0.8; font-size: 14px; }
.stats { display: grid; grid-template-columns: repeat(4, 1fr); gap: 15px; margin-bottom: 20px; }
.stat-card { background: #fff; padding: 20px; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); text-align: center; }
.stat-card .number { font-size: 36px; font-weight: 700; }
.stat-card .label { font-size: 13px; color: #666; margin-top: 5px; }
.risk-bar { display: flex; gap: 10px; margin-bottom: 20px; padding: 15px; background: #fff; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }
.risk-item { flex: 1; text-align: center; padding: 10px; border-radius: 6px; color: #fff; font-weight: 600; }
.section { background: #fff; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); margin-bottom: 20px; overflow: hidden; }
.section-title { padding: 15px 20px; font-size: 16px; font-weight: 600; border-bottom: 1px solid #eee; background: #fafafa; }
table { width: 100%; border-collapse: collapse; }
th { background: #f8f9fa; padding: 12px 15px; text-align: left; font-size: 13px; color: #666; border-bottom: 2px solid #dee2e6; }
td { padding: 10px 15px; border-bottom: 1px solid #eee; font-size: 14px; }
tr:hover { background: #f8f9fa; }
.badge { display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 12px; font-weight: 600; color: #fff; }
.vuln-list { padding: 5px 0; }
.vuln-item { padding: 4px 0; font-size: 13px; color: #555; }
.muted { color: #777; font-size: 12px; }
.vuln-sev { display: inline-block; width: 35px; text-align: center; border-radius: 3px; color: #fff; font-size: 11px; font-weight: 600; margin-right: 5px; }
.footer { text-align: center; padding: 20px; color: #999; font-size: 12px; }
</style>
</head>
<body>
<div class="container">
  <div class="header">
    <h1>ASCAN 安全扫描报告</h1>
	{{if .Incomplete}}<p role="alert">检测状态: 部分检查未完成，不代表无漏洞/弱口令；请查看扫描日志。</p>{{end}}
    <div class="meta">
      <span>扫描开始: {{formatTime .ScanTime}}</span>
      <span>扫描结束: {{formatTime .EndTime}}</span>
      <span>用时: {{formatDuration .Duration}}</span>
    </div>
  </div>

  <div class="stats">
    <div class="stat-card">
      <div class="number">{{.TotalHosts}}</div>
      <div class="label">发现主机</div>
    </div>
    <div class="stat-card">
      <div class="number">{{.TotalPorts}}</div>
      <div class="label">开放端口</div>
    </div>
    <div class="stat-card">
      <div class="number">{{.TotalVulns}}</div>
      <div class="label">发现漏洞</div>
    </div>
    <div class="stat-card">
      <div class="number">{{.TotalServices}}</div>
      <div class="label">识别服务</div>
    </div>
  </div>

  <div class="risk-bar">
    <div class="risk-item" style="background: #dc3545;">严重 {{index .RiskDistrib "critical"}}</div>
    <div class="risk-item" style="background: #fd7e14;">高危 {{index .RiskDistrib "high"}}</div>
    <div class="risk-item" style="background: #ffc107; color:#333;">中危 {{index .RiskDistrib "medium"}}</div>
    <div class="risk-item" style="background: #28a745;">低危 {{index .RiskDistrib "low"}}</div>
  </div>

  <div class="section">
    <div class="section-title">主机风险排行</div>
    <table>
      <thead>
        <tr>
          <th>风险等级</th>
          <th>主机</th>
          <th>评分</th>
          <th>端口</th>
          <th>服务识别</th>
          <th>漏洞</th>
          <th>详情</th>
        </tr>
      </thead>
      <tbody>
        {{range .Hosts}}
        <tr>
          <td><span class="badge" style="background: {{riskColor .RiskLevel}}">{{upper .RiskLevel}}</span></td>
          <td><strong>{{.Host}}</strong></td>
          <td>{{formatNum .RiskScore}}</td>
          <td>{{len .Ports}}</td>
          <td>
            <div class="vuln-list">
              {{range .ServiceDetails}}
              <div class="vuln-item">
                {{.Port}}/{{.Service}} {{if .Status}}[{{.Status}}]{{end}} {{.Title}} {{.Server}}
                {{if .Fingerprints}}<div class="muted">fp: {{joinText .Fingerprints ", "}}</div>{{end}}
                {{if .FingerprintCategories}}<div class="muted">cat: {{.FingerprintCategories}}</div>{{end}}
                {{if .FingerprintHits}}<div class="muted">hit: {{joinText .FingerprintHits ", "}}</div>{{end}}
              </div>
              {{end}}
            </div>
          </td>
          <td>{{len .Vulns}}</td>
          <td>
            <div class="vuln-list">
              {{range .Vulns}}
              <div class="vuln-item">
                <span class="vuln-sev" style="background: {{sevColor .Severity}}">{{formatNum .Severity}}</span>
                {{.Service}}:{{.Port}} {{.Type}} {{.Detail}}
              </div>
              {{end}}
            </div>
          </td>
        </tr>
        {{end}}
      </tbody>
    </table>
  </div>

  {{if .HighRiskPorts}}
  <div class="section">
    <div class="section-title">高危端口 / 需关注的服务暴露</div>
    <p class="muted">按常见服务端口归类，实际产品以服务识别结果为准；端口开放不等同于已确认漏洞。</p>
    <table>
      <thead><tr><th>主机</th><th>端口</th><th>服务</th><th>暴露风险</th><th>关注事项</th></tr></thead>
      <tbody>
        {{range .HighRiskPorts}}
        <tr><td>{{.Host}}</td><td>{{.Port}}</td><td>{{.Service}}</td><td>{{.Level}}</td><td>{{.Remark}}</td></tr>
        {{end}}
      </tbody>
    </table>
  </div>
  {{end}}

  <div class="footer">
    <p>ASCAN 安全扫描报告 - 由 ASCAN 自动生成 - {{formatTime .ScanTime}}</p>
    <p>仅限授权安全测试使用</p>
  </div>
</div>
</body>
</html>`
