package fingerprint

import "strings"

// =============================================================================
// Web 指纹规则模型（P7）
//
// 支持两种规则来源：
//   1. 内置规则（builtin）：硬编码的 CMS/中间件/WAF/CDN 常见指纹，轻量可靠。
//   2. FingerprintHub 规则文件（fingerprinthub）：JSON 数组格式，可通过
//      -fp-rules 或配置 web.fingerprint_rules 指定本地文件，也内嵌了一份
//      v4 全量规则（见 engine.go 的 go:embed）。
//
// 规则不可用或解析失败时降级为内置规则，不影响扫描完成。
// =============================================================================

// MatcherType 匹配器类型
type MatcherType string

const (
	MatcherWord    MatcherType = "word"    // 关键词包含匹配
	MatcherRegex   MatcherType = "regex"   // 正则匹配
	MatcherFavicon MatcherType = "favicon" // favicon hash 匹配（mmh3 或 MD5）
)

// Matcher 单条匹配器（FingerprintHub/nuclei 风格）
type Matcher struct {
	Type            MatcherType `json:"type" yaml:"type"`
	Words           []string    `json:"words,omitempty" yaml:"words,omitempty"`
	Regex           []string    `json:"regex,omitempty" yaml:"regex,omitempty"`
	Hash            []string    `json:"hash,omitempty" yaml:"hash,omitempty"` // favicon hash
	Part            string      `json:"part,omitempty" yaml:"part,omitempty"` // body(默认) / header
	CaseInsensitive bool        `json:"case-insensitive,omitempty" yaml:"case-insensitive,omitempty"`
	Condition       string      `json:"condition,omitempty" yaml:"condition,omitempty"` // and / or(默认)
}

// HTTPRule FingerprintHub 单条 HTTP 规则
type HTTPRule struct {
	Method   string    `json:"method" yaml:"method"`
	Path     []string  `json:"path,omitempty" yaml:"path,omitempty"`
	Matchers []Matcher `json:"matchers" yaml:"matchers"`
}

// HubFingerprint FingerprintHub JSON 数组中的单条指纹
type HubFingerprint struct {
	ID   string `json:"id" yaml:"id"`
	Info struct {
		Name     string                 `json:"name" yaml:"name"`
		Author   string                 `json:"author" yaml:"author"`
		Tags     string                 `json:"tags" yaml:"tags"`
		Severity string                 `json:"severity" yaml:"severity"`
		Metadata map[string]interface{} `json:"metadata" yaml:"metadata"`
	} `json:"info" yaml:"info"`
	HTTP []HTTPRule `json:"http" yaml:"http"`
}

// Name 返回指纹展示名（优先 info.name，退化为 id）
func (h *HubFingerprint) Name() string {
	if h == nil {
		return ""
	}
	if strings.TrimSpace(h.Info.Name) != "" {
		return h.Info.Name
	}
	return h.ID
}

// Verified 返回规则是否经过验证（metadata.verified）
func (h *HubFingerprint) Verified() bool {
	if h == nil || h.Info.Metadata == nil {
		return false
	}
	if v, ok := h.Info.Metadata["verified"].(bool); ok {
		return v
	}
	return false
}

// =============================================================================
// 内置规则：轻量、无需外部文件即可工作的基础指纹库
// =============================================================================

// BuiltinRule 内置指纹规则
type BuiltinRule struct {
	Name        string      // 指纹名称
	Type        MatcherType // word / regex / favicon
	Part        string      // body(默认) / header
	Rule        string      // word: 关键词；regex: 正则；favicon: hash
	Insensitive bool        // 大小写不敏感
}

// BuiltinRules 内置指纹规则集（CMS / 中间件 / WAF / CDN / 常见 OA）
var BuiltinRules = []BuiltinRule{
	// ---- 中间件 / Web 服务器 ----
	{Name: "nginx", Type: MatcherWord, Part: "header", Rule: "server: nginx", Insensitive: true},
	{Name: "Apache", Type: MatcherWord, Part: "header", Rule: "server: apache", Insensitive: true},
	{Name: "Microsoft IIS", Type: MatcherWord, Part: "header", Rule: "server: microsoft-iis", Insensitive: true},
	{Name: "Microsoft IIS", Type: MatcherWord, Part: "header", Rule: "server: iis", Insensitive: true},
	{Name: "Tomcat", Type: MatcherWord, Rule: "apache-coyote", Insensitive: true},
	{Name: "Tomcat", Type: MatcherWord, Rule: "tomcat", Insensitive: true},
	{Name: "WebLogic", Type: MatcherWord, Rule: "weblogic", Insensitive: true},
	{Name: "WebLogic", Type: MatcherWord, Part: "header", Rule: "weblogic", Insensitive: true},
	{Name: "Jetty", Type: MatcherWord, Part: "header", Rule: "server: jetty", Insensitive: true},
	{Name: "JBoss", Type: MatcherWord, Rule: "jboss", Insensitive: true},
	{Name: "OpenResty", Type: MatcherWord, Part: "header", Rule: "server: openresty", Insensitive: true},
	{Name: "Tengine", Type: MatcherWord, Part: "header", Rule: "server: tengine", Insensitive: true},
	{Name: "Caddy", Type: MatcherWord, Part: "header", Rule: "server: caddy", Insensitive: true},
	{Name: "Spring Boot", Type: MatcherWord, Rule: "whitelabel error page", Insensitive: true},
	{Name: "Spring Boot", Type: MatcherWord, Rule: "spring boot", Insensitive: true},
	{Name: "ThinkPHP", Type: MatcherWord, Part: "header", Rule: "thinkphp", Insensitive: true},
	{Name: "Laravel", Type: MatcherWord, Part: "header", Rule: "laravel_session", Insensitive: true},
	{Name: "Shiro", Type: MatcherWord, Part: "header", Rule: "rememberme=", Insensitive: true},
	{Name: "Shiro", Type: MatcherWord, Part: "header", Rule: "=deleteme", Insensitive: true},
	{Name: "Drupal", Type: MatcherWord, Part: "header", Rule: "x-drupal-cache", Insensitive: true},

	// ---- CMS ----
	{Name: "WordPress", Type: MatcherWord, Rule: "wp-content", Insensitive: true},
	{Name: "WordPress", Type: MatcherWord, Rule: "wordpress", Insensitive: true},
	{Name: "Discuz", Type: MatcherWord, Rule: "content=\"discuz!", Insensitive: true},
	{Name: "DedeCMS", Type: MatcherWord, Rule: "dedecms", Insensitive: true},
	{Name: "PHPMyAdmin", Type: MatcherWord, Rule: "phpmyadmin", Insensitive: true},
	{Name: "Typecho", Type: MatcherWord, Rule: "typecho", Insensitive: true},
	{Name: "Joomla", Type: MatcherWord, Rule: "joomla", Insensitive: true},
	{Name: "EmpireCMS", Type: MatcherWord, Rule: "empirecms", Insensitive: true},
	{Name: "MetInfo", Type: MatcherWord, Rule: "metinfo", Insensitive: true},
	{Name: "PbootCMS", Type: MatcherWord, Rule: "pbootcms", Insensitive: true},
	{Name: "Z-Blog", Type: MatcherWord, Rule: "zblog", Insensitive: true},

	// ---- 常见 OA / 应用 ----
	{Name: "禅道", Type: MatcherWord, Rule: "zentaosid", Insensitive: true},
	{Name: "禅道", Type: MatcherWord, Rule: "zt-logo.png", Insensitive: true},
	{Name: "致远OA", Type: MatcherWord, Rule: "/seeyon/common/", Insensitive: true},
	{Name: "致远OA", Type: MatcherWord, Rule: "/seeyon/USER-DATA/IMAGES/LOGIN/login.gif", Insensitive: true},
	{Name: "泛微OA", Type: MatcherWord, Part: "header", Rule: "ecology_jsessionid", Insensitive: true},
	{Name: "泛微OA", Type: MatcherWord, Rule: "wui/theme/ecology8", Insensitive: true},
	{Name: "通达OA", Type: MatcherWord, Rule: "通达OA", Insensitive: true},
	{Name: "通达OA", Type: MatcherWord, Rule: "office anywhere", Insensitive: true},
	{Name: "蓝凌OA", Type: MatcherWord, Rule: "jquery.landray.common.js", Insensitive: true},
	{Name: "用友NC", Type: MatcherWord, Rule: "yonyou", Insensitive: true},
	{Name: "用友NC", Type: MatcherWord, Rule: "ufida_nc", Insensitive: true},
	{Name: "万户OA", Type: MatcherWord, Rule: "defaultroot/templates", Insensitive: true},
	{Name: "金蝶EAS", Type: MatcherWord, Rule: "eassessionid", Insensitive: true},
	{Name: "Ruoyi", Type: MatcherWord, Rule: "ruoyi", Insensitive: true},
	{Name: "GitLab", Type: MatcherWord, Rule: "gitlab", Insensitive: true},
	{Name: "GitLab", Type: MatcherWord, Rule: "about.gitlab.com", Insensitive: true},
	{Name: "Jenkins", Type: MatcherWord, Rule: "x-jenkins", Insensitive: true},
	{Name: "Jenkins", Type: MatcherWord, Rule: "jenkins", Insensitive: true},
	{Name: "Harbor", Type: MatcherWord, Rule: "harbor", Insensitive: true},
	{Name: "Nacos", Type: MatcherWord, Rule: "nacos", Insensitive: true},
	{Name: "Swagger UI", Type: MatcherWord, Rule: "swagger-ui", Insensitive: true},
	{Name: "Grafana", Type: MatcherWord, Rule: "grafana", Insensitive: true},
	{Name: "Kibana", Type: MatcherWord, Rule: "kibana", Insensitive: true},
	{Name: "Gitea", Type: MatcherWord, Rule: "gitea", Insensitive: true},
	{Name: "Gogs", Type: MatcherWord, Rule: "gogs", Insensitive: true},
	{Name: "RabbitMQ", Type: MatcherWord, Rule: "rabbitmq management", Insensitive: true},
	{Name: "ActiveMQ", Type: MatcherWord, Rule: "activemq", Insensitive: true},
	{Name: "Zabbix", Type: MatcherWord, Rule: "zabbix", Insensitive: true},
	{Name: "JumpServer", Type: MatcherWord, Rule: "jumpserver", Insensitive: true},
	{Name: "Nexus", Type: MatcherWord, Rule: "nexus repository manager", Insensitive: true},
	{Name: "Solr", Type: MatcherWord, Rule: "solr", Insensitive: true},
	{Name: "Elasticsearch", Type: MatcherWord, Rule: "you know, for search", Insensitive: true},
	{Name: "Kubernetes Dashboard", Type: MatcherWord, Rule: "kubernetes dashboard", Insensitive: true},
	{Name: "Docker Registry", Type: MatcherWord, Rule: "docker-distribution", Insensitive: true},
	{Name: "Hadoop", Type: MatcherWord, Rule: "hadoop", Insensitive: true},
	{Name: "Spark Master", Type: MatcherWord, Rule: "spark master at", Insensitive: true},
	{Name: "xxl-job", Type: MatcherWord, Rule: "xxl-job", Insensitive: true},
	{Name: "Druid Monitor", Type: MatcherWord, Rule: "druid stat index", Insensitive: true},
	{Name: "Portainer", Type: MatcherWord, Rule: "portainer", Insensitive: true},
	{Name: "Seafile", Type: MatcherWord, Rule: "seafile", Insensitive: true},
	{Name: "MinIO", Type: MatcherWord, Rule: "minio", Insensitive: true},
	{Name: "Jellyfin", Type: MatcherWord, Rule: "jellyfin", Insensitive: true},
	{Name: "Coremail", Type: MatcherWord, Rule: "coremail", Insensitive: true},
	{Name: "Exchange", Type: MatcherWord, Rule: "/owa/auth.owa", Insensitive: true},
	{Name: "Confluence", Type: MatcherWord, Part: "header", Rule: "x-confluence", Insensitive: true},
	{Name: "Jira", Type: MatcherWord, Rule: "jira.webresources", Insensitive: true},
	{Name: "Gitea", Type: MatcherWord, Part: "header", Rule: "i_like_gitea", Insensitive: true},
	{Name: "Gogs", Type: MatcherWord, Part: "header", Rule: "i_like_gogs", Insensitive: true},

	// ---- WAF / CDN ----
	{Name: "Cloudflare", Type: MatcherWord, Part: "header", Rule: "cloudflare", Insensitive: true},
	{Name: "Safedog", Type: MatcherWord, Part: "header", Rule: "safedog", Insensitive: true},
	{Name: "Yundun", Type: MatcherWord, Part: "header", Rule: "yundun", Insensitive: true},
	{Name: "360网站卫士", Type: MatcherWord, Part: "header", Rule: "360wzws", Insensitive: true},
	{Name: "BaiduYunjiasu", Type: MatcherWord, Part: "header", Rule: "yunjiasu", Insensitive: true},
	{Name: "阿里云盾", Type: MatcherWord, Part: "header", Rule: "aliyundun", Insensitive: true},
	{Name: "阿里云盾", Type: MatcherWord, Part: "header", Rule: "x-cache: cdn", Insensitive: true},
	{Name: "ModSecurity", Type: MatcherWord, Part: "header", Rule: "mod_security", Insensitive: true},
	{Name: "Varnish", Type: MatcherWord, Part: "header", Rule: "via: 1.1 varnish", Insensitive: true},
	{Name: "F5 BIG-IP", Type: MatcherWord, Part: "header", Rule: "bigipserver", Insensitive: true},
	{Name: "F5 BIG-IP", Type: MatcherWord, Part: "header", Rule: "big-ip", Insensitive: true},
	{Name: "FortiWeb", Type: MatcherWord, Part: "header", Rule: "fortiweb", Insensitive: true},
	{Name: "Imperva", Type: MatcherWord, Part: "header", Rule: "x-cdn: imperva", Insensitive: true},
	{Name: "Akamai", Type: MatcherWord, Part: "header", Rule: "akamaighost", Insensitive: true},
}
