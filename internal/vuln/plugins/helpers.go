package Plugins

import (
	"crypto/tls"
)

// skipTLSVerify 返回一个跳过 TLS 证书验证的配置
func skipTLSVerify() *tls.Config {
	return &tls.Config{InsecureSkipVerify: true}
}
