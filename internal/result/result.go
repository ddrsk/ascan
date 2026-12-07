package result

import (
	"time"
)

type Type string

const (
	HOST    Type = "HOST"
	PORT    Type = "PORT"
	SERVICE Type = "SERVICE"
	VULN    Type = "VULN"
)

type Result struct {
	Time     time.Time      `json:"time"`
	Type     Type           `json:"type"`
	Host     string         `json:"host"`
	Port     int            `json:"port,omitempty"`
	Protocol string         `json:"protocol,omitempty"` // tcp(默认) / udp，参与结果去重身份
	Status   string         `json:"status"`
	Details  map[string]any `json:"details,omitempty"`
}
