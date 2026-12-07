package discovery

import (
	"net"
	"strings"
)

// listenTCP 监听本地 TCP 端口。
func listenTCP(addr string) (net.Listener, error) {
	return net.Listen("tcp", addr)
}

// hostOf 从 "host:port" 提取 host 部分。
func hostOf(addr string) string {
	idx := strings.LastIndex(addr, ":")
	if idx <= 0 {
		return addr
	}
	return addr[:idx]
}

// unreachableIP 返回一个保证不可达的测试网段地址（TEST-NET-3，RFC 5737 保留）。
// 该网段不会被路由，TCP 探测必然失败，用于模拟不可达主机。
func unreachableIP(i int) string {
	return "203.0.113." + itoa(1+i%250)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [4]byte
	pos := len(buf)
	for n > 0 {
		pos--
		buf[pos] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[pos:])
}
