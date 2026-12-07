//go:build !windows

/*
fd_limit_unix.go - P14-L6: Unix 平台真实读取 RLIMIT_NOFILE。

旧实现硬编码 1024 保守值，与实际系统限制偏差极大：
- Linux 桌面发行版常见 1024（软限制）/ 1048576（硬限制）
- macOS 默认 256/10240
- 服务器环境通常已调至几十万

FDMonitor 依赖该值判断 fd 使用率并联动降并发（L6 验收标准），
假值会导致两个方向都出错：低估则过度降并发，高估则 fd 耗尽才发现。
*/

package concurrency

import "golang.org/x/sys/unix"

// platformFDLimit 返回 RLIMIT_NOFILE 软限制；读取失败返回保守默认 1024。
func platformFDLimit() int64 {
	var rlim unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_NOFILE, &rlim); err != nil {
		return 1024
	}
	if rlim.Cur <= 0 || rlim.Cur > 1<<31-1 {
		return 1024
	}
	return int64(rlim.Cur)
}
