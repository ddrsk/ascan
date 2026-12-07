//go:build windows

/*
fd_limit_windows.go - P14-L6: Windows 平台 fd 限制估算。

Windows 句柄表默认上限远高于 Unix ulimit（进程理论可达 16M 句柄），
但受 NonPagedPool 与桌面堆限制，实际可用量级在数万至数十万。
维持 16384 的保守估算：对 AScan 的并发扫描（数百线程 × 少量 socket）
该值已足够触发接近限制时的降并发保护。
*/

package concurrency

// platformFDLimit 返回 Windows 平台的 fd 估算上限。
func platformFDLimit() int64 {
	return 16384
}
