//go:build !windows

package Plugins

import "ascan/Common"

func MiniDump(info *Common.HostInfo) (err error) {
	return nil
}
