//go:build !windows

package Plugins

import "ascan/Common"

func DCInfoScan(info *Common.HostInfo) (err error) {
	return nil
}
