package Plugins

/*
mongodb_v2.go - MongoDB 原生插件（PluginContext 驱动）

从 Mongodb.go（Common 全局变量版）迁移：
- 未授权访问检测（OP_MSG → OP_QUERY 降级），协议报文与判定保持旧版
- ctx 全程贯穿：拨号/读写都受 attemptCtx 约束，取消时立即收敛
- 旧版 goroutine+select 包裹整次扫描的结构被移除：单次连接自带超时即可
*/

import (
	"ascan/Common"
	"ascan/internal/vuln"
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

// mongodbConnect 是 MongoDB 单次探测的函数变量，测试中可替换。
var mongodbConnect = checkMongoAuthV2

// MongodbScanV2 原生 MongoDB 未授权访问检测插件入口。
func MongodbScanV2(ctx *vuln.PluginContext) error {
	if ctx == nil || ctx.Config == nil || ctx.Config.DisableBrute {
		return nil
	}

	accessor := NewAccessor(ctx)
	target := fmt.Sprintf("%v:%v", ctx.Target.Host, ctx.Target.Port)
	accessor.LogDebug(fmt.Sprintf("开始MongoDB扫描: %s", target))

	parentCtx := ctx.Context
	if parentCtx == nil {
		parentCtx = Common.ScanContext()
	}
	attemptCtx, cancel := context.WithTimeout(parentCtx, ctx.Config.Timeout)
	defer cancel()

	isUnauth, err := mongodbUnauthV2(attemptCtx, ctx)
	if err != nil {
		if parentCtx.Err() != nil {
			return parentCtx.Err()
		}
		accessor.LogError(fmt.Sprintf("MongoDB %v %v", target, err))
		return err
	}
	if isUnauth {
		accessor.LogSuccess(fmt.Sprintf("MongoDB %v 未授权访问", target))
		vuln.SaveVuln(ctx, ctx.Target.Host, ctx.Target.Port, "vulnerable",
			"service=mongodb;type=unauthorized-access;protocol=mongodb")
	} else {
		accessor.LogDebug(fmt.Sprintf("MongoDB %v 需要认证", target))
	}
	return nil
}

// mongodbUnauthV2 检测MongoDB未授权访问（OP_MSG → OP_QUERY 降级）。
func mongodbUnauthV2(ctx context.Context, pluginCtx *vuln.PluginContext) (bool, error) {
	address := fmt.Sprintf("%v:%v", pluginCtx.Target.Host, pluginCtx.Target.Port)

	reply, err := mongodbConnect(ctx, address, createOpMsgPacketV2(), pluginCtx.Config.Timeout)
	if err != nil {
		reply, err = mongodbConnect(ctx, address, createOpQueryPacketV2(), pluginCtx.Config.Timeout)
		if err != nil {
			return false, err
		}
	}

	if strings.Contains(reply, "totalLinesWritten") {
		return true, nil
	}
	return false, nil
}

// checkMongoAuthV2 发送查询包并读取响应（单次连接，deadline 派生自 ctx）。
func checkMongoAuthV2(ctx context.Context, address string, packet []byte, timeout time.Duration) (string, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", address)
	if err != nil {
		return "", fmt.Errorf("连接失败: %v", err)
	}
	defer conn.Close()

	deadline := time.Now().Add(timeout)
	if d2, ok := ctx.Deadline(); ok && d2.Before(deadline) {
		deadline = d2
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return "", fmt.Errorf("设置超时失败: %v", err)
	}

	if _, err := conn.Write(packet); err != nil {
		return "", fmt.Errorf("发送查询失败: %v", err)
	}

	reply := make([]byte, 2048)
	count, err := conn.Read(reply)
	if err != nil && err != io.EOF {
		return "", fmt.Errorf("读取响应失败: %v", err)
	}
	if count == 0 {
		return "", fmt.Errorf("收到空响应")
	}
	return string(reply[:count]), nil
}

// createOpMsgPacketV2 创建OP_MSG查询包（报文与旧版一致）。
func createOpMsgPacketV2() []byte {
	return []byte{
		0x69, 0x00, 0x00, 0x00, // messageLength
		0x39, 0x00, 0x00, 0x00, // requestID
		0x00, 0x00, 0x00, 0x00, // responseTo
		0xdd, 0x07, 0x00, 0x00, // opCode OP_MSG
		0x00, 0x00, 0x00, 0x00, // flagBits
		// sections db.adminCommand({getLog: "startupWarnings"})
		0x00, 0x54, 0x00, 0x00, 0x00, 0x02, 0x67, 0x65, 0x74, 0x4c, 0x6f, 0x67, 0x00, 0x10, 0x00, 0x00, 0x00, 0x73, 0x74, 0x61, 0x72, 0x74, 0x75, 0x70, 0x57, 0x61, 0x72, 0x6e, 0x69, 0x6e, 0x67, 0x73, 0x00, 0x02, 0x24, 0x64, 0x62, 0x00, 0x06, 0x00, 0x00, 0x00, 0x61, 0x64, 0x6d, 0x69, 0x6e, 0x00, 0x03, 0x6c, 0x73, 0x69, 0x64, 0x00, 0x1e, 0x00, 0x00, 0x00, 0x05, 0x69, 0x64, 0x00, 0x10, 0x00, 0x00, 0x00, 0x04, 0x6e, 0x81, 0xf8, 0x8e, 0x37, 0x7b, 0x4c, 0x97, 0x84, 0x4e, 0x90, 0x62, 0x5a, 0x54, 0x3c, 0x93, 0x00, 0x00,
	}
}

// createOpQueryPacketV2 创建OP_QUERY查询包（报文与旧版一致）。
func createOpQueryPacketV2() []byte {
	return []byte{
		0x48, 0x00, 0x00, 0x00, // messageLength
		0x02, 0x00, 0x00, 0x00, // requestID
		0x00, 0x00, 0x00, 0x00, // responseTo
		0xd4, 0x07, 0x00, 0x00, // opCode OP_QUERY
		0x00, 0x00, 0x00, 0x00, // flags
		0x61, 0x64, 0x6d, 0x69, 0x6e, 0x2e, 0x24, 0x63, 0x6d, 0x64, 0x00, // fullCollectionName admin.$cmd
		0x00, 0x00, 0x00, 0x00, // numberToSkip
		0x01, 0x00, 0x00, 0x00, // numberToReturn
		// query db.adminCommand({getLog: "startupWarnings"})
		0x21, 0x00, 0x00, 0x00, 0x2, 0x67, 0x65, 0x74, 0x4c, 0x6f, 0x67, 0x00, 0x10, 0x00, 0x00, 0x00, 0x73, 0x74, 0x61, 0x72, 0x74, 0x75, 0x70, 0x57, 0x61, 0x72, 0x6e, 0x69, 0x6e, 0x67, 0x73, 0x00, 0x00,
	}
}
