package Plugins

/*
rdp_v2.go - RDP 原生插件（PluginContext 驱动）

从 RDP.go（Common 全局变量版）迁移：
- grdp 协议栈（TPKT/X224/MCS/SEC/PDU + NTLMv2）整体保留
- 拨号改用 ctx 派生超时（旧版 Common.WrapperTcpWithTimeout 无 ctx）
- 登录事件循环的固定 time.After 超时替换为 attemptCtx 派生：
  取消时立即返回，不再空等
- 域凭据语义保持（Common.Domain → ctx.Config.Domain）
*/

import (
	"ascan/Common"
	"ascan/internal/vuln"
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"sync"
	"time"

	"github.com/tomatome/grdp/core"
	"github.com/tomatome/grdp/glog"
	"github.com/tomatome/grdp/protocol/nla"
	"github.com/tomatome/grdp/protocol/pdu"
	"github.com/tomatome/grdp/protocol/sec"
	"github.com/tomatome/grdp/protocol/t125"
	"github.com/tomatome/grdp/protocol/tpkt"
	"github.com/tomatome/grdp/protocol/x224"
)

// rdpConnect 是 RDP 单凭据尝试的函数变量，测试中可替换。
var rdpConnect = rdpConnectV2

// RdpScanV2 原生 RDP 弱口令检测插件入口。
func RdpScanV2(ctx *vuln.PluginContext) error {
	defer func() {
		if r := recover(); r != nil {
			if ctx != nil && ctx.Logger != nil {
				ctx.Logger.Errorf("RDP扫描panic: %v", r)
			}
		}
	}()

	if ctx == nil || ctx.Config == nil || ctx.Config.DisableBrute {
		return nil
	}

	accessor := NewAccessor(ctx)
	target := fmt.Sprintf("%v:%v", ctx.Target.Host, ctx.Target.Port)
	accessor.LogDebug(fmt.Sprintf("开始扫描 %s", target))

	parentCtx := ctx.Context
	if parentCtx == nil {
		parentCtx = Common.ScanContext()
	}

	users := accessor.Userdict("rdp")
	credentials := buildUserPassCredentials(users, ctx.Config.Passwords, func(user, pass string) RDPCredential {
		return RDPCredential{Username: user, Password: pass, Domain: ctx.Config.Domain}
	})
	if len(credentials) == 0 {
		accessor.LogDebug("RDP 用户名或密码字典为空，跳过爆破")
		return nil
	}
	accessor.LogDebug(fmt.Sprintf("开始尝试用户名密码组合 (总用户数: %d, 总密码数: %d, 总组合数: %d)",
		len(users), len(ctx.Config.Passwords), len(credentials)))

	hit, found := runBrutePool(parentCtx, credentials, ctx.Config.ModuleThreads, func(runCtx context.Context, cred RDPCredential) bool {
		ok, err := rdpTryCredentialV2(runCtx, ctx, cred, ctx.Config.Timeout, ctx.Config.MaxRetries)
		if err != nil && runCtx.Err() == nil {
			accessor.LogDebug(fmt.Sprintf("尝试 %s:%s 失败: %v", cred.Username, cred.Password, err))
		}
		return ok
	})

	if found {
		logAndSaveRdpSuccessV2(ctx, target, hit)
		return nil
	}
	if parentCtx.Err() != nil {
		return parentCtx.Err()
	}
	accessor.LogDebug(fmt.Sprintf("扫描完成，共尝试 %d 个组合，未发现有效凭据", len(credentials)))
	return nil
}

// RDPCredential 表示一个RDP凭据（原定义于 RDP.go）。
type RDPCredential struct {
	Username string
	Password string
	Domain   string
}

// rdpTryCredentialV2 单凭据尝试（含可取消重试）。
func rdpTryCredentialV2(ctx context.Context, pluginCtx *vuln.PluginContext, cred RDPCredential, timeout time.Duration, maxRetries int) (bool, error) {
	retryable := func(err error) bool { return isNetworkRetryableError(err) }
	return tryBruteCredential(ctx, timeout, maxRetries, retryable, func(attemptCtx context.Context) (bool, error) {
		return rdpConnect(attemptCtx, pluginCtx, cred, timeout)
	})
}

// rdpConnectV2 尝试 RDP 连接并验证凭据。
// grdp 不支持 ctx：登录事件循环以 attemptCtx 超时收敛，取消时关闭连接。
func rdpConnectV2(ctx context.Context, pluginCtx *vuln.PluginContext, cred RDPCredential, timeout time.Duration) (success bool, err error) {
	target := fmt.Sprintf("%v:%v", pluginCtx.Target.Host, pluginCtx.Target.Port)

	defer func() {
		if r := recover(); r != nil {
			glog.Error("RDP连接panic:", r)
			success, err = false, fmt.Errorf("RDP panic: %v", r)
		}
	}()

	dialer := &net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "tcp", target)
	if err != nil {
		return false, fmt.Errorf("[连接错误] %v", err)
	}
	defer conn.Close()

	g := &rdpClient{
		Host: target,
	}
	g.initProtocolStack(conn, cred.Domain, cred.Username, cred.Password)

	if err := g.x224.Connect(); err != nil {
		return false, fmt.Errorf("[X224连接错误] %v", err)
	}

	wg := &sync.WaitGroup{}
	breakFlag := false
	wg.Add(1)
	g.setupEventHandlers(wg, &breakFlag, &err)

	connectionDone := make(chan struct{})
	go func() {
		wg.Wait()
		close(connectionDone)
	}()

	deadline := time.Now().Add(timeout)
	if d2, ok := ctx.Deadline(); ok && d2.Before(deadline) {
		deadline = d2
	}
	timer := time.NewTimer(time.Until(deadline))
	defer timer.Stop()

	// ctx 取消时提前终止等待并关闭连接。
	ctxDone := make(chan struct{})
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		select {
		case <-ctx.Done():
			conn.Close()
			close(ctxDone)
		case <-stop:
		}
	}()

	select {
	case <-connectionDone:
		return err == nil, err
	case <-timer.C:
		if !breakFlag {
			breakFlag = true
			wg.Done()
		}
		return false, fmt.Errorf("连接超时")
	case <-ctxDone:
		if !breakFlag {
			breakFlag = true
			wg.Done()
		}
		return false, ctx.Err()
	}
}

// logAndSaveRdpSuccessV2 记录并保存命中结果。
func logAndSaveRdpSuccessV2(ctx *vuln.PluginContext, target string, cred RDPCredential) {
	accessor := NewAccessor(ctx)
	var detail string
	if cred.Domain != "" {
		accessor.LogSuccess(fmt.Sprintf("RDP %v Domain: %v\\%v Password: %v", target, cred.Domain, cred.Username, cred.Password))
		detail = fmt.Sprintf("service=rdp;type=weak-password;username=%s;password=%s;domain=%s", cred.Username, cred.Password, cred.Domain)
	} else {
		accessor.LogSuccess(fmt.Sprintf("RDP %v Username: %v Password: %v", target, cred.Username, cred.Password))
		detail = fmt.Sprintf("service=rdp;type=weak-password;username=%s;password=%s", cred.Username, cred.Password)
	}
	vuln.SaveVuln(ctx, ctx.Target.Host, ctx.Target.Port, "vulnerable", detail)
}

// —— rdpClient：grdp 协议栈组装（与旧版 Client 一致，收窄为本文件私有）——

type rdpClient struct {
	Host string
	tpkt *tpkt.TPKT
	x224 *x224.X224
	mcs  *t125.MCSClient
	sec  *sec.Client
	pdu  *pdu.Client
}

func newRDPLogger() {
	glog.SetLevel(glog.NONE)
	glog.SetLogger(log.New(os.Stdout, "", 0))
}

func (g *rdpClient) initProtocolStack(conn net.Conn, domain, user, pwd string) {
	newRDPLogger()
	g.tpkt = tpkt.New(core.NewSocketLayer(conn), nla.NewNTLMv2(domain, user, pwd))
	g.x224 = x224.New(g.tpkt)
	g.mcs = t125.NewMCSClient(g.x224)
	g.sec = sec.NewClient(g.mcs)
	g.pdu = pdu.NewClient(g.sec)

	g.sec.SetUser(user)
	g.sec.SetPwd(pwd)
	g.sec.SetDomain(domain)

	g.tpkt.SetFastPathListener(g.sec)
	g.sec.SetFastPathListener(g.pdu)
	g.pdu.SetFastPathSender(g.tpkt)
}

func (g *rdpClient) setupEventHandlers(wg *sync.WaitGroup, breakFlag *bool, err *error) {
	g.pdu.On("error", func(e error) {
		*err = e
		glog.Error("错误:", e)
		g.pdu.Emit("done")
	})
	g.pdu.On("close", func() {
		*err = errors.New("连接关闭")
		glog.Info("连接已关闭")
		g.pdu.Emit("done")
	})
	g.pdu.On("success", func() {
		*err = nil
		glog.Info("连接成功")
		g.pdu.Emit("done")
	})
	g.pdu.On("ready", func() {
		glog.Info("连接就绪")
		g.pdu.Emit("done")
	})
	g.pdu.On("update", func(rectangles []pdu.BitmapData) {
		glog.Info("屏幕更新:", rectangles)
	})
	g.pdu.On("done", func() {
		if !*breakFlag {
			*breakFlag = true
			wg.Done()
		}
	})
}
