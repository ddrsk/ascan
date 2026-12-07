package Plugins

/*
smb_v2.go - SMB 原生插件（PluginContext 驱动）

从 SMB.go（stacktitan/smb 密码爆破）与 SMB2.go（go-smb2 密码+哈希爆破）迁移：
- 配置：Common.Userdict/Passwords/HashBytes/HashValue/Domain/Timeout/ModuleThreadNum → ctx.Config
  （哈希经 SyncToCommon 从 cfg.Hashes 同步，此前 SMB2 哈希爆破静默失效的问题已修复）
- 日志：Common.Log* → ctx.Logger；结果：Common.SaveResult → vuln.SaveVuln
- 取消：ctx.Context 贯穿工作循环/发送循环/单次连接（dialer.Dial 阻塞调用以
  goroutine+attemptCtx 包装，父取消立即返回）
- 认证统一使用 go-smb2（密码与 NTLM 哈希双模式）；成功判定为认证通过 +
  只读枚举共享名，不再挂载 C$ 验证管理员权限（降低侵入性，弱口令命中本身
  即为漏洞信号；此为相对旧 smb2 插件的行为变化，已在 desc 中注明）
- 保留账号锁定检测（STATUS_ACCOUNT_LOCKED_OUT / account ... locked），
  命中后跳过该用户剩余组合
*/

import (
	"ascan/Common"
	"ascan/internal/vuln"
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	smb2 "github.com/hirochachacha/go-smb2"
)

// smb2Connect 是 SMB2 连接尝试的函数变量，测试中可替换以确定性地验证取消路径。
var smb2Connect = smb2ConnectV2

// Smb2Credential 表示一个SMB2凭据（密码或 NTLM 哈希）
type Smb2Credential struct {
	Username string
	Password string
	Hash     []byte
	IsHash   bool
}

// Smb2ScanResult 表示SMB2扫描结果
type Smb2ScanResult struct {
	Success    bool
	Error      error
	Credential Smb2Credential
	Shares     []string
}

// SmbCredential 表示一个SMB凭据（旧 SMB.go 密码爆破；保留给可能的兼容引用）
type SmbCredential struct {
	Username string
	Password string
}

// SmbScanResult 表示SMB扫描结果
// （原定义于 SMB.go，迁移后归 smb_v2.go 所有）
type SmbScanResult struct {
	Success    bool
	Error      error
	Credential SmbCredential
}

// SmbScanV2 原生 SMB 弱口令/哈希认证插件入口。
// 同时覆盖旧 "smb"（密码）与 "smb2"（密码+哈希）两个插件的能力。
func SmbScanV2(ctx *vuln.PluginContext) error {
	if ctx == nil || ctx.Config == nil {
		return nil
	}
	if ctx.Config.DisableBrute {
		return nil
	}

	accessor := NewAccessor(ctx)
	target := net.JoinHostPort(ctx.Target.Host, fmt.Sprint(ctx.Target.Port))
	accessor.LogDebug(fmt.Sprintf("开始SMB扫描 %s", target))

	parentCtx := ctx.Context
	if parentCtx == nil {
		parentCtx = Common.ScanContext()
	}
	globalCtx := parentCtx
	globalCancel := func() {}
	if ctx.Config.GlobalTimeout > 0 {
		globalCtx, globalCancel = context.WithTimeout(parentCtx, ctx.Config.GlobalTimeout)
	}
	defer globalCancel()

	users := accessor.Userdict("smb")
	if len(users) == 0 {
		accessor.LogDebug("SMB 用户名字典为空，跳过爆破")
		return nil
	}

	// 哈希模式：user × NTLM 哈希；密码模式：user × password（{user} 替换）。
	hashMode := len(ctx.Config.Hashes) > 0
	var credentials []Smb2Credential
	if hashMode {
		credentials = make([]Smb2Credential, 0, len(users)*len(ctx.Config.Hashes))
		for _, user := range users {
			for _, hash := range ctx.Config.Hashes {
				credentials = append(credentials, Smb2Credential{Username: user, Hash: hash, IsHash: true})
			}
		}
		accessor.LogDebug(fmt.Sprintf("开始SMB哈希认证扫描 (总用户数: %d, 总哈希数: %d, 总组合数: %d)",
			len(users), len(ctx.Config.Hashes), len(credentials)))
	} else {
		credentials = buildUserPassCredentials(users, ctx.Config.Passwords, func(user, pass string) Smb2Credential {
			return Smb2Credential{Username: user, Password: pass}
		})
		accessor.LogDebug(fmt.Sprintf("开始SMB密码认证扫描 (总用户数: %d, 总密码数: %d, 总组合数: %d)",
			len(users), len(ctx.Config.Passwords), len(credentials)))
	}
	if len(credentials) == 0 {
		accessor.LogDebug("SMB 凭据组合为空，跳过爆破")
		return nil
	}

	result := concurrentSmbScanV2(globalCtx, ctx, credentials, ctx.Config.Timeout, ctx.Config.ModuleThreads, hashMode)
	if result != nil {
		logAndSaveSmbSuccessV2(ctx, target, result.Credential, result.Shares)
		return nil
	}
	if globalCtx.Err() != nil {
		accessor.LogDebug("SMB 扫描全局超时")
		return fmt.Errorf("全局超时，扫描未完成")
	}
	accessor.LogDebug(fmt.Sprintf("扫描完成，共尝试 %d 个组合，未发现有效凭据", len(credentials)))
	return nil
}

// concurrentSmbScanV2 工作池并发爆破（含账号锁定跳过与命中即取消）。
func concurrentSmbScanV2(ctx context.Context, pluginCtx *vuln.PluginContext, credentials []Smb2Credential, timeout time.Duration, maxThreads int, hashMode bool) *Smb2ScanResult {
	if maxThreads <= 0 {
		maxThreads = 10
	}
	if maxThreads > len(credentials) {
		maxThreads = len(credentials)
	}
	if maxThreads <= 0 {
		return nil
	}

	accessor := NewAccessor(pluginCtx)
	var wg sync.WaitGroup
	resultChan := make(chan *Smb2ScanResult, 1)
	workChan := make(chan Smb2Credential, maxThreads)
	scanCtx, scanCancel := context.WithCancel(ctx)
	defer scanCancel()

	var (
		lockedUsers sync.Map // username → struct{}
	)

	for i := 0; i < maxThreads; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for credential := range workChan {
				select {
				case <-scanCtx.Done():
					return
				default:
					if _, locked := lockedUsers.Load(credential.Username); locked {
						accessor.LogDebug(fmt.Sprintf("跳过已锁定用户: %s", credential.Username))
						continue
					}

					result := trySmb2CredentialV2(scanCtx, pluginCtx, credential, timeout)

					if result.Success {
						select {
						case resultChan <- result:
							scanCancel()
						default:
						}
						return
					}

					if isSmbAccountLocked(result.Error) {
						lockedUsers.Store(credential.Username, struct{}{})
						accessor.LogError(fmt.Sprintf("用户 %s 已被锁定，跳过剩余组合", credential.Username))
					}
				}
			}
		}()
	}

	// 发送工作（带标签 break；哈希日志只显示首个哈希的 hex，避免刷屏）。
	go func() {
	sender:
		for i, cred := range credentials {
			if cred.IsHash {
				accessor.LogDebug(fmt.Sprintf("[%d/%d] 尝试: %s Hash:%s",
					i+1, len(credentials), cred.Username, smbHashLabel(cred.Hash)))
			} else {
				accessor.LogDebug(fmt.Sprintf("[%d/%d] 尝试: %s:%s",
					i+1, len(credentials), cred.Username, cred.Password))
			}
			if _, locked := lockedUsers.Load(cred.Username); locked {
				continue
			}
			select {
			case <-scanCtx.Done():
				break sender
			case workChan <- cred:
			}
		}
		close(workChan)
	}()

	go func() {
		wg.Wait()
		close(resultChan)
	}()

	select {
	case result, ok := <-resultChan:
		if ok {
			return result
		}
		return nil
	case <-ctx.Done():
		accessor.LogDebug("SMB 并发扫描被取消/超时")
		return nil
	}
}

// trySmb2CredentialV2 尝试单个凭据（attemptCtx 控制单次尝试超时）。
func trySmb2CredentialV2(ctx context.Context, pluginCtx *vuln.PluginContext, credential Smb2Credential, timeout time.Duration) *Smb2ScanResult {
	attemptCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	smb2ConnectFn := smb2Connect

	resultChan := make(chan struct {
		success bool
		shares  []string
		err     error
	}, 1)

	go func() {
		success, shares, err := smb2ConnectFn(attemptCtx, pluginCtx, credential)
		select {
		case <-attemptCtx.Done():
		case resultChan <- struct {
			success bool
			shares  []string
			err     error
		}{success, shares, err}:
		}
	}()

	select {
	case result := <-resultChan:
		if result.success {
			return &Smb2ScanResult{Success: true, Credential: credential, Shares: result.shares}
		}
		return &Smb2ScanResult{Success: false, Error: result.err, Credential: credential}
	case <-attemptCtx.Done():
		if ctx.Err() != nil {
			return &Smb2ScanResult{Success: false, Error: ctx.Err(), Credential: credential}
		}
		return &Smb2ScanResult{Success: false, Error: fmt.Errorf("连接超时"), Credential: credential}
	}
}

// smb2ConnectV2 建立 SMB2 会话并认证（密码或 NTLM 哈希），成功后只读枚举共享名。
// dialer.Dial 是阻塞调用，取消通过 attemptCtx 传递给外层 select；底层连接由
// 调用方 defer 关闭，泄漏窗口为一个 attempt 超时周期。
func smb2ConnectV2(ctx context.Context, pluginCtx *vuln.PluginContext, credential Smb2Credential) (bool, []string, error) {
	host := pluginCtx.Target.Host
	port := pluginCtx.Target.Port
	if port <= 0 {
		port = 445
	}

	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, fmt.Sprint(port)))
	if err != nil {
		return false, nil, fmt.Errorf("连接失败: %v", err)
	}
	defer conn.Close()

	initiator := smb2.NTLMInitiator{
		User:   credential.Username,
		Domain: pluginCtx.Config.Domain,
	}
	if credential.IsHash && len(credential.Hash) > 0 {
		initiator.Hash = credential.Hash
	} else {
		initiator.Password = credential.Password
	}

	dialer := &smb2.Dialer{Initiator: &initiator}

	done := make(chan struct {
		session *smb2.Session
		err     error
	}, 1)
	go func() {
		session, err := dialer.Dial(conn)
		done <- struct {
			session *smb2.Session
			err     error
		}{session, err}
	}()

	var session *smb2.Session
	select {
	case r := <-done:
		session = r.session
		if r.err != nil {
			return false, nil, classifySmb2Error(r.err)
		}
	case <-ctx.Done():
		// 会话可能仍随后建立；关闭连接使其收敛。
		conn.Close()
		return false, nil, ctx.Err()
	}
	if session == nil {
		return false, nil, fmt.Errorf("SMB2 会话为空")
	}
	defer session.Logoff()

	select {
	case <-ctx.Done():
		return false, nil, ctx.Err()
	default:
	}

	shares, err := session.ListSharenames()
	if err != nil {
		// 认证已成功，共享枚举失败不影响命中判定。
		return true, nil, nil
	}
	return true, shares, nil
}

// classifySmb2Error 归类 go-smb2 的 NTStatus 错误（锁定检测依赖此处的稳定文案）。
func classifySmb2Error(err error) error {
	if err == nil {
		return nil
	}
	msg := strings.TrimSpace(strings.ReplaceAll(err.Error(), "\n", " "))
	switch {
	case strings.Contains(msg, "STATUS_LOGON_FAILURE"):
		return fmt.Errorf("密码错误")
	case strings.Contains(msg, "STATUS_ACCOUNT_LOCKED_OUT"):
		return fmt.Errorf("账号锁定")
	case strings.Contains(msg, "STATUS_ACCESS_DENIED"):
		return fmt.Errorf("拒绝访问")
	case strings.Contains(msg, "STATUS_ACCOUNT_DISABLED"):
		return fmt.Errorf("账号禁用")
	case strings.Contains(msg, "STATUS_PASSWORD_EXPIRED"):
		return fmt.Errorf("密码过期")
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return err
	default:
		return fmt.Errorf("认证失败: %s", msg)
	}
}

// isSmbAccountLocked 判定是否账号锁定（涵盖 go-smb2 NTStatus 与 Windows 文案）。
func isSmbAccountLocked(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "账号锁定") ||
		strings.Contains(msg, "STATUS_ACCOUNT_LOCKED_OUT") ||
		strings.Contains(msg, "account has been automatically locked") ||
		strings.Contains(msg, "account has been locked")
}

// smbHashLabel 哈希日志标签（hex 展示）。
func smbHashLabel(hash []byte) string {
	if len(hash) == 0 {
		return ""
	}
	return hexEncode(hash)
}

func hexEncode(b []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 0, len(b)*2)
	for _, v := range b {
		out = append(out, digits[v>>4], digits[v&0x0f])
	}
	return string(out)
}

// logAndSaveSmbSuccessV2 记录并保存命中结果。
func logAndSaveSmbSuccessV2(ctx *vuln.PluginContext, target string, credential Smb2Credential, shares []string) {
	accessor := NewAccessor(ctx)

	credentialLabel := credential.Password
	authType := "password"
	if credential.IsHash && len(credential.Hash) > 0 {
		credentialLabel = smbHashLabel(credential.Hash)
		authType = "hash"
	}

	details := fmt.Sprintf("service=smb2;auth_type=%s;username=%s;credential=%s", authType, credential.Username, credentialLabel)
	if ctx.Config.Domain != "" {
		details += fmt.Sprintf(";domain=%s", ctx.Config.Domain)
	}
	if len(shares) > 0 {
		details += fmt.Sprintf(";shares=%v", shares)
	}

	var msg string
	if ctx.Config.Domain != "" {
		msg = fmt.Sprintf("SMB认证成功 %s %s\\%s (auth=%s)", target, ctx.Config.Domain, credential.Username, authType)
	} else {
		msg = fmt.Sprintf("SMB认证成功 %s %s (auth=%s)", target, credential.Username, authType)
	}
	accessor.LogSuccess(msg)

	vuln.SaveVuln(ctx, ctx.Target.Host, ctx.Target.Port, "weak-auth", details)
}
