package Plugins

/*
ssh_v2.go - SSH 插件迁移示例

展示如何将旧版插件从 Common/ 全局变量迁移到 PluginContext。

迁移步骤：
1. 函数签名从 func(info *Common.HostInfo) error 改为 func(ctx *vuln.PluginContext) error
2. 将 Common.* 全局变量替换为 ctx.Config.* 或 PluginContextAccessor 方法
3. 将 Common.LogSuccess/LogDebug 等替换为 ctx.Logger.* 方法
4. 将 Common.SaveResult 替换为 vuln.SaveVuln 方法
5. 删除对 Common 包的导入
*/

import (
	"ascan/Common"
	"ascan/internal/vuln"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// SshCredential 表示一个SSH凭据（原定义于 SSH.go，该文件已删除）。
type SshCredential struct {
	Username string
	Password string
}

// SshScanResult 表示SSH扫描结果。
type SshScanResult struct {
	Success    bool
	Error      error
	Credential SshCredential
}

// generateCredentials 生成所有用户名密码组合（{user} 占位符替换）。
func generateCredentials(users, passwords []string) []SshCredential {
	return buildUserPassCredentials(users, passwords, func(user, pass string) SshCredential {
		return SshCredential{Username: user, Password: pass}
	})
}

// SshScanV2 使用 PluginContext 的新版 SSH 扫描插件
// 这是迁移后的示例，展示了如何消除对 Common/ 的依赖
func SshScanV2(ctx *vuln.PluginContext) error {
	if ctx.Config.DisableBrute {
		return nil
	}

	accessor := NewAccessor(ctx)
	target := fmt.Sprintf("%v:%v", ctx.Target.Host, ctx.Target.Port)
	accessor.LogDebug(fmt.Sprintf("开始扫描 %s", target))

	parentCtx := ctx.Context
	if parentCtx == nil {
		parentCtx = Common.ScanContext()
	}

	// 创建全局超时上下文。外层 VulnScan 已经有单插件超时，这里只在用户显式配置时再叠加全局上限。
	globalCtx := parentCtx
	globalCancel := func() {}
	if ctx.Config.GlobalTimeout > 0 {
		globalCtx, globalCancel = context.WithTimeout(parentCtx, ctx.Config.GlobalTimeout)
	}
	defer globalCancel()

	// 创建结果通道
	resultChan := make(chan *SshScanResult, 1)

	// 启动一个协程进行扫描
	go func() {
		// 如果指定了SSH密钥，使用密钥认证而非密码爆破
		if ctx.Config.SSHKeyPath != "" {
			accessor.LogDebug(fmt.Sprintf("使用SSH密钥认证: %s", ctx.Config.SSHKeyPath))

			// 尝试使用密钥连接各个用户
			for _, user := range accessor.Userdict("ssh") {
				select {
				case <-globalCtx.Done():
					accessor.LogDebug("全局超时，中止密钥认证")
					return
				default:
					accessor.LogDebug(fmt.Sprintf("尝试使用密钥认证用户: %s", user))

					success, err := attemptKeyAuthV2(ctx, user, ctx.Config.SSHKeyPath, ctx.Config.Timeout)
					if success {
						credential := SshCredential{
							Username: user,
							Password: "", // 使用密钥，无密码
						}

						resultChan <- &SshScanResult{
							Success:    true,
							Credential: credential,
						}
						return
					} else {
						accessor.LogDebug(fmt.Sprintf("密钥认证失败: %s, 错误: %v", user, err))
					}
				}
			}

			accessor.LogDebug("所有用户密钥认证均失败")
			resultChan <- nil
			return
		}

		// 否则使用密码爆破
		credentials := generateCredentials(accessor.Userdict("ssh"), ctx.Config.Passwords)
		if len(credentials) == 0 {
			accessor.LogDebug("SSH 用户名或密码字典为空，跳过爆破")
			resultChan <- nil
			return
		}
		accessor.LogDebug(fmt.Sprintf("开始尝试用户名密码组合 (总用户数: %d, 总密码数: %d, 总组合数: %d)",
			len(accessor.Userdict("ssh")), len(ctx.Config.Passwords), len(credentials)))

		// 使用工作池并发扫描
		result := concurrentSshScanV2(globalCtx, ctx, credentials, ctx.Config.Timeout, ctx.Config.MaxRetries, ctx.Config.ModuleThreads)
		resultChan <- result
	}()

	// 等待结果或全局超时
	select {
	case result := <-resultChan:
		if result != nil {
			// 记录成功结果
			logAndSaveSuccessV2(ctx, target, result)
			return nil
		}
	case <-globalCtx.Done():
		accessor.LogDebug(fmt.Sprintf("扫描 %s 全局超时", target))
		return fmt.Errorf("全局超时，扫描未完成")
	}

	accessor.LogDebug(fmt.Sprintf("扫描完成，未发现有效凭据"))
	return nil
}

// attemptKeyAuthV2 尝试使用SSH密钥认证（使用 PluginContext）
func attemptKeyAuthV2(ctx *vuln.PluginContext, username, keyPath string, timeout time.Duration) (bool, error) {
	pemBytes, err := readFile(keyPath)
	if err != nil {
		return false, fmt.Errorf("读取密钥失败: %v", err)
	}

	signer, err := ssh.ParsePrivateKey(pemBytes)
	if err != nil {
		return false, fmt.Errorf("解析密钥失败: %v", err)
	}

	config := &ssh.ClientConfig{
		User: username,
		Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: func(hostname string, remote net.Addr, key ssh.PublicKey) error {
			return nil
		},
		Timeout: timeout,
	}

	client, err := ssh.Dial("tcp", fmt.Sprintf("%v:%v", ctx.Target.Host, ctx.Target.Port), config)
	if err != nil {
		return false, err
	}
	defer client.Close()

	session, err := client.NewSession()
	if err != nil {
		return false, err
	}
	defer session.Close()

	return true, nil
}

// concurrentSshScanV2 并发扫描SSH服务（使用 PluginContext）
func concurrentSshScanV2(ctx context.Context, pluginCtx *vuln.PluginContext, credentials []SshCredential, timeout time.Duration, maxRetries, maxThreads int) *SshScanResult {
	accessor := NewAccessor(pluginCtx)

	// 限制并发数
	if maxThreads <= 0 {
		maxThreads = 10 // 默认值
	}

	if maxThreads > len(credentials) {
		maxThreads = len(credentials)
	}
	if maxThreads <= 0 {
		return nil
	}

	// 创建工作池
	var wg sync.WaitGroup
	resultChan := make(chan *SshScanResult, 1)
	workChan := make(chan SshCredential, maxThreads)
	scanCtx, scanCancel := context.WithCancel(ctx)
	workersDone := make(chan struct{})
	defer cancelAndDrainBruteWorkers(scanCancel, workersDone)

	// 启动工作协程
	for i := 0; i < maxThreads; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for credential := range workChan {
				select {
				case <-scanCtx.Done():
					return
				default:
					workerCtx := *pluginCtx
					workerCtx.Context = scanCtx
					result := trySshCredentialV2(&workerCtx, credential, timeout, maxRetries)
					if result.Success {
						select {
						case resultChan <- result:
							scanCancel() // 找到有效凭据，取消其他工作
						default:
						}
						return
					}
				}
			}
		}()
	}

	// 发送工作
	go func() {
	sendLoop:
		for i, cred := range credentials {
			accessor.LogDebug(fmt.Sprintf("[%d/%d] 尝试: %s:%s", i+1, len(credentials), cred.Username, cred.Password))
			select {
			case <-scanCtx.Done():
				break sendLoop
			case workChan <- cred:
			}
		}
		close(workChan)
	}()

	// 等待结果或完成
	go func() {
		wg.Wait()
		close(resultChan)
		close(workersDone)
	}()

	// 获取结果
	select {
	case result, ok := <-resultChan:
		if ok {
			return result
		}
	case <-ctx.Done():
		accessor.LogDebug("父上下文取消，中止所有扫描")
	}

	return nil
}

// trySshCredentialV2 尝试单个SSH凭据（使用 PluginContext）
// P0-2: 重试等待改为可取消的 timer sleep，父上下文取消时立即中止。
func trySshCredentialV2(ctx *vuln.PluginContext, credential SshCredential, timeout time.Duration, maxRetries int) *SshScanResult {
	if maxRetries < 1 {
		maxRetries = 1
	}
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	accessor := NewAccessor(ctx)
	parent := ctx.Context
	if parent == nil {
		parent = Common.ScanContext()
	}
	var lastErr error

	for retry := 0; retry < maxRetries; retry++ {
		if parent.Err() != nil {
			return &SshScanResult{Error: parent.Err(), Credential: credential}
		}
		if retry > 0 {
			accessor.LogDebug(fmt.Sprintf("第%d次重试: %s:%s", retry+1, credential.Username, credential.Password))
			select {
			case <-parent.Done():
				return &SshScanResult{Success: false, Error: parent.Err(), Credential: credential}
			case <-time.After(500 * time.Millisecond):
			}
		}

		success, err := attemptSshConnectionV2(ctx, credential.Username, credential.Password, timeout)
		if success {
			return &SshScanResult{
				Success:    true,
				Credential: credential,
			}
		}

		lastErr = err
		if err == nil {
			break
		}
		if err != nil {
			// 父上下文取消/超时：立即中止，不再重试
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return &SshScanResult{Success: false, Error: err, Credential: credential}
			}
			// 检查是否需要重试
			if !isRetryableError(err) {
				break // 不需要重试的错误
			}
		}
	}

	return &SshScanResult{
		Success:    false,
		Error:      lastErr,
		Credential: credential,
	}
}

// attemptSshConnectionV2 尝试SSH连接（使用 PluginContext）
// P0-2: 使用插件上下文派生超时，插件超时/全局取消可中断阻塞中的 SSH 握手。
func attemptSshConnectionV2(ctx *vuln.PluginContext, username, password string, timeout time.Duration) (bool, error) {
	parent := ctx.Context
	if parent == nil {
		parent = Common.ScanContext()
	}
	scanCtx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()

	connChan := make(chan struct {
		success bool
		err     error
	}, 1)

	go func() {
		attemptCtx := *ctx
		attemptCtx.Context = scanCtx
		success, err := sshConnectV2(&attemptCtx, username, password, timeout)
		select {
		case <-scanCtx.Done():
		case connChan <- struct {
			success bool
			err     error
		}{success, err}:
		}
	}()

	select {
	case result := <-connChan:
		return result.success, result.err
	case <-scanCtx.Done():
		if parent.Err() != nil {
			return false, parent.Err()
		}
		return false, fmt.Errorf("连接超时")
	}
}

// sshConnectV2 建立SSH连接并验证（使用 PluginContext）
func sshConnectV2(ctx *vuln.PluginContext, username, password string, timeout time.Duration) (bool, error) {
	auth := []ssh.AuthMethod{ssh.Password(password)}

	config := &ssh.ClientConfig{
		User: username,
		Auth: auth,
		HostKeyCallback: func(hostname string, remote net.Addr, key ssh.PublicKey) error {
			return nil
		},
		Timeout: timeout,
	}

	parent := ctx.Context
	if parent == nil {
		parent = Common.ScanContext()
	}
	address := net.JoinHostPort(ctx.Target.Host, fmt.Sprint(ctx.Target.Port))
	dialer := net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(parent, "tcp", address)
	if err != nil {
		return false, err
	}
	defer conn.Close()
	stop := context.AfterFunc(parent, func() { _ = conn.Close() })
	defer stop()
	deadline := time.Now().Add(timeout)
	if d, ok := parent.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)
	clientConn, _, _, err := ssh.NewClientConn(conn, address, config)
	if err != nil {
		return false, err
	}
	defer clientConn.Close()

	return true, nil
}

// logAndSaveSuccessV2 记录并保存成功结果（使用 PluginContext）
func logAndSaveSuccessV2(ctx *vuln.PluginContext, target string, result *SshScanResult) {
	accessor := NewAccessor(ctx)

	var successMsg string
	detail := ""

	// 区分密钥认证和密码认证
	if ctx.Config.SSHKeyPath != "" {
		successMsg = fmt.Sprintf("SSH密钥认证成功 %s User:%v KeyPath:%v",
			target, result.Credential.Username, ctx.Config.SSHKeyPath)
		detail = fmt.Sprintf("auth_type=key;key_path=%s", ctx.Config.SSHKeyPath)
	} else {
		successMsg = fmt.Sprintf("SSH密码认证成功 %s User:%v Pass:%v",
			target, result.Credential.Username, result.Credential.Password)
		detail = fmt.Sprintf("auth_type=password;username=%s;password=%s", result.Credential.Username, result.Credential.Password)
	}

	accessor.LogSuccess(successMsg)

	// 使用新的 SaveVuln 方法
	vuln.SaveVuln(ctx, ctx.Target.Host, ctx.Target.Port, "weak-password", detail)
}

// readFile 读取文件内容
func readFile(path string) ([]byte, error) {
	return os.ReadFile(path)
}

// isRetryableError 判断是否为可重试的错误
func isRetryableError(err error) bool {
	if err == nil {
		return false
	}
	errStr := err.Error()
	retryablePatterns := []string{
		"connection refused",
		"connection reset",
		"broken pipe",
		"no route to host",
		"network is unreachable",
	}
	for _, pattern := range retryablePatterns {
		if strings.Contains(errStr, pattern) {
			return true
		}
	}
	return false
}
