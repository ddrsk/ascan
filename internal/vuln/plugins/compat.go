package Plugins

/*
compat.go - Common/ 兼容层

解决的问题：
- 55 个插件仍依赖 Common/ 全局变量
- 直接迁移所有插件工作量太大

设计原则：
- 提供与 Common/ 相同的 API
- 内部从 PluginContext 读取配置
- 逐步迁移插件时只需替换 import
*/

import (
	"ascan/Common"
	"ascan/internal/config"
	"ascan/internal/vuln"
	"encoding/hex"
	"net"
	"time"
)

// PluginConfig 插件配置访问器
// 提供与 Common/ 相同的接口，但从 ScanConfig 读取
type PluginConfig struct {
	cfg *config.ScanConfig
}

// NewPluginConfig 创建插件配置访问器
func NewPluginConfig(cfg *config.ScanConfig) *PluginConfig {
	return &PluginConfig{cfg: cfg}
}

// Timeout 获取超时时间（秒）
func (p *PluginConfig) Timeout() int64 {
	return int64(p.cfg.Timeout.Seconds())
}

// GlobalTimeout 获取全局超时时间（秒）
func (p *PluginConfig) GlobalTimeout() int64 {
	return int64(p.cfg.GlobalTimeout.Seconds())
}

// ModuleThreadNum 获取模块线程数
func (p *PluginConfig) ModuleThreadNum() int {
	return p.cfg.ModuleThreads
}

// MaxRetries 获取最大重试次数
func (p *PluginConfig) MaxRetries() int {
	return p.cfg.MaxRetries
}

// DisableBrute 是否禁用暴破
func (p *PluginConfig) DisableBrute() bool {
	return p.cfg.DisableBrute
}

// Passwords 获取密码列表
func (p *PluginConfig) Passwords() []string {
	return p.cfg.Passwords
}

// Userdict 获取用户名字典
func (p *PluginConfig) Userdict(protocol string) []string {
	if users, ok := p.cfg.Usernames[protocol]; ok {
		return users
	}
	return nil
}

// Domain 获取域名
func (p *PluginConfig) Domain() string {
	return p.cfg.Domain
}

// SSHKeyPath 获取 SSH 密钥路径
func (p *PluginConfig) SSHKeyPath() string {
	return p.cfg.SSHKeyPath
}

// PocPath 获取 POC 路径
func (p *PluginConfig) PocPath() string {
	return p.cfg.PocPath
}

// PocName 获取 POC 名称
func (p *PluginConfig) PocName() string {
	return p.cfg.PocName
}

// PocNum 获取 POC 并发数
func (p *PluginConfig) PocNum() int {
	return p.cfg.PocNum
}

// PocFull 是否完整 POC 扫描
func (p *PluginConfig) PocFull() bool {
	return p.cfg.PocFull
}

// DnsLog 是否使用 DnsLog
func (p *PluginConfig) DnsLog() bool {
	return p.cfg.DnsLog
}

// UserAgent 获取 User-Agent
func (p *PluginConfig) UserAgent() string {
	return p.cfg.UserAgent
}

// Cookie 获取 Cookie
func (p *PluginConfig) Cookie() string {
	return p.cfg.Cookie
}

// RedisFile 获取 Redis 文件
func (p *PluginConfig) RedisFile() string {
	return p.cfg.RedisFile
}

// RedisShell 获取 Redis Shell
func (p *PluginConfig) RedisShell() string {
	return p.cfg.RedisShell
}

// DisableRedis 是否禁用 Redis
func (p *PluginConfig) DisableRedis() bool {
	return p.cfg.DisableRedis
}

// RedisWritePath 获取 Redis 写入路径
func (p *PluginConfig) RedisWritePath() string {
	return p.cfg.RedisWritePath
}

// RedisWriteContent 获取 Redis 写入内容
func (p *PluginConfig) RedisWriteContent() string {
	return p.cfg.RedisWriteContent
}

// RedisWriteFile 获取 Redis 写入文件
func (p *PluginConfig) RedisWriteFile() string {
	return p.cfg.RedisWriteFile
}

// Shellcode 获取 Shellcode
func (p *PluginConfig) Shellcode() string {
	return p.cfg.Shellcode
}

// Language 获取语言设置
func (p *PluginConfig) Language() string {
	return p.cfg.Language
}

// SyncToCommon 将配置同步到 Common/ 全局变量（过渡期使用）
func SyncToCommon(cfg *config.ScanConfig) {
	Common.Timeout = int64(cfg.Timeout.Seconds())
	Common.GlobalTimeout = int64(cfg.GlobalTimeout.Seconds())
	Common.ModuleThreadNum = cfg.ModuleThreads
	Common.MaxRetries = cfg.MaxRetries
	Common.DisableBrute = cfg.DisableBrute
	Common.Domain = cfg.Domain
	Common.SshKeyPath = cfg.SSHKeyPath

	if len(cfg.Passwords) > 0 {
		Common.Passwords = cfg.Passwords
	}
	if cfg.Usernames != nil {
		Common.Userdict = cfg.Usernames
	}

	// NTLM 哈希认证（SMB2 哈希爆破依赖）：cfg.Hashes 为原始 16 字节 NTLM 哈希，
	// 与 Common.HashBytes 的二进制格式一致；HashValue 供插件日志展示。
	Common.HashBytes = cfg.Hashes
	if len(cfg.Hashes) > 0 {
		Common.HashValue = hex.EncodeToString(cfg.Hashes[0])
	} else {
		Common.HashValue = ""
	}

	Common.PocPath = cfg.PocPath
	Common.Pocinfo.PocName = cfg.PocName
	Common.PocNum = cfg.PocNum
	Common.PocFull = cfg.PocFull
	Common.DnsLog = cfg.DnsLog
	if cfg.UserAgent != "" {
		Common.UserAgent = cfg.UserAgent
	}

	Common.RedisFile = cfg.RedisFile
	Common.RedisShell = cfg.RedisShell
	Common.DisableRedis = cfg.DisableRedis
	Common.RedisWritePath = cfg.RedisWritePath
	Common.RedisWriteContent = cfg.RedisWriteContent
	Common.RedisWriteFile = cfg.RedisWriteFile
	Common.Shellcode = cfg.Shellcode
}

// EnsureSync 确保配置已同步到 Common/（供旧插件使用）
func EnsureSync(cfg *config.ScanConfig) {
	SyncToCommon(cfg)
}

// =============================================================================
// P3-5: 插件迁移辅助 — 从 Common/* 全局变量迁移到 PluginContext
// =============================================================================

// PluginContextAccessor 提供从 PluginContext 访问配置的统一接口
// 迁移插件时使用此接口替代 Common.* 全局变量
type PluginContextAccessor struct {
	ctx *vuln.PluginContext
}

// NewAccessor 创建 PluginContext 访问器
func NewAccessor(ctx *vuln.PluginContext) *PluginContextAccessor {
	return &PluginContextAccessor{ctx: ctx}
}

// Host 获取目标主机
func (a *PluginContextAccessor) Host() string { return a.ctx.Target.Host }

// Port 获取目标端口
func (a *PluginContextAccessor) Port() int { return a.ctx.Target.Port }

// Timeout 获取超时时间
func (a *PluginContextAccessor) Timeout() time.Duration { return a.ctx.Config.Timeout }

// GlobalTimeout 获取全局超时
func (a *PluginContextAccessor) GlobalTimeout() time.Duration { return a.ctx.Config.GlobalTimeout }

// ModuleThreads 获取模块线程数
func (a *PluginContextAccessor) ModuleThreads() int { return a.ctx.Config.ModuleThreads }

// MaxRetries 获取最大重试次数
func (a *PluginContextAccessor) MaxRetries() int { return a.ctx.Config.MaxRetries }

// DisableBrute 是否禁用暴破
func (a *PluginContextAccessor) DisableBrute() bool { return a.ctx.Config.DisableBrute }

// Passwords 获取密码列表
func (a *PluginContextAccessor) Passwords() []string { return a.ctx.Config.Passwords }

// Userdict 获取用户名字典
func (a *PluginContextAccessor) Userdict(protocol string) []string {
	if users, ok := a.ctx.Config.Usernames[protocol]; ok {
		return users
	}
	return nil
}

// SaveVuln 保存漏洞结果
func (a *PluginContextAccessor) SaveVuln(host string, port int, vulnType, detail string) {
	vuln.SaveVuln(a.ctx, host, port, vulnType, detail)
}

// LogDebug 记录调试日志
func (a *PluginContextAccessor) LogDebug(msg string) {
	if a.ctx.Logger != nil {
		a.ctx.Logger.Debugf("%s", msg)
	}
}

// LogInfo 记录信息日志
func (a *PluginContextAccessor) LogInfo(msg string) {
	if a.ctx.Logger != nil {
		a.ctx.Logger.Infof("%s", msg)
	}
}

// LogBase 记录基础日志
func (a *PluginContextAccessor) LogBase(msg string) {
	if a.ctx.Logger != nil {
		a.ctx.Logger.Basef("%s", msg)
	}
}

// LogSuccess 记录成功日志
func (a *PluginContextAccessor) LogSuccess(msg string) {
	if a.ctx.Logger != nil {
		a.ctx.Logger.Successf("%s", msg)
	}
}

// LogError 记录错误日志
func (a *PluginContextAccessor) LogError(msg string) {
	if a.ctx.Logger != nil {
		a.ctx.Logger.Errorf("%s", msg)
	}
}

// GetTimeout 获取 Common/ 超时（供旧插件使用）
func GetTimeout() time.Duration {
	return time.Duration(Common.Timeout) * time.Second
}

// GetGlobalTimeout 获取 Common/ 全局超时（供旧插件使用）
func GetGlobalTimeout() time.Duration {
	return time.Duration(Common.GlobalTimeout) * time.Second
}

// WrapperTcpWithTimeout 包装 net.DialTimeout（供旧插件使用）
func WrapperTcpWithTimeout(network, addr string, timeout time.Duration) (net.Conn, error) {
	return net.DialTimeout(network, addr, timeout)
}

// CheckErrs 检查是否为需要重试的错误（供旧插件使用）
func CheckErrs(err error) error {
	return Common.CheckErrs(err)
}

// LogDebug 记录调试日志（供旧插件使用）
func LogDebug(msg string) {
	Common.LogDebug(msg)
}

// LogInfo 记录信息日志（供旧插件使用）
func LogInfo(msg string) {
	Common.LogInfo(msg)
}

// LogSuccess 记录成功日志（供旧插件使用）
func LogSuccess(msg string) {
	Common.LogSuccess(msg)
}

// LogError 记录错误日志（供旧插件使用）
func LogError(msg string) {
	Common.LogError(msg)
}

// LogBase 记录基础日志（供旧插件使用）
func LogBase(msg string) {
	Common.LogBase(msg)
}

// SaveResult 保存扫描结果（供旧插件使用）
func SaveResult(result *Common.ScanResult) {
	Common.SaveResult(result)
}

// HostInfo 主机信息（供旧插件使用）
type HostInfo = Common.HostInfo

// ScanResult 扫描结果（供旧插件使用）
type ScanResult = Common.ScanResult

// 结果类型常量（供旧插件使用）
const (
	HOST    = Common.HOST
	PORT    = Common.PORT
	SERVICE = Common.SERVICE
	VULN    = Common.VULN
)
