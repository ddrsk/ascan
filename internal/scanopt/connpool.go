package scanopt

/*
connpool.go - TCP 连接闸门（dial gate）与 DNS 缓存

解决的问题：
- 全端口扫描时并发拨号数失控，fd 耗尽
- DNS 查询延迟累积
- 资源耗尽类错误无退避重试依据

设计原则：
- ConnPool 是“并发连接数闸门”：Get 申请额度并拨号，Discard/Close 释放额度
- 短连接扫描（TCP 握手即断）场景下不缓存连接：复用已被对端半关闭的连接
  会把 open 误判为 closed，因此额度用完即弃
- 额度满时返回 ErrPoolFull（errors.Is 可判定），由调用方带退避重试
- 并发安全：互斥锁 + 原子操作
*/

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// ErrPoolFull 连接池已满（调用方可通过 errors.Is 判定后带退避重试）。
var ErrPoolFull = errors.New("connection pool full")

// ConnPool TCP 连接闸门：限制同时存在的出站连接数。
type ConnPool struct {
	mu       sync.Mutex
	conns    map[string]*pooledConn // addr -> 占用该额度的连接（用于 Cleanup 强制回收）
	maxConns int
	active   int64
	stats    PoolStats
}

// PoolStats 连接池统计
type PoolStats struct {
	Hits      int64 // 保留兼容（闸门模式下无复用命中，恒为 0）
	Misses    int64 // 新拨号次数
	Timeouts  int64 // 池满被拒次数
	Errors    int64 // 拨号错误次数
	Evictions int64 // 释放/丢弃连接次数
}

type pooledConn struct {
	conn      net.Conn
	createdAt time.Time
	lastUsed  time.Time
	useCount  int64
}

// NewConnPool 创建连接闸门，maxConns 为同时允许的最大出站连接数。
func NewConnPool(maxConns int) *ConnPool {
	if maxConns <= 0 {
		maxConns = 1000
	}
	return &ConnPool{
		conns:    make(map[string]*pooledConn),
		maxConns: maxConns,
	}
}

// Get 申请连接额度并拨号。
// 池满时返回包装后的 ErrPoolFull（可用 errors.Is 判定），不会阻塞等待。
func (p *ConnPool) Get(ctx context.Context, addr string, timeout time.Duration) (net.Conn, error) {
	if err := p.Acquire(ctx); err != nil {
		return nil, err
	}

	// 额度已占住：拨号失败在此释放，成功交由 Discard 释放
	atomic.AddInt64(&p.stats.Misses, 1)
	dialer := net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		p.Release()
		atomic.AddInt64(&p.stats.Errors, 1)
		return nil, err
	}

	p.mu.Lock()
	p.conns[addr] = &pooledConn{
		conn:      conn,
		createdAt: time.Now(),
		lastUsed:  time.Now(),
	}
	p.mu.Unlock()

	return conn, nil
}

// Acquire 仅申请一个连接额度（不拨号）。
// 供代理/接口绑定等由调用方自行拨号的路径使用：Acquire -> dial -> Release。
// 池满时返回 ErrPoolFull（errors.Is 可判定），不会阻塞等待。
func (p *ConnPool) Acquire(ctx context.Context) error {
	p.mu.Lock()
	if int(atomic.LoadInt64(&p.active)) >= p.maxConns {
		p.mu.Unlock()
		atomic.AddInt64(&p.stats.Timeouts, 1)
		return &net.OpError{Op: "pool", Net: "tcp", Err: ErrPoolFull}
	}
	atomic.AddInt64(&p.active, 1)
	p.mu.Unlock()
	return nil
}

// Release 释放一个连接额度（与 Acquire 配对；不关闭任何连接）。
func (p *ConnPool) Release() {
	atomic.AddInt64(&p.active, -1)
}

// Discard 连接用完归还：短连接扫描场景下直接关闭并释放额度。
func (p *ConnPool) Discard(conn net.Conn) {
	if conn != nil {
		_ = conn.Close()
	}
	atomic.AddInt64(&p.stats.Evictions, 1)
	atomic.AddInt64(&p.active, -1)
}

// Close 关闭连接池：强制关闭仍在登记表中的连接并清零额度。
// 调用方持有但未 Discard 的连接不在此列（其额度在 Discard 时释放）。
func (p *ConnPool) Close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for addr, pc := range p.conns {
		if pc != nil && pc.conn != nil {
			pc.conn.Close()
		}
		delete(p.conns, addr)
	}
	atomic.StoreInt64(&p.active, 0)
}

// Stats 返回统计信息
func (p *ConnPool) Stats() PoolStats {
	return PoolStats{
		Hits:      atomic.LoadInt64(&p.stats.Hits),
		Misses:    atomic.LoadInt64(&p.stats.Misses),
		Timeouts:  atomic.LoadInt64(&p.stats.Timeouts),
		Errors:    atomic.LoadInt64(&p.stats.Errors),
		Evictions: atomic.LoadInt64(&p.stats.Evictions),
	}
}

// Active 连接池中活跃连接数（当前占用的额度）
func (p *ConnPool) Active() int {
	return int(atomic.LoadInt64(&p.active))
}

// MaxConns 返回允许的最大并发连接数
func (p *ConnPool) MaxConns() int {
	return p.maxConns
}

// Cleanup 兼容保留：闸门模式下连接随用随弃，无空闲连接可清理。
// 仅为不破坏既有调用方（runPortBatches 定时清理 goroutine）而保留。
func (p *ConnPool) Cleanup(maxIdleTime time.Duration) {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	for addr, pc := range p.conns {
		// 登记表中存在即说明该连接从未被 Discard（泄漏），超时后强制回收
		if pc != nil && pc.conn != nil && now.Sub(pc.createdAt) > maxIdleTime {
			pc.conn.Close()
			delete(p.conns, addr)
			atomic.AddInt64(&p.active, -1)
			atomic.AddInt64(&p.stats.Evictions, 1)
		}
	}
}

// =============================================================================
// DNS 缓存
// =============================================================================

// DNSCache DNS 查询缓存
type DNSCache struct {
	mu      sync.RWMutex
	entries map[string]*dnsEntry
	maxSize int
	ttl     time.Duration
}

type dnsEntry struct {
	addresses []string
	createdAt time.Time
}

// NewDNSCache 创建 DNS 缓存
func NewDNSCache(maxSize int, ttl time.Duration) *DNSCache {
	if maxSize <= 0 {
		maxSize = 10000
	}
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	return &DNSCache{
		entries: make(map[string]*dnsEntry, maxSize),
		maxSize: maxSize,
		ttl:     ttl,
	}
}

// Lookup 查询 DNS 并缓存结果
func (c *DNSCache) Lookup(host string) ([]string, error) {
	// 先查缓存
	c.mu.RLock()
	if entry, ok := c.entries[host]; ok {
		if time.Since(entry.createdAt) < c.ttl {
			c.mu.RUnlock()
			return entry.addresses, nil
		}
	}
	c.mu.RUnlock()

	// 缓存未命中或过期，执行 DNS 查询
	addrs, err := net.LookupHost(host)
	if err != nil {
		return nil, err
	}

	// 写入缓存
	c.mu.Lock()
	// 检查容量
	if len(c.entries) >= c.maxSize {
		c.evictOldest()
	}
	c.entries[host] = &dnsEntry{
		addresses: addrs,
		createdAt: time.Now(),
	}
	c.mu.Unlock()

	return addrs, nil
}

// evictOldest 淘汰最旧的缓存条目
func (c *DNSCache) evictOldest() {
	var oldestKey string
	var oldestTime time.Time
	for key, entry := range c.entries {
		if oldestKey == "" || entry.createdAt.Before(oldestTime) {
			oldestKey = key
			oldestTime = entry.createdAt
		}
	}
	if oldestKey != "" {
		delete(c.entries, oldestKey)
	}
}

// Size 缓存条目数
func (c *DNSCache) Size() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.entries)
}

// Clear 清空缓存
func (c *DNSCache) Clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries = make(map[string]*dnsEntry, c.maxSize)
}
