package concurrency

/*
ratelimit.go - 扫描速率限制器

解决的问题：
- 无速率控制可能触发 IDS/IPS 告警
- 大规模扫描可能导致网络拥塞

设计原则：
- 令牌桶算法，平滑限速
- 非阻塞检查，不影响扫描性能
- 支持自适应调整
*/

import (
	"sync"
	"sync/atomic"
	"time"
)

// RateLimiter 速率限制器
type RateLimiter struct {
	mu         sync.Mutex
	rate       int64     // 每秒允许的请求数
	bucket     int64     // 当前令牌数
	maxBucket  int64     // 令牌桶最大容量
	lastRefill time.Time // 上次 refill 时间
	totalCalls int64     // 总调用次数
	dropped    int64     // 被丢弃的请求数
}

// NewRateLimiter 创建速率限制器
// rate: 每秒允许的请求数，0 表示不限制
func NewRateLimiter(rate int) *RateLimiter {
	if rate <= 0 {
		return &RateLimiter{rate: 0, maxBucket: 1 << 62}
	}
	return &RateLimiter{
		rate:       int64(rate),
		maxBucket:  int64(rate) * 2, // 令牌桶最大容量为 2 倍速率
		bucket:     int64(rate),     // 初始填充
		lastRefill: time.Now(),
	}
}

// Allow 检查是否允许请求（非阻塞）
func (rl *RateLimiter) Allow() bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	if rl.rate <= 0 {
		atomic.AddInt64(&rl.totalCalls, 1)
		return true // 不限制
	}

	now := time.Now()
	elapsed := now.Sub(rl.lastRefill)

	// refill 令牌
	if elapsed > 0 {
		newTokens := int64(elapsed.Seconds() * float64(rl.rate))
		if newTokens > 0 {
			atomic.AddInt64(&rl.bucket, newTokens)
			// 更新 lastRefill
			rl.lastRefill = now
			// 限制最大容量
			if atomic.LoadInt64(&rl.bucket) > rl.maxBucket {
				atomic.StoreInt64(&rl.bucket, rl.maxBucket)
			}
		}
	}

	// 尝试获取令牌
	if atomic.LoadInt64(&rl.bucket) > 0 {
		atomic.AddInt64(&rl.bucket, -1)
		atomic.AddInt64(&rl.totalCalls, 1)
		return true
	}

	atomic.AddInt64(&rl.dropped, 1)
	return false
}

// Wait 等待直到允许请求（阻塞）
func (rl *RateLimiter) Wait() {
	if rl.rate <= 0 {
		return
	}

	for !rl.Allow() {
		time.Sleep(time.Millisecond)
	}
}

// SetRate 动态调整速率
func (rl *RateLimiter) SetRate(rate int) {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	if rate <= 0 {
		atomic.StoreInt64(&rl.rate, 0)
		return
	}
	atomic.StoreInt64(&rl.rate, int64(rate))
	atomic.StoreInt64(&rl.maxBucket, int64(rate)*2)
}

// Stats 返回统计信息
func (rl *RateLimiter) Stats() RateStats {
	return RateStats{
		Rate:       atomic.LoadInt64(&rl.rate),
		Bucket:     atomic.LoadInt64(&rl.bucket),
		TotalCalls: atomic.LoadInt64(&rl.totalCalls),
		Dropped:    atomic.LoadInt64(&rl.dropped),
	}
}

// RateStats 速率统计
type RateStats struct {
	Rate       int64
	Bucket     int64
	TotalCalls int64
	Dropped    int64
}
