package concurrency

import (
	"context"
	"errors"
	"math"
	"net"
	"runtime"
	"sort"
	"strconv"
	"sync"
	"syscall"
	"time"
)

// NetworkProfile 网络探测结果
type NetworkProfile struct {
	Env       NetworkEnv
	RTTMin    time.Duration
	RTTMedian time.Duration
	RTTP95    time.Duration
	RTTStddev time.Duration
	LossRate  float64 // Compatibility name: unanswered TCP attempts, NOT measured packet loss.
	Samples   int
	Attempts  int
}

// RecommendConcurrency 根据探测结果推荐并发参数
// 返回 (target, ceiling)
//   - target: 推荐的目标并发数
//   - ceiling: 允许的最大并发数
//
// 如果用户显式指定了 threads，ceiling = 用户值，target 取 min(推荐值, 用户值)
// 如果用户未指定，target 和 ceiling 均为推荐值
func (p *NetworkProfile) RecommendConcurrency(userThreadNum int, explicit bool) (target, ceiling int) {
	if userThreadNum < 1 {
		userThreadNum = 1
	}
	// 基于网络环境的缩放因子
	var factor float64
	switch p.Env {
	case EnvLAN:
		factor = 1.5
	case EnvWAN:
		factor = 1.0
	case EnvInternet:
		factor = 0.4
	case EnvSlow:
		factor = 0.15
	default:
		factor = 1.0
	}
	// A filtered port need not reply at all. Only response latency is evidence
	// for initial network speed; a long tail warrants moderation, not starvation.
	if p.Samples > 0 && p.RTTMedian > 0 && p.RTTMedian < 50*time.Millisecond {
		if p.RTTP95 > 250*time.Millisecond {
			factor = 0.5
		} else if factor < 1 {
			factor = 1
		}
	}

	recommended := int(float64(userThreadNum) * factor)
	if recommended < 10 {
		recommended = 10
	}

	if explicit {
		ceiling = userThreadNum
		target = recommended
		if target > ceiling {
			target = ceiling
		}
	} else {
		target = recommended
		ceiling = recommended
	}
	return
}

// probePorts 探测用的端口列表（高响应率的常见端口）
var probePorts = []int{80, 443, 22, 445, 8080, 3389, 21, 8443}

// ProbeNetwork 探测目标网络环境
// 从 hosts 中抽样，用低并发 TCP 连接测量 RTT 和丢包率
// 整个过程控制在数秒内完成
func ProbeNetwork(ctx context.Context, hosts []string, dialTimeout time.Duration) *NetworkProfile {
	if len(hosts) == 0 {
		return defaultProfile()
	}

	// 抽样：均匀分布，最多 10 个
	samples := pickSamples(hosts, 10)
	if dialTimeout <= 0 {
		dialTimeout = 3 * time.Second
	}
	if dialTimeout > time.Second {
		dialTimeout = time.Second
	}
	if dialTimeout < 500*time.Millisecond {
		dialTimeout = 500 * time.Millisecond
	}

	var (
		mu       sync.Mutex
		rtts     []time.Duration
		failures int
		total    int
	)

	sem := make(chan struct{}, 10)
	var wg sync.WaitGroup

	for _, host := range samples {
		for _, port := range probePorts {
			select {
			case <-ctx.Done():
				goto done
			default:
			}

			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				goto done
			}
			total++
			wg.Add(1)

			go func(h string, p int) {
				defer func() { <-sem; wg.Done() }()

				addr := net.JoinHostPort(h, strconv.Itoa(p))
				start := time.Now()
				dialer := net.Dialer{Timeout: dialTimeout}
				conn, err := dialer.DialContext(ctx, "tcp", addr)
				rtt := time.Since(start)

				mu.Lock()
				defer mu.Unlock()

				if err != nil {
					// 连接拒绝也是有效的 RTT 样本（说明对端可达）
					if isConnectionRefused(err) {
						rtts = append(rtts, rtt)
					}
					failures++
				} else {
					_ = conn.Close()
					rtts = append(rtts, rtt)
				}
			}(host, port)
		}
	}
done:
	wg.Wait()

	return classifyNetwork(rtts, failures, total)
}

func classifyNetwork(rtts []time.Duration, failures, total int) *NetworkProfile {
	if len(rtts) == 0 {
		profile := defaultProfile()
		profile.Attempts = total
		profile.RTTMedian = 0
		if total > 0 {
			profile.LossRate = 1
		}
		return profile
	}

	sort.Slice(rtts, func(i, j int) bool { return rtts[i] < rtts[j] })

	n := len(rtts)
	median := rtts[n/2]
	p95idx := int(float64(n) * 0.95)
	if p95idx >= n {
		p95idx = n - 1
	}
	p95 := rtts[p95idx]

	// 标准差
	var sum float64
	for _, r := range rtts {
		sum += float64(r)
	}
	mean := sum / float64(n)
	var variance float64
	for _, r := range rtts {
		d := float64(r) - mean
		variance += d * d
	}
	stddev := time.Duration(math.Sqrt(variance / float64(n)))

	// Response coverage cannot distinguish firewall filtering from packet loss.
	lossRate := 0.0
	if total > 0 {
		lossRate = 1.0 - float64(n)/float64(total)
	}
	if lossRate < 0 {
		lossRate = 0
	}

	// 分类
	env := classifyEnv(median, lossRate)

	return &NetworkProfile{
		Env:       env,
		RTTMin:    rtts[0],
		RTTMedian: median,
		RTTP95:    p95,
		RTTStddev: stddev,
		LossRate:  lossRate,
		Samples:   n,
		Attempts:  total,
	}
}

func classifyEnv(median time.Duration, _ float64) NetworkEnv {
	switch {
	case median < 5*time.Millisecond:
		return EnvLAN
	case median < 50*time.Millisecond:
		return EnvWAN
	case median < 200*time.Millisecond:
		return EnvInternet
	default:
		return EnvSlow
	}
}

func defaultProfile() *NetworkProfile {
	return &NetworkProfile{
		Env:       EnvWAN,
		RTTMedian: 10 * time.Millisecond,
		LossRate:  0,
		Samples:   0,
	}
}

// pickSamples 均匀抽样
func pickSamples(hosts []string, maxSamples int) []string {
	if maxSamples <= 0 {
		return nil
	}
	n := len(hosts)
	if n <= maxSamples {
		return hosts
	}
	step := n / maxSamples
	samples := make([]string, 0, maxSamples)
	for i := 0; i < n && len(samples) < maxSamples; i += step {
		samples = append(samples, hosts[i])
	}
	return samples
}

func isConnectionRefused(err error) bool {
	return IsConnectionRefused(err)
}

func IsConnectionRefused(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, syscall.ECONNREFUSED) || (runtime.GOOS == "windows" && errors.Is(err, syscall.Errno(10061))) || containsFold(err.Error(), "refused")
}

func containsFold(s, substr string) bool {
	return len(s) >= len(substr) && containsIgnoreCase(s, substr)
}

func containsIgnoreCase(s, substr string) bool {
	s = toLower(s)
	substr = toLower(substr)
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}

func toLower(s string) string {
	b := make([]byte, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		b[i] = c
	}
	return string(b)
}
