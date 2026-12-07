package concurrency

/*
fingerprint.go - 扫描指纹清除

解决的问题：
- 固定的扫描特征可被识别为扫描工具
- 可能触发 IDS/IPS 告警

设计原则：
- 随机化 User-Agent
- 随机化扫描间隔（Jitter）
- 随机化端口顺序
- 降低被识别的风险
*/

import (
	"math/rand"
	"sync"
	"time"
)

// UserAgents 常见浏览器 User-Agent 列表
var UserAgents = []string{
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15",
	"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/118.0.0.0 Safari/537.36",
	"Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0",
}

// FingerprintManager 指纹管理器
type FingerprintManager struct {
	mu           sync.RWMutex
	currentUA    string
	lastRotate   time.Time
	rotateInterval time.Duration
	jitterMin    time.Duration
	jitterMax    time.Duration
}

// NewFingerprintManager 创建指纹管理器
func NewFingerprintManager() *FingerprintManager {
	return &FingerprintManager{
		currentUA:      RandomUserAgent(),
		lastRotate:     time.Now(),
		rotateInterval: 5 * time.Minute,
		jitterMin:      10 * time.Millisecond,
		jitterMax:      100 * time.Millisecond,
	}
}

// GetUserAgent 获取当前 User-Agent
func (fm *FingerprintManager) GetUserAgent() string {
	fm.mu.RLock()
	defer fm.mu.RUnlock()

	// 检查是否需要轮换
	if time.Since(fm.lastRotate) > fm.rotateInterval {
		fm.mu.RUnlock()
		fm.mu.Lock()
		fm.currentUA = RandomUserAgent()
		fm.lastRotate = time.Now()
		fm.mu.Unlock()
		fm.mu.RLock()
	}

	return fm.currentUA
}

// GetJitter 获取随机延迟
func (fm *FingerprintManager) GetJitter() time.Duration {
	return fm.jitterMin + time.Duration(rand.Int63n(int64(fm.jitterMax-fm.jitterMin)))
}

// ShufflePorts 随机打乱端口顺序
func ShufflePorts(ports []int) []int {
	shuffled := make([]int, len(ports))
	copy(shuffled, ports)
	rand.Shuffle(len(shuffled), func(i, j int) {
		shuffled[i], shuffled[j] = shuffled[j], shuffled[i]
	})
	return shuffled
}

// RandomUserAgent 随机选择 User-Agent
func RandomUserAgent() string {
	return UserAgents[rand.Intn(len(UserAgents))]
}
