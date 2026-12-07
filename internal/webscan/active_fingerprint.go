package webscan

import (
	"context"
	"sync/atomic"
	"time"

	"ascan/internal/concurrency"
	"ascan/internal/config"
	"ascan/internal/webscan/fingerprint"
)

// activeFingerprintController 将主动路径请求与普通 Web 探测隔离，单独控制并发和速率。
type activeFingerprintController struct {
	enabled bool
	budget  int
	sem     chan struct{}
	limiter *concurrency.RateLimiter

	requests atomic.Int64
	hits     atomic.Int64
	errors   atomic.Int64
	timeouts atomic.Int64
}

func newActiveFingerprintController(cfg *config.ScanConfig) *activeFingerprintController {
	controller := &activeFingerprintController{}
	if cfg == nil || !cfg.EnableActiveFingerprint || cfg.FingerprintRequestBudget <= 0 {
		return controller
	}
	workers := cfg.FingerprintRequestConcurrency
	if workers <= 0 {
		workers = 4
	}
	if workers > 16 {
		workers = 16
	}
	controller.enabled = true
	controller.budget = cfg.FingerprintRequestBudget
	controller.sem = make(chan struct{}, workers)
	if cfg.FingerprintRequestRate > 0 {
		controller.limiter = concurrency.NewRateLimiter(cfg.FingerprintRequestRate)
	}
	return controller
}

func (c *activeFingerprintController) request(ctx context.Context, baseURL string, request fingerprint.ActiveRequest, cfg *config.ScanConfig) ([]byte, string, error) {
	if c == nil || !c.enabled {
		return nil, "", context.Canceled
	}
	select {
	case <-ctx.Done():
		return nil, "", ctx.Err()
	case c.sem <- struct{}{}:
	}
	defer func() { <-c.sem }()

	if !waitFingerprintRate(ctx, c.limiter) {
		return nil, "", ctx.Err()
	}
	c.requests.Add(1)
	body, headers, err := probeFingerprintPath(ctx, baseURL, request.Path, cfg)
	if err != nil {
		c.errors.Add(1)
		if isWebTimeoutError(err) {
			c.timeouts.Add(1)
		}
	}
	return body, headers, err
}

func (c *activeFingerprintController) addHits(count int) {
	if c != nil && count > 0 {
		c.hits.Add(int64(count))
	}
}

func (c *activeFingerprintController) stats() (requests, hits, errors, timeouts int64) {
	if c == nil {
		return 0, 0, 0, 0
	}
	return c.requests.Load(), c.hits.Load(), c.errors.Load(), c.timeouts.Load()
}

func waitFingerprintRate(ctx context.Context, limiter *concurrency.RateLimiter) bool {
	if limiter == nil {
		return true
	}
	for {
		if limiter.Allow() {
			return true
		}
		timer := time.NewTimer(2 * time.Millisecond)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			return false
		case <-timer.C:
		}
	}
}
