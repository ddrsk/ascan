package webscan

import (
	"fmt"
	"sync/atomic"
	"time"

	"ascan/internal/pipeline"
	"ascan/internal/store"
)

func webStageTimeout(ctx *pipeline.Context, targets, workers int) time.Duration {
	timeout := defaultProbeRTT
	if ctx != nil && ctx.Config != nil && ctx.Config.WebTimeout > 0 {
		timeout = ctx.Config.WebTimeout
	}
	if workers <= 0 {
		workers = 1
	}
	batches := (targets + workers - 1) / workers
	if batches < 1 {
		batches = 1
	}
	budget := timeout*time.Duration(batches)*2 + 10*time.Second
	if ctx != nil && ctx.Config != nil && ctx.Config.EnableActiveFingerprint && ctx.Config.FingerprintRequestBudget > 0 {
		activeWorkers := ctx.Config.FingerprintRequestConcurrency
		if activeWorkers <= 0 {
			activeWorkers = 4
		}
		activeRequests := targets * ctx.Config.FingerprintRequestBudget
		activeBatches := (activeRequests + activeWorkers - 1) / activeWorkers
		budget += timeout * time.Duration(activeBatches)
	}
	if budget < 30*time.Second {
		budget = 30 * time.Second
	}
	if budget > 30*time.Minute {
		budget = 30 * time.Minute
	}
	if ctx != nil && ctx.Config != nil && ctx.Config.GlobalTimeout > 0 && ctx.Config.GlobalTimeout < budget {
		return ctx.Config.GlobalTimeout
	}
	return budget
}

func startWebProgressLogger(ctx *pipeline.Context, done <-chan struct{}, total int64, completed, identified, failed, timeouts *int64, workers int) {
	interval := 10 * time.Second
	if ctx != nil && ctx.Config != nil && ctx.Config.ShowProgress {
		interval = 3 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-done:
			return
		case <-ticker.C:
			doneCount := atomic.LoadInt64(completed)
			msg := fmt.Sprintf("web scan progress: %d/%d identified=%d failed=%d timeout=%d",
				doneCount, total, atomic.LoadInt64(identified), atomic.LoadInt64(failed), atomic.LoadInt64(timeouts))
			saveWebProgress(ctx, "running", total, doneCount, atomic.LoadInt64(identified), atomic.LoadInt64(failed), atomic.LoadInt64(timeouts), workers, msg)
			if ctx != nil && ctx.Logger != nil && ctx.Config.ShowProgress {
				ctx.Logger.Base(msg)
			}
			if doneCount >= total {
				return
			}
		}
	}
}

func saveWebProgress(ctx *pipeline.Context, status string, total, completed, identified, failed, timeouts int64, workers int, message string) {
	if ctx == nil || ctx.Store == nil || ctx.ScanID <= 0 {
		return
	}
	_ = ctx.Store.UpsertProgress(&store.ProgressRecord{
		ScanID:     ctx.ScanID,
		Stage:      "WebScan",
		Status:     status,
		Total:      total,
		Completed:  completed,
		OpenPorts:  identified,
		Errors:     failed,
		Timeouts:   timeouts,
		Batch:      1,
		TotalBatch: 1,
		Workers:    workers,
		Message:    message,
		UpdatedAt:  time.Now(),
	})
}

func saveWebCheckpoint(ctx *pipeline.Context, completed, total, identified, failed, timeouts int64, workers int) {
	if ctx == nil || ctx.Store == nil || ctx.ScanID <= 0 {
		return
	}
	state := map[string]any{
		"completed":  completed,
		"total":      total,
		"identified": identified,
		"failed":     failed,
		"timeouts":   timeouts,
		"workers":    workers,
	}
	_ = ctx.Store.SaveCheckpoint(ctx.ScanID, "WebScan",
		map[string]any{"completed": completed},
		map[string]any{"remaining": total - completed},
		state)
}

func logWebScan(ctx *pipeline.Context, level, message string) {
	if ctx == nil || ctx.Store == nil || ctx.ScanID <= 0 || message == "" {
		return
	}
	_ = ctx.Store.AddLog(ctx.ScanID, level, "WebScan", message)
}
