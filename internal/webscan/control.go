package webscan

import (
	"context"
	"time"

	"ascan/internal/pipeline"
)

func cancellableStageContext(ctx *pipeline.Context, timeout ...time.Duration) (context.Context, <-chan error, func()) {
	base := context.Background()
	if ctx != nil {
		base = ctx.BaseContext()
	}
	var (
		runCtx context.Context
		cancel context.CancelFunc
	)
	if len(timeout) > 0 && timeout[0] > 0 {
		runCtx, cancel = context.WithTimeout(base, timeout[0])
	} else {
		runCtx, cancel = context.WithCancel(base)
	}
	done := make(chan struct{})
	errCh := make(chan error, 1)

	go func() {
		ticker := time.NewTicker(500 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-runCtx.Done():
				return
			case <-ticker.C:
				if ctx == nil {
					continue
				}
				if err := ctx.ControlError(); err != nil {
					select {
					case errCh <- err:
					default:
					}
					cancel()
					return
				}
			}
		}
	}()

	cleanup := func() {
		close(done)
		cancel()
	}
	return runCtx, errCh, cleanup
}

func stageControlError(errCh <-chan error) error {
	select {
	case err := <-errCh:
		return err
	default:
		return nil
	}
}
