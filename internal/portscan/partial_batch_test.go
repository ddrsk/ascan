package portscan

import (
	"ascan/internal/config"
	"ascan/internal/log"
	"ascan/internal/pipeline"
	"errors"
	"io"
	"testing"
	"time"
)

func TestInterruptedBatchCheckpointsItsStart(t *testing.T) {
	db := newTestDB(t)
	id, err := db.CreateScan("partial-batch", "127.0.0.1", "{}")
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultConfig()
	cfg.Ports = []int{61001, 61002, 61003, 61004, 61005, 61006, 61007, 61008}
	cfg.Threads = 1
	cfg.RateLimit = 1
	cfg.Timeout = 20 * time.Millisecond
	cfg.GlobalTimeout = 120 * time.Millisecond
	ctx := &pipeline.Context{Config: cfg, Logger: log.New("ERROR", true, true, io.Discard), Store: db, ScanID: id, AliveHosts: []string{"127.0.0.1"}}
	err = NewStage().Run(ctx)
	if !errors.Is(err, pipeline.ErrStageTimeout) {
		t.Fatalf("got %v, want timeout", err)
	}
	rs := LoadResumeState(db, id)
	if rs == nil {
		t.Fatal("missing resume checkpoint")
	}
	if rs.CompletedTasks != 0 || rs.IterHostIdx != 0 || rs.IterPortIdx != 0 || rs.Batch != 0 {
		t.Fatalf("interrupted batch advanced checkpoint: %+v", rs)
	}
}
