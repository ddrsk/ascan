package store

import (
	"path/filepath"
	"testing"
)

func TestUpdateScanStatusOnlySetsEndTimeForTerminalStates(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "status.db")
	db, err := Open(dbPath)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer db.Close()

	id, err := db.CreateScan("proj", "10.0.0.1", "")
	if err != nil {
		t.Fatalf("create: %v", err)
	}

	if err := db.UpdateScanStatus(id, "paused", 1, 2, 3); err != nil {
		t.Fatalf("pause: %v", err)
	}
	rec, err := db.GetScan(id)
	if err != nil {
		t.Fatalf("get paused scan: %v", err)
	}
	if !rec.EndTime.IsZero() {
		t.Fatalf("paused scan EndTime = %v, want zero", rec.EndTime)
	}

	if err := db.UpdateScanStatus(id, "completed", 1, 2, 3); err != nil {
		t.Fatalf("complete: %v", err)
	}
	rec, err = db.GetScan(id)
	if err != nil {
		t.Fatalf("get completed scan: %v", err)
	}
	if rec.EndTime.IsZero() {
		t.Fatal("completed scan EndTime is zero")
	}
	id, err = db.CreateScan("partial", "127.0.0.1", "")
	if err != nil {
		t.Fatal(err)
	}
	if err = db.UpdateScanStatus(id, "partial", 1, 2, 0); err != nil {
		t.Fatal(err)
	}
	rec, err = db.GetScan(id)
	if err != nil || rec.EndTime.IsZero() || rec.Status != "partial" {
		t.Fatal("partial scan must be terminal with an end time")
	}
}
