package budget

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCounterPersistsAcrossRestartAndClockRollback(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	now := time.Date(2026, 7, 5, 12, 0, 0, 0, time.UTC)
	first, err := Open(dir, "guard", 2, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	allowed, err := first.Take(now)
	if err != nil || !allowed {
		t.Fatalf("first take = %v, %v", allowed, err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	second, err := Open(dir, "guard", 2, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	allowed, err = second.Take(now.Add(-time.Minute))
	if err != nil || !allowed {
		t.Fatalf("rollback take = %v, %v", allowed, err)
	}
	allowed, err = second.Take(now)
	if err != nil || allowed {
		t.Fatalf("exhausted take = %v, %v", allowed, err)
	}
	allowed, err = second.Take(now.Add(time.Hour))
	if err != nil || !allowed {
		t.Fatalf("new-window take = %v, %v", allowed, err)
	}
}

func TestFailedRolloverDoesNotRefundPreviousWindow(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	c, err := Open(dir, "test", 1, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	now := time.Unix(3600, 0)
	if ok, err := c.Take(now); !ok || err != nil {
		t.Fatalf("initial take: %v, %v", ok, err)
	}
	// Simulate a filesystem that refuses the atomic replacement. The
	// exhausted counter file remains intact throughout the failed attempt.
	name := c.name
	c.name = "unreplaceable"
	if err := os.Mkdir(filepath.Join(dir, c.name), 0700); err != nil {
		t.Fatal(err)
	}
	if ok, err := c.Take(now.Add(time.Hour)); ok || err == nil {
		t.Fatalf("failed write: %v, %v", ok, err)
	}
	c.name = name
	if ok, err := c.Take(now); ok || err != nil {
		t.Fatalf("rollback after failed rollover: %v, %v", ok, err)
	}
	if ok, err := c.Take(now.Add(time.Hour)); !ok || err != nil {
		t.Fatalf("retry rollover: %v, %v", ok, err)
	}
}
