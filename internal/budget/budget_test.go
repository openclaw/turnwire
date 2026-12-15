package budget

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/openclaw/turnwire/internal/securestore"
	"github.com/openclaw/turnwire/internal/testutil"
)

func TestCounterPersistsAcrossRestartAndClockRollback(t *testing.T) {
	dir := filepath.Join(testutil.PrivateTempDir(t), "state")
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

func TestUnrepresentableRolloverKeepsCounterReadable(t *testing.T) {
	dir := filepath.Join(testutil.PrivateTempDir(t), "state")
	open := func() *Counter {
		t.Helper()
		c, err := Open(dir, "test", 1, time.Nanosecond)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	c := open()
	start := time.Unix(0, 0)
	if ok, err := c.Take(start); !ok || err != nil {
		t.Fatalf("initial take = %v, %v", ok, err)
	}
	future := time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)
	if ok, err := c.Take(future); ok || err == nil {
		t.Fatalf("unrepresentable rollover = %v, %v", ok, err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	c = open()
	if ok, err := c.Take(start); ok || err != nil {
		t.Fatalf("original debit after reopen = %v, %v", ok, err)
	}
	if ok, err := c.Take(future.Add(-time.Nanosecond)); !ok || err != nil {
		t.Fatalf("last representable rollover = %v, %v", ok, err)
	}
}

func TestFailedRolloverDoesNotRefundPreviousWindow(t *testing.T) {
	dir := filepath.Join(testutil.PrivateTempDir(t), "state")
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

func TestOpenRejectsAmbiguousOrMissingUsage(t *testing.T) {
	const prefix = `{"window_started_at":"2025-01-01T00:00:00Z"`
	for _, fields := range []string{"", `,"used":null`, `,"used":5,"USED":0`, `,"used":5,"\u0075sed":0`} {
		dir := filepath.Join(testutil.PrivateTempDir(t), "state")
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "budget-test.json"), []byte(prefix+fields+"}"), 0600); err != nil {
			t.Fatal(err)
		}
		c, err := Open(dir, "test", 5, time.Hour)
		if err == nil {
			c.Close()
			t.Errorf("loaded ambiguous or incomplete usage %q", fields)
		}
	}
}

func TestVisibleRolloverDoesNotFundEarlierWindowAfterRestart(t *testing.T) {
	dir := filepath.Join(testutil.PrivateTempDir(t), "state")
	c, err := Open(dir, "test", 2, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Unix(3600, 0)
	for _, now := range []time.Time{start, start, start.Add(time.Hour)} {
		if ok, err := c.Take(now); !ok || err != nil {
			t.Fatalf("take: %v, %v", ok, err)
		}
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	// This disk image is also possible when rename succeeds and the final
	// directory sync fails before the rollover call acknowledges its charge.
	c, err = Open(dir, "test", 2, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if ok, err := c.Take(start); ok || err != nil {
		t.Fatalf("rollback: %v, %v", ok, err)
	}
	if ok, err := c.Take(start.Add(time.Hour)); !ok || err != nil {
		t.Fatalf("clock caught up: %v, %v", ok, err)
	}
}

type unconfirmedWrite struct{ counterStore }

func (s unconfirmedWrite) Replace(name string, data []byte) error {
	if err := s.counterStore.Replace(name, data); err != nil {
		return err
	}
	return securestore.ErrPublishedNotSynced
}

func TestVisibleDebitRefusesLiveAndReopenedRetries(t *testing.T) {
	for _, reopen := range []bool{false, true} {
		dir := filepath.Join(testutil.PrivateTempDir(t), "state")
		open := func() *Counter {
			c, err := Open(dir, "test", 1, time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { c.Close() })
			return c
		}
		c := open()
		start := time.Unix(0, 0)
		if ok, err := c.Take(start); !ok || err != nil {
			t.Fatalf("first take: %v, %v", ok, err)
		}
		store := c.store
		c.store = unconfirmedWrite{store}
		if ok, err := c.Take(start.Add(time.Hour)); ok || !errors.Is(err, securestore.ErrPublishedNotSynced) {
			t.Fatalf("unconfirmed rollover: %v, %v", ok, err)
		}
		c.store = store
		if reopen {
			if err := c.Close(); err != nil {
				t.Fatal(err)
			}
			c = open()
		}
		for _, now := range []time.Time{start, start.Add(time.Hour)} {
			if ok, err := c.Take(now); ok || err != nil {
				t.Fatalf("reopen=%t retry at %v: %v, %v", reopen, now, ok, err)
			}
		}
		if ok, err := c.Take(start.Add(2 * time.Hour)); !ok || err != nil {
			t.Fatalf("next window: %v, %v", ok, err)
		}
	}
}
