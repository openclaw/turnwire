// Package budget provides durable fail-closed fixed-window accounting.
package budget

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/openclaw/turnwire/internal/securestore"
	"github.com/openclaw/turnwire/internal/strictjson"
)

type state struct {
	WindowStartedAt string `json:"window_started_at"`
	Used            int    `json:"used"`
	RolledOver      bool   `json:"rolled_over,omitempty"`
}

type counterStore interface {
	Replace(string, []byte) error
	Close() error
}

// Counter persists every admitted operation before returning success. A
// corrupt or unwritable counter fails closed instead of granting a fresh
// process-local allowance.
type Counter struct {
	mu     sync.Mutex
	store  counterStore
	name   string
	limit  int
	window time.Duration
	state  state
}

// Open loads a durable counter from an owner-only state directory.
func Open(dir, name string, limit int, window time.Duration) (*Counter, error) {
	return OpenFrom(func() (*securestore.Store, error) {
		return securestore.Open(dir, true, "budget directory")
	}, name, limit, window)
}

// OpenFrom opens one owned directory handle for the lifetime of the counter.
// The endpoint supplies its locked audit directory as the source.
func OpenFrom(openState func() (*securestore.Store, error), name string, limit int, window time.Duration) (*Counter, error) {
	if openState == nil {
		return nil, errors.New("budget directory is required")
	}
	if name == "" || limit <= 0 || window <= 0 {
		return nil, errors.New("budget name, limit, and window are required")
	}
	store, err := openState()
	if err != nil {
		return nil, err
	}
	counter := &Counter{store: store, name: "budget-" + name + ".json", limit: limit, window: window}
	encoded, err := store.Read(counter.name)
	if errors.Is(err, os.ErrNotExist) {
		return counter, nil
	}
	if err != nil {
		_ = store.Close()
		return nil, fmt.Errorf("load %s budget: %w", name, err)
	}
	if err := strictjson.ValidateText(encoded); err != nil {
		_ = store.Close()
		return nil, fmt.Errorf("decode %s budget: %w", name, err)
	}
	if err := strictjson.ValidateUniqueKeys(encoded); err != nil {
		_ = store.Close()
		return nil, fmt.Errorf("decode %s budget: %w", name, err)
	}
	// Missing and null integers leave the destination unchanged. A stored
	// record must explicitly account for its usage, including an actual zero.
	counter.state.Used = -1
	if err := json.Unmarshal(encoded, &counter.state); err != nil {
		_ = store.Close()
		return nil, fmt.Errorf("decode %s budget: %w", name, err)
	}
	if counter.state.Used < 0 || counter.state.WindowStartedAt == "" {
		_ = store.Close()
		return nil, fmt.Errorf("decode %s budget: invalid state", name)
	}
	if _, err := time.Parse(time.RFC3339Nano, counter.state.WindowStartedAt); err != nil {
		_ = store.Close()
		return nil, fmt.Errorf("decode %s budget timestamp: %w", name, err)
	}
	return counter, nil
}

// Take durably charges one operation. Clock rollback preserves the existing
// window until wall time catches up, preventing restart or time manipulation
// from replenishing the allowance.
func (c *Counter) Take(now time.Time) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.store == nil {
		return false, errors.New("budget is closed")
	}
	now = now.UTC()
	next := c.state
	if next.WindowStartedAt != "" {
		started, err := time.Parse(time.RFC3339Nano, next.WindowStartedAt)
		if err != nil {
			return false, err
		}
		// A visible rename may survive an unsuccessful directory sync. After
		// reopening such a rollover, its new allowance must never fund a call
		// timestamped in the previous (possibly exhausted) window.
		if next.RolledOver && now.Before(started) {
			return false, nil
		}
		if now.Sub(started) >= c.window {
			next = state{RolledOver: true}
		}
	}
	if next.WindowStartedAt == "" {
		stamp, err := now.MarshalText()
		if err != nil {
			return false, err
		}
		next.WindowStartedAt = string(stamp)
	}
	if next.Used >= c.limit {
		return false, nil
	}
	next.Used++
	encoded, err := json.Marshal(next)
	if err != nil {
		return false, err
	}
	if err := c.store.Replace(c.name, encoded); err != nil {
		// A reopened counter will observe a successful rename even when
		// directory sync fails. Use that same debit for live retries.
		if errors.Is(err, securestore.ErrPublishedNotSynced) {
			c.state = next
		}
		return false, fmt.Errorf("persist budget: %w", err)
	}
	c.state = next
	return true, nil
}

// Close releases the held state-directory descriptor.
func (c *Counter) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.store == nil {
		return nil
	}
	err := c.store.Close()
	c.store = nil
	return err
}
