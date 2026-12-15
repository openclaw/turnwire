//go:build linux || darwin

package cli

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/openclaw/turnwire/internal/config"
	"github.com/openclaw/turnwire/internal/testutil"
	"golang.org/x/sys/unix"
)

func TestPeerAddCannotRestoreAConcurrentlyRemovedPin(t *testing.T) {
	path := filepath.Join(testutil.PrivateTempDir(t), "config.json")
	opts := options{configPath: path}
	key := strings.Repeat("A", 43)
	cfg := config.Default()
	cfg.Identity.Peers = []config.PeerConfig{{Name: "old", PublicKey: key}}
	if err := config.Write(path, cfg, false); err != nil {
		t.Fatal(err)
	}
	add := func() error { return runPeerAdd([]string{"new", key}, opts, io.Discard) }
	if err := config.Update(path, func(c *config.Config) error {
		c.Identity.Peers = nil
		if err := add(); !errors.Is(err, unix.EWOULDBLOCK) {
			t.Fatalf("peer add during removal: %v", err)
		}
		guard := func(*os.File, string) error { t.Fatal("contending init reached destination guard"); return nil }
		if err := config.WriteGuarded(path, cfg, true, guard); !errors.Is(err, unix.EWOULDBLOCK) {
			t.Fatalf("config replacement during removal: %v", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := add(); err != nil {
		t.Fatal(err)
	}
	updated, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	peers := updated.Identity.Peers
	if len(peers) != 1 || peers[0].Name != "new" {
		t.Fatalf("peers after retry: %v", peers)
	}
}
