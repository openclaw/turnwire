package cli

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/openclaw/turnwire/internal/guard"
	"github.com/openclaw/turnwire/internal/identity"
	"github.com/openclaw/turnwire/internal/testutil"
)

func TestServeKeepsBudgetsWithTheLockedHistory(t *testing.T) {
	for _, name := range []string{"service-requests", "guard-calls", "mcp-frames"} {
		t.Run(name, func(t *testing.T) {
			root := testutil.PrivateTempDir(t)
			opts := options{configPath: filepath.Join(root, "config"), dataDir: filepath.Join(root, "data")}
			if err := runInit([]string{"--identity", "fixture"}, opts, io.Discard); err != nil {
				t.Fatal(err)
			}
			newGuard := func(config guard.HTTPConfig) (guard.Evaluator, error) {
				// The endpoint already has the audit lock. Repoint its pathname
				// before constructing the mailbox and frame budget counters.
				dir := filepath.Join(opts.dataDir, "audit")
				if err := os.Rename(dir, filepath.Join(root, "moved")); err != nil {
					return nil, err
				}
				if err := os.Mkdir(dir, 0700); err != nil {
					return nil, err
				}
				if err := os.WriteFile(filepath.Join(dir, "budget-"+name+".json"), []byte("damaged"), 0600); err != nil {
					return nil, err
				}
				return guard.NewHTTP(config)
			}
			if err := runServeWithGuard(context.Background(), nil, opts, strings.NewReader(""), io.Discard, io.Discard, newGuard); err != nil {
				t.Fatalf("service read a budget from the replacement endpoint: %v", err)
			}
		})
	}
}

func TestServiceStateFollowsTheLockedDirectory(t *testing.T) {
	root := testutil.PrivateTempDir(t)
	opts := options{configPath: filepath.Join(root, "config"), dataDir: filepath.Join(root, "data")}
	if err := runInit([]string{"--identity", "fixture"}, opts, io.Discard); err != nil {
		t.Fatal(err)
	}
	cfg, dir, log, err := openIdentityOperation(opts)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	original, err := identity.LoadOrCreate(dir, cfg.Identity.Name, false)
	if err != nil {
		t.Fatal(err)
	}
	moved := filepath.Join(root, "moved")
	if err := os.Rename(dir, moved); err != nil {
		t.Fatal(err)
	}
	replacement, err := identity.LoadOrCreate(dir, cfg.Identity.Name, true)
	if err != nil {
		t.Fatal(err)
	}
	signer, approvals, err := openServiceState(log, cfg.Identity.Name)
	if err != nil {
		t.Fatal(err)
	}
	defer approvals.Close()
	if signer.PublicKey() != original.PublicKey() || signer.PublicKey() == replacement.PublicKey() {
		t.Fatal("replacement signer selected")
	}
	parent, err := os.Open(filepath.Join(moved, "approvals"))
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Close()
	if held, err := approvals.AliasesDirectory(parent); err != nil || !held {
		t.Fatalf("opened wrong approvals directory: %v", err)
	}
}
