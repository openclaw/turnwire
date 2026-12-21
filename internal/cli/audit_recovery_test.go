package cli

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/openclaw/turnwire/internal/audit"
	"github.com/openclaw/turnwire/internal/testutil"
)

func TestOperationalCommandsPreserveMissingAuditHistory(t *testing.T) {
	root := testutil.PrivateTempDir(t)
	dir := filepath.Join(root, "state")
	flags := []string{"--config", filepath.Join(root, "config", "config.json"), "--data-dir", dir}
	run := func(args ...string) int {
		return Run(context.Background(), append(flags, args...), &bytes.Buffer{}, io.Discard, io.Discard)
	}
	if code := run("init", "--identity", "work"); code != 0 {
		t.Fatalf("init exit %d", code)
	}
	logPath := filepath.Join(dir, "audit", audit.FileName)
	prior := logPath + ".saved"
	if err := os.Rename(logPath, prior); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"init"}, {"init", "--force"}, {"doctor"}, {"serve"}, {"checkpoint"}, {"log", "export", "--output", filepath.Join(root, "export")}} {
		t.Run(args[0], func(t *testing.T) {
			t.Cleanup(func() {
				// Restore the missing-file condition if this command regresses.
				if err := os.Remove(logPath); err != nil && !errors.Is(err, os.ErrNotExist) {
					t.Error(err)
				}
			})
			if code := run(args...); code == 0 {
				t.Errorf("%s succeeded with missing history", args[0])
			}
			if _, err := os.Stat(logPath); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("%s recreated missing history (stat: %v)", args[0], err)
			}
		})
	}
	if err := os.Rename(prior, logPath); err != nil {
		t.Fatal(err)
	}
	if code := run("checkpoint"); code != 0 {
		t.Fatalf("checkpoint after restore exit %d", code)
	}
}

func TestInitDoesNotReplaceMissingHistoryAfterRevocation(t *testing.T) {
	root := testutil.PrivateTempDir(t)
	opts := options{configPath: filepath.Join(root, "config"), dataDir: filepath.Join(root, "data")}
	if err := runInit([]string{"--identity", "fixture"}, opts, io.Discard); err != nil {
		t.Fatal(err)
	}
	if err := runIdentity([]string{"revoke", "--force", "--output", filepath.Join(root, "certificate")}, opts, io.Discard); err != nil {
		t.Fatal(err)
	}
	history := filepath.Join(opts.dataDir, "audit", audit.FileName)
	if err := os.Rename(history, filepath.Join(root, "retained-history")); err != nil {
		t.Fatal(err)
	}
	if err := runInit([]string{"--force", "--identity", "fixture"}, opts, io.Discard); err == nil {
		t.Fatal("init reset the history of a revoked endpoint")
	}
	if _, err := os.Stat(history); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing history replaced: %v", err)
	}
}

func TestInitPreservesMissingHistoryAndEncryptionKeyForExistingIdentity(t *testing.T) {
	root := testutil.PrivateTempDir(t)
	opts := options{configPath: filepath.Join(root, "config"), dataDir: filepath.Join(root, "data")}
	if err := runInit([]string{"--identity", "fixture"}, opts, io.Discard); err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(opts.dataDir, "audit")
	for _, name := range []string{audit.FileName, "audit.key"} {
		if err := os.Rename(filepath.Join(state, name), filepath.Join(root, name)); err != nil {
			t.Fatal(err)
		}
	}
	if err := runInit([]string{"--force", "--identity", "fixture"}, opts, io.Discard); err == nil {
		t.Fatal("reset existing identity history")
	}
	for _, name := range []string{audit.FileName, "audit.key"} {
		if _, err := os.Stat(filepath.Join(state, name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("recreated %s: %v", name, err)
		}
	}
}
