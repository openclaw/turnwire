//go:build linux || darwin

package config

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/openclaw/turnwire/internal/testutil"
)

func TestInitialConfigPublicationPreservesCompetingDestination(t *testing.T) {
	path := filepath.Join(testutil.PrivateTempDir(t), "config.json")
	parent, name, err := openConfigParent(path, true, true)
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Close()
	if err := os.WriteFile(path, []byte("competing contents"), 0600); err != nil {
		t.Fatal(err)
	}
	// A file can appear after the outer existence check, even while
	// cooperating Turnwire writers hold the directory lock.
	err = publishConfigAt(parent, name, []byte("replacement"), false)
	if !errors.Is(err, os.ErrExist) {
		t.Fatalf("initial publication: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "competing contents" {
		t.Fatalf("destination = %q, err=%v", data, err)
	}
	names, err := parent.Readdirnames(-1)
	if err != nil || len(names) != 1 || names[0] != name {
		t.Fatalf("directory entries = %v, err=%v", names, err)
	}
}
