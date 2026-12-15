package testutil

import (
	"os"
	"testing"
)

// PrivateTempDir provides an owner-only fixture root regardless of the process umask.
func PrivateTempDir(t testing.TB) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	return dir
}
