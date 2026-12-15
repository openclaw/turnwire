//go:build !darwin && !linux

package owneronly

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestUnsupportedNoFollowOpens(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "existing")
	if err := os.WriteFile(path, []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	file, err := OpenNoFollow(path, os.O_WRONLY|os.O_TRUNC, 0600)
	if file != nil {
		file.Close()
	}
	if file != nil || !errors.Is(err, ErrUnsupported) {
		t.Errorf("OpenNoFollow returned file %v, error %v", file, err)
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "original" {
		t.Errorf("file contents after open = %q, error %v", data, err)
	}
	file, err = OpenDirectoryNoFollow(dir)
	if file != nil {
		file.Close()
	}
	if file != nil || !errors.Is(err, ErrUnsupported) {
		t.Errorf("OpenDirectoryNoFollow returned file %v, error %v", file, err)
	}
}
