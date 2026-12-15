//go:build linux || (darwin && cgo)

package attestation

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/openclaw/turnwire/internal/config"
)

func TestMeasurementFollowsRunningImage(t *testing.T) {
	if os.Getenv("TURNWIRE_TEST_MEASURE_IMAGE") == "1" {
		fmt.Fprintln(os.Stdout, "ready")
		if _, err := io.Copy(io.Discard, os.Stdin); err != nil {
			t.Fatal(err)
		}
		record, err := Measure(config.Default(), "fixture")
		if err != nil {
			fmt.Fprintln(os.Stdout, "refused")
			return
		}
		fmt.Fprintln(os.Stdout, record.ExecutableSHA256)
		return
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	image, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	for _, replace := range []bool{false, true} {
		root := t.TempDir()
		path := filepath.Join(root, "worker")
		if err := os.WriteFile(path, image, 0700); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		t.Cleanup(cancel)
		cmd := exec.CommandContext(ctx, path, "-test.run=^TestMeasurementFollowsRunningImage$")
		cmd.Env = append(os.Environ(), "TURNWIRE_TEST_MEASURE_IMAGE=1")
		input, err := cmd.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		output, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			cancel()
			if cmd.ProcessState == nil {
				_ = cmd.Wait()
			}
		})
		reader := bufio.NewReader(output)
		ready, err := reader.ReadString('\n')
		if err != nil || ready != "ready\n" {
			t.Fatalf("worker startup: %q, %v", ready, err)
		}
		if replace {
			other := filepath.Join(root, "update")
			if err := os.WriteFile(other, []byte("replacement image"), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(other, path); err != nil {
				t.Fatal(err)
			}
		}
		if err := input.Close(); err != nil {
			t.Fatal(err)
		}
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Wait(); err != nil {
			t.Fatalf("worker: %v, %s", err, stderr.String())
		}
		digest := strings.TrimSpace(line)
		if digest != hash(image) && !(replace && digest == "refused") {
			t.Fatalf("replacement=%t: measured another executable", replace)
		}
	}
}
