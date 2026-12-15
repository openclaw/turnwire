package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"path/filepath"
	"testing"

	"github.com/openclaw/turnwire/internal/identity"
)

func TestLogVerifyReportsSignedCheckpointHead(t *testing.T) {
	root := t.TempDir()
	opts := options{configPath: filepath.Join(root, "config"), dataDir: filepath.Join(root, "state")}
	if err := runInit([]string{"--identity", "fixture"}, opts, io.Discard); err != nil {
		t.Fatal(err)
	}
	for _, rotate := range []bool{false, true} {
		if rotate {
			if err := runIdentityRotate([]string{"--force", "--output", filepath.Join(root, "rotation")}, opts, io.Discard); err != nil {
				t.Fatal(err)
			}
		}
		var report, signed bytes.Buffer
		if err := runLogVerify([]string{"--json"}, opts, &report); err != nil {
			t.Fatal(err)
		}
		if err := runCheckpoint(nil, opts, &signed); err != nil {
			t.Fatal(err)
		}
		var r struct {
			Entries uint64 `json:"entries"`
			Head    string `json:"audit_head"`
		}
		var checkpoint identity.Checkpoint
		if err := json.Unmarshal(report.Bytes(), &r); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(signed.Bytes(), &checkpoint); err != nil {
			t.Fatal(err)
		}
		if err := identity.VerifyCheckpoint(checkpoint); err != nil {
			t.Fatal(err)
		}
		if r.Head != checkpoint.AuditHead || r.Entries != checkpoint.Sequence {
			t.Fatalf("verified head (%d,%q) differs from checkpoint (%d,%q)", r.Entries, r.Head, checkpoint.Sequence, checkpoint.AuditHead)
		}
	}
}
