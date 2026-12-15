package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/openclaw/turnwire/internal/approval"
	"github.com/openclaw/turnwire/internal/config"
	"github.com/openclaw/turnwire/internal/testutil"
)

type approvalPipe struct {
	successfulWrites int
	output           bytes.Buffer
}

func (w *approvalPipe) Write(b []byte) (int, error) {
	if w.successfulWrites == 0 {
		return 0, io.ErrClosedPipe
	}
	w.successfulWrites--
	return w.output.Write(b)
}

func TestClosedPipeAbortsApprovalBeforeGrant(t *testing.T) {
	for _, tc := range []struct {
		name   string
		writes int
		yes    bool
	}{
		{"display", 0, true}, {"prompt", 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := testutil.PrivateTempDir(t)
			cfg := config.Default()
			cfg.AuditDir = filepath.Join(root, "state")
			path := filepath.Join(root, "config.json")
			if err := config.Write(path, cfg, false); err != nil {
				t.Fatal(err)
			}
			store, err := approval.Open(cfg.AuditDir, true)
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			p := approval.Pending{MessageID: "message", Direction: "outbound", Source: "local", Destination: "peer", Body: "review me"}
			p.BodySHA256 = fmt.Sprintf("%x", sha256.Sum256([]byte(p.Body)))
			if err := store.SavePending(p); err != nil {
				t.Fatal(err)
			}
			args := []string{"--config", path, "approve"}
			if tc.yes {
				args = append(args, "--yes")
			}
			var stderr bytes.Buffer
			code := Run(context.Background(), append(args, p.MessageID), bytes.NewBufferString("yes\n"), &approvalPipe{successfulWrites: tc.writes}, &stderr)
			ok, err := store.IsApproved(p.Binding())
			if err != nil || ok || code == 0 {
				t.Fatalf("grant = %v, error = %v, exit = %d, stderr = %q", ok, err, code, stderr.String())
			}
		})
	}
}

func TestApproveRejectsInvalidStoredRouteBeforeDisplay(t *testing.T) {
	root := testutil.PrivateTempDir(t)
	cfg := config.Default()
	cfg.AuditDir = filepath.Join(root, "state")
	path := filepath.Join(root, "config.json")
	if err := config.Write(path, cfg, false); err != nil {
		t.Fatal(err)
	}
	store, err := approval.Open(cfg.AuditDir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	for _, tc := range []struct{ name, direction, source, destination string }{
		{"direction", "unknown", "work", "personal"},
		{"source", "outbound", "work\nother", "personal"},
		{"destination", "inbound", "personal", "work\t"},
		{"same-endpoint", "inbound", "work", "work"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := approval.Pending{MessageID: tc.name, Direction: tc.direction, Source: tc.source, Destination: tc.destination, Body: "review"}
			p.BodySHA256 = fmt.Sprintf("%x", sha256.Sum256([]byte(p.Body)))
			raw, err := json.Marshal(p)
			if err != nil {
				t.Fatal(err)
			}
			base := filepath.Join(cfg.AuditDir, "approvals", p.MessageID)
			if err := os.WriteFile(base+".pending.json", raw, 0600); err != nil {
				t.Fatal(err)
			}
			var stdout, stderr bytes.Buffer
			code := Run(context.Background(), []string{"--config", path, "approve", "--yes", p.MessageID}, bytes.NewReader(nil), &stdout, &stderr)
			if code == 0 || stdout.Len() > 0 {
				t.Errorf("damaged route produced exit %d and %d display bytes", code, stdout.Len())
			}
			if _, err := os.Stat(base + ".approved.json"); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("grant after damaged route: %v", err)
			}
		})
	}
}
