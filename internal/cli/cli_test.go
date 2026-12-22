package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/openclaw/turnwire/internal/approval"
	"github.com/openclaw/turnwire/internal/audit"
	"github.com/openclaw/turnwire/internal/config"
	"github.com/openclaw/turnwire/internal/identity"
	"github.com/openclaw/turnwire/internal/testutil"
)

func TestInitCreatesIdentityAndPeerAdd(t *testing.T) {
	root := testutil.PrivateTempDir(t)
	configPath := filepath.Join(root, "config", "config.json")
	dataDir := filepath.Join(root, "state")
	args := []string{"--config", configPath, "--data-dir", dataDir, "init", "--identity", "work", "--model", "gpt-5.5-2026-04-23"}
	var stdout, stderr bytes.Buffer
	if code := Run(context.Background(), args, &bytes.Buffer{}, &stdout, &stderr); code != 0 {
		t.Fatalf("init code=%d stderr=%s", code, stderr.String())
	}
	cfg, err := config.Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Identity.Name != "work" || cfg.Guard.Model != "gpt-5.5-2026-04-23" || cfg.Guard.PromptCacheRetention != "24h" {
		t.Fatalf("config=%#v", cfg)
	}
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	peerKey := base64.RawStdEncoding.EncodeToString(publicKey)
	stdout.Reset()
	stderr.Reset()
	peerArgs := []string{"--config", configPath, "--data-dir", dataDir, "peer", "add", "personal", peerKey}
	if code := Run(context.Background(), peerArgs, &bytes.Buffer{}, &stdout, &stderr); code != 0 {
		t.Fatalf("peer code=%d stderr=%s", code, stderr.String())
	}
	cfg, err = config.Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Identity.Peers) != 1 || cfg.Identity.Peers[0].Name != "personal" {
		t.Fatalf("peers=%#v", cfg.Identity.Peers)
	}
}

func TestForcedInitCannotOverwriteManagedState(t *testing.T) {
	root := testutil.PrivateTempDir(t)
	configPath := filepath.Join(root, "config.json")
	dataDir := filepath.Join(root, "state")
	var stdout, stderr bytes.Buffer
	if code := Run(context.Background(), []string{"--config", configPath, "--data-dir", dataDir, "init", "--identity", "work"}, &bytes.Buffer{}, &stdout, &stderr); code != 0 {
		t.Fatalf("init code=%d stderr=%s", code, stderr.String())
	}
	auditDir := filepath.Join(dataDir, "audit")
	signer, err := identity.LoadOrCreate(auditDir, "work", false)
	if err != nil {
		t.Fatal(err)
	}
	publicKey := signer.PublicKey()
	store, err := approval.Open(auditDir, false)
	if err != nil {
		t.Fatal(err)
	}
	pending := approval.Pending{MessageID: "message-1", Direction: "outbound", Source: "work", Destination: "personal", Body: "review me", ReasonCode: "review", CreatedAt: time.Now().UTC().Format(time.RFC3339Nano)}
	pending.BodySHA256 = fmt.Sprintf("%x", sha256.Sum256([]byte(pending.Body)))
	if err := store.SavePending(pending); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	targets := []string{
		filepath.Join(auditDir, "identity.ed25519"),
		filepath.Join(auditDir, "approvals", pending.MessageID+".pending.json"),
	}
	for _, target := range targets {
		stdout.Reset()
		stderr.Reset()
		args := []string{"--config", target, "--data-dir", dataDir, "init", "--identity", "work", "--force"}
		if code := Run(context.Background(), args, &bytes.Buffer{}, &stdout, &stderr); code == 0 {
			t.Fatalf("forced init overwrote managed state %s", target)
		}
	}
	signer, err = identity.LoadOrCreate(auditDir, "work", false)
	if err != nil || signer.PublicKey() != publicKey {
		t.Fatalf("identity changed after forced init: key=%q err=%v", signer.PublicKey(), err)
	}
	store, err = approval.Open(auditDir, false)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	loaded, err := store.Pending(pending.MessageID)
	if err != nil || loaded.Body != pending.Body {
		t.Fatalf("pending approval changed after forced init: %#v err=%v", loaded, err)
	}
}

func TestVerifyWritableAuditDirRejectsExhaustedQuota(t *testing.T) {
	dir := filepath.Join(testutil.PrivateTempDir(t), "audit")
	log, err := audit.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	_, err = log.Append(audit.Event{
		EventID:        "seed",
		ExchangeID:     "exchange",
		RequestID:      "request",
		ConversationID: "conversation",
		Type:           "seed",
		Status:         "ok",
		Text:           "durable",
	})
	if err != nil {
		t.Fatal(err)
	}
	used, _, err := log.Usage()
	if err != nil {
		t.Fatal(err)
	}
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}

	if err := verifyWritableAuditDir(dir, used); !errors.Is(err, audit.ErrQuotaExceeded) {
		t.Fatalf("verifyWritableAuditDir() error = %v, want ErrQuotaExceeded", err)
	}
}

type failingWriter struct{ err error }

func (w failingWriter) Write([]byte) (int, error) { return 0, w.err }

func TestApproveAbortsWhenPendingMessageCannotBeDisplayed(t *testing.T) {
	root := testutil.PrivateTempDir(t)
	configPath := filepath.Join(root, "config.json")
	auditDir := filepath.Join(root, "audit")
	cfg := config.Default()
	cfg.Identity.Name = "work"
	cfg.AuditDir = auditDir
	if err := config.Write(configPath, cfg, false); err != nil {
		t.Fatal(err)
	}
	store, err := approval.Open(auditDir, true)
	if err != nil {
		t.Fatal(err)
	}
	pending := approval.Pending{MessageID: "message-1", Direction: "outbound", Source: "work", Destination: "personal", Body: "exact review text", ReasonCode: "review", CreatedAt: time.Now().UTC().Format(time.RFC3339Nano)}
	pending.BodySHA256 = fmt.Sprintf("%x", sha256.Sum256([]byte(pending.Body)))
	if err := store.SavePending(pending); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	injected := errors.New("display failed")
	err = runApprove([]string{"--yes", pending.MessageID}, options{configPath: configPath}, &bytes.Buffer{}, failingWriter{err: injected})
	if !errors.Is(err, injected) {
		t.Fatalf("runApprove() error = %v, want display failure", err)
	}
	store, err = approval.Open(auditDir, false)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if ok, err := store.IsApproved(pending.Binding()); err != nil || ok {
		t.Fatalf("approval after display failure = %v, %v", ok, err)
	}
}

func TestApproveEscapesTerminalControlSequences(t *testing.T) {
	root := testutil.PrivateTempDir(t)
	configPath := filepath.Join(root, "config.json")
	auditDir := filepath.Join(root, "audit")
	cfg := config.Default()
	cfg.Identity.Name = "work"
	cfg.AuditDir = auditDir
	if err := config.Write(configPath, cfg, false); err != nil {
		t.Fatal(err)
	}
	store, err := approval.Open(auditDir, true)
	if err != nil {
		t.Fatal(err)
	}
	pending := approval.Pending{MessageID: "message-1", Direction: "inbound", Source: "personal", Destination: "work", Body: "safe\x1b[2Jforged prompt", ReasonCode: "review", CreatedAt: time.Now().UTC().Format(time.RFC3339Nano)}
	pending.BodySHA256 = fmt.Sprintf("%x", sha256.Sum256([]byte(pending.Body)))
	if err := store.SavePending(pending); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	var stdout bytes.Buffer
	err = runApprove([]string{pending.MessageID}, options{configPath: configPath}, bytes.NewBufferString("n\n"), &stdout)
	if err == nil {
		t.Fatal("runApprove() unexpectedly approved message")
	}
	if strings.Contains(stdout.String(), "\x1b") || !strings.Contains(stdout.String(), `\x1b[2J`) {
		t.Fatalf("approval display was not terminal-safe: %q", stdout.String())
	}
}

func TestScanLogEntriesFailsWhenRequestedWindowExceedsBudget(t *testing.T) {
	dir := filepath.Join(testutil.PrivateTempDir(t), "audit")
	log, err := audit.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	for i, text := range []string{"first-large", "second-large", "x", "y"} {
		_, err := log.Append(audit.Event{EventID: fmt.Sprintf("event-%d", i), ExchangeID: "exchange", RequestID: fmt.Sprintf("request-%d", i), ConversationID: "conversation", Type: "message", Status: "ok", Text: text})
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := scanLogEntries(dir, "", "", 3, len("second-large")); err == nil {
		t.Fatal("scanLogEntries() silently truncated the requested audit window")
	}
	entries, err := scanLogEntries(dir, "", "", 2, 2)
	if err != nil || len(entries) != 2 || entries[0].Text != "x" || entries[1].Text != "y" {
		t.Fatalf("newest matches after oversized entries = %v, %v", entries, err)
	}
}

var _ io.Writer = failingWriter{}

func TestWriteOutputIgnoresClosedPipe(t *testing.T) {
	t.Parallel()
	err := writeOutput(errWriter{err: io.ErrClosedPipe}, []byte("hello\n"))
	if err != nil {
		t.Fatalf("writeOutput closed pipe: %v", err)
	}
}

func TestRunIgnoresBrokenPipeFromFormattedOutput(t *testing.T) {
	t.Parallel()
	var stderr bytes.Buffer
	if code := Run(context.Background(), []string{"version", "--json"}, &bytes.Buffer{}, errWriter{err: io.ErrClosedPipe}, &stderr); code != 0 {
		t.Fatalf("Run broken pipe exit = %d, stderr = %q", code, stderr.String())
	}
}

func TestDoctorExitWithClosedOutput(t *testing.T) {
	root := testutil.PrivateTempDir(t)
	prefix := []string{"--config", filepath.Join(root, "config.json"), "--data-dir", filepath.Join(root, "state")}
	run := func(stdout io.Writer, command ...string) (int, string) {
		t.Helper()
		var stderr bytes.Buffer
		code := Run(context.Background(), append(prefix, command...), strings.NewReader(""), stdout, &stderr)
		return code, stderr.String()
	}
	if code, message := run(io.Discard, "init", "--identity", "local", "--api-key-env="); code != 0 {
		t.Fatalf("init: %d %s", code, message)
	}
	for _, healthy := range []bool{false, true} {
		if healthy {
			peer, _, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			if code, message := run(io.Discard, "peer", "add", "peer", base64.RawStdEncoding.EncodeToString(peer)); code != 0 {
				t.Fatalf("peer add: %d %s", code, message)
			}
		}
		for _, args := range [][]string{{"doctor"}, {"doctor", "--json"}} {
			want := 1
			if healthy {
				want = 0
			}
			for _, out := range []io.Writer{io.Discard, errWriter{io.ErrClosedPipe}} {
				if code, message := run(out, args...); code != want {
					t.Errorf("healthy=%v %v output %T: exit %d, want %d (%s)", healthy, args, out, code, want, message)
				}
			}
		}
	}
}

func TestWriteOutputPropagatesOtherErrors(t *testing.T) {
	t.Parallel()
	want := errors.New("disk full")
	err := writeOutput(errWriter{err: want}, []byte("hello\n"))
	if !errors.Is(err, want) {
		t.Fatalf("writeOutput other error: got %v want %v", err, want)
	}
}

type errWriter struct{ err error }

func (w errWriter) Write([]byte) (int, error) {
	return 0, w.err
}

func TestLifecycleCertificateKeepsExistingOutput(t *testing.T) {
	path := filepath.Join(testutil.PrivateTempDir(t), "certificate.json")
	dst, err := openCertificateOutput(path)
	if err != nil {
		t.Fatal(err)
	}
	defer dst.parent.Close()
	if err := dst.publish([]byte(`"first"`), false); err != nil {
		t.Fatal(err)
	}
	if err := dst.publish([]byte(`"second"`), false); !errors.Is(err, os.ErrExist) {
		t.Fatalf("second publication: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "\"first\"\n" {
		t.Fatalf("certificate = %q, err=%v", data, err)
	}
}

func TestHelpAtEveryCommand(t *testing.T) {
	for _, command := range []string{"help", "init", "serve", "version", "doctor", "checkpoint", "identity", "identity show", "identity rotate", "identity revoke", "peer", "peer add", "peer rotate", "peer remove", "approve", "log", "log list", "log verify", "log show", "log export"} {
		for _, option := range []string{"--help", "-h"} {
			args := append(strings.Fields(command), option)
			var out, errs bytes.Buffer
			if code := Run(t.Context(), args, nil, &out, &errs); code != 0 || !strings.HasPrefix(out.String(), "Usage:") || errs.Len() != 0 {
				t.Errorf("%q: exit %d, stderr %s", args, code, errs.String())
			}
		}
	}
}

func TestRejectMissingScopeBeforeOpeningEndpoint(t *testing.T) {
	dir := testutil.PrivateTempDir(t)
	t.Setenv("HOME", dir)
	for _, command := range []string{"--config", "--data-dir", "log list --type", "log list --conversation", "identity rotate --force --output", "identity revoke --force --output", "log export --output", "init --identity", "init --policy", "init --deployment-id", "init --policy-version"} {
		for _, value := range [][]string{nil, {""}, {" \t "}, {"--json"}} {
			args := append(strings.Fields(command), value...)
			if strings.HasPrefix(command, "--") {
				args = append(args, "init")
			}
			var errs bytes.Buffer
			if code := Run(t.Context(), args, nil, io.Discard, &errs); code != 2 || errs.Len() == 0 {
				t.Errorf("%q: exit %d", args, code)
			}
		}
	}
	for _, args := range [][]string{{"--config", "-quiet", "init"}, {"--config=", "--config=valid", "doctor"}, {"log", "list", "--conversation=", "--conversation=valid"}, {"peer", "rotate", "name", " "}, {"log", "show", " "}} {
		if code := Run(t.Context(), args, nil, io.Discard, io.Discard); code != 2 {
			t.Errorf("%q: exit %d", args, code)
		}
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatalf("unexpected endpoint writes: %v, %v", entries, err)
	}
}
