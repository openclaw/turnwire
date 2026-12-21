package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/openclaw/turnwire/internal/identity"
	"github.com/openclaw/turnwire/internal/securestore"
	"github.com/openclaw/turnwire/internal/testutil"
)

func TestRecoverCommittedCertificateWithoutRepeatingKeyChange(t *testing.T) {
	for _, op := range []string{"rotate", "revoke"} {
		t.Run(op, func(t *testing.T) {
			root := testutil.PrivateTempDir(t)
			opts := options{configPath: filepath.Join(root, "config.json"), dataDir: filepath.Join(root, "state")}
			if err := runInit([]string{"--identity", "peer"}, opts, io.Discard); err != nil {
				t.Fatal(err)
			}
			cfg, dir, log, err := openIdentityOperation(opts)
			if err != nil {
				t.Fatal(err)
			}
			defer log.Close()
			store, err := log.OpenState()
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			var expected []byte
			var oldKey, newKey string
			if op == "rotate" {
				plan, err := identity.PrepareRotation(store, "peer", time.Now())
				if err != nil {
					t.Fatal(err)
				}
				r := plan.Certificate()
				oldKey, newKey = r.PreviousPublicKey, r.NewPublicKey
				p, err := saveLifecycleIntent(log, cfg, op, oldKey, newKey, r)
				if err != nil {
					t.Fatal(err)
				}
				expected = []byte(p.certificate + "\n")
				if err := plan.Commit(); err != nil {
					t.Fatal(err)
				}
			} else {
				plan, err := identity.PrepareRevocation(store, "peer", time.Now())
				if err != nil {
					t.Fatal(err)
				}
				r := plan.Certificate()
				oldKey = r.PublicKey
				s, err := identity.LoadOrCreate(dir, "peer", false)
				if err != nil {
					t.Fatal(err)
				}
				n, head, err := log.Head()
				if err != nil {
					t.Fatal(err)
				}
				c, err := s.Checkpoint(n, head, strings.Repeat("a", 64), time.Now())
				if err != nil {
					t.Fatal(err)
				}
				p, err := saveLifecycleIntent(log, cfg, op, oldKey, "", map[string]any{"revocation": r, "checkpoint": c})
				if err != nil {
					t.Fatal(err)
				}
				expected = []byte(p.certificate + "\n")
				if err := plan.Commit(); err != nil {
					t.Fatal(err)
				}
			}
			if err := log.Close(); err != nil {
				t.Fatal(err)
			}
			if err := runInit([]string{"--force", "--identity", "peer"}, opts, io.Discard); err == nil {
				t.Fatal("init bypassed a committed pending certificate")
			}
			path := filepath.Join(root, "certificate.json")
			if err := os.WriteFile(path, []byte("unrelated"), 0600); err != nil {
				t.Fatal(err)
			}
			retry := func(out string) error { return runIdentity([]string{op, "--force", "--output", out}, opts, io.Discard) }
			if err := retry(path); !errors.Is(err, os.ErrExist) {
				t.Fatalf("conflicting certificate: %v", err)
			}
			data, err := os.ReadFile(path)
			if err != nil || string(data) != "unrelated" {
				t.Fatal("recovery replaced unrelated output")
			}
			for _, dst := range []string{"identity.ed25519", "IDENTITY.ED25519", "budget-service-requests.json", filepath.Join("approvals", "future.body")} {
				if err := retry(filepath.Join(dir, dst)); err == nil {
					t.Fatalf("recovered certificate into reserved state entry %q", dst)
				}
			}
			// Simulate a durable publication just before the completion append.
			path = filepath.Join(root, "published.json")
			if err := os.WriteFile(path, expected, 0600); err != nil {
				t.Fatal(err)
			}
			if err := retry(path); err != nil {
				t.Fatal(err)
			}
			if err := retry(path); !errors.Is(err, os.ErrExist) {
				t.Fatalf("completed output accepted again: %v", err)
			}
			data, err = os.ReadFile(path)
			if err != nil || !bytes.Equal(data, expected) || !json.Valid(data) {
				t.Fatal("recovery changed the certificate")
			}
			s, err := identity.LoadOrCreate(dir, "peer", false)
			if op == "rotate" && (err != nil || s.PublicKey() != newKey) {
				t.Fatal("retry rotated twice")
			}
			if op == "revoke" && !errors.Is(err, os.ErrNotExist) {
				t.Fatal("retry restored the revoked key")
			}
		})
	}
}

func TestPendingRevocationSurvivesStateDirectoryMove(t *testing.T) {
	root := testutil.PrivateTempDir(t)
	opts := options{configPath: filepath.Join(root, "config.json"), dataDir: filepath.Join(root, "state")}
	if err := runInit([]string{"--identity", "peer"}, opts, io.Discard); err != nil {
		t.Fatal(err)
	}
	cfg, dir, log, err := openIdentityOperation(opts)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	store, err := log.OpenState()
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	plan, err := identity.PrepareRevocation(store, "peer", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	r := plan.Certificate()
	checkpoint, err := signAuditHead(log, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := saveLifecycleIntent(log, cfg, "revoke", r.PublicKey, "", map[string]any{"revocation": r, "checkpoint": checkpoint}); err != nil {
		t.Fatal(err)
	}
	moved := filepath.Join(root, "moved")
	if err := os.Rename(dir, moved); err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(root, "certificate.json")
	out, err := openCertificateOutput(output)
	if err != nil {
		t.Fatal(err)
	}
	defer out.parent.Close()
	if resumed, err := resumeCertificate(log, store, "peer", "revoke", out); err != nil || resumed {
		t.Fatalf("uncommitted revocation resumed after move: %v, %v", resumed, err)
	}
	if _, err := os.Stat(output); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("certificate visible while original key remains: %v", err)
	}
	replacement, err := identity.LoadOrCreate(dir, "other", true)
	if err != nil {
		t.Fatal(err)
	}
	if err := plan.Commit(); err != nil {
		t.Fatal(err)
	}
	if _, err := identity.LoadOrCreate(moved, "peer", false); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("original key after revocation: %v", err)
	}
	other, err := identity.LoadOrCreate(dir, "other", false)
	if err != nil || other.PublicKey() != replacement.PublicKey() {
		t.Fatalf("replacement identity changed: %v", err)
	}
	if resumed, err := resumeCertificate(log, store, "peer", "revoke", out); err != nil || !resumed {
		t.Fatalf("committed revocation failed to resume: %v, %v", resumed, err)
	}
}

func TestRotateRefusesReservedDirectoryBeforeReplacingKey(t *testing.T) {
	root := testutil.PrivateTempDir(t)
	opts := options{configPath: filepath.Join(root, "config.json"), dataDir: filepath.Join(root, "state")}
	if err := runInit([]string{"--identity", "peer"}, opts, io.Discard); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(opts.dataDir, "audit")
	signer, err := identity.LoadOrCreate(dir, "peer", false)
	if err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(root, "alias")
	if err := os.Symlink(opts.dataDir, alias); err != nil {
		t.Fatal(err)
	}
	for _, parent := range []string{dir, filepath.Join(alias, "audit"), filepath.Join(alias, "audit", "approvals")} {
		path := filepath.Join(parent, "budget-service-requests.json")
		if err := runIdentity([]string{"rotate", "--force", "--output", path}, opts, io.Discard); err == nil {
			t.Fatal("accepted reserved certificate destination")
		}
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("reserved output was written: %v", err)
		}
		installed, err := identity.LoadOrCreate(dir, "peer", false)
		if err != nil || installed.PublicKey() != signer.PublicKey() {
			t.Fatalf("identity changed: %v", err)
		}
	}
}

func TestRevocationCheckpointSignerMatchesPreparedKey(t *testing.T) {
	open := func() *securestore.Store {
		t.Helper()
		store, err := securestore.Open(testutil.PrivateTempDir(t), false, "fixture")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { store.Close() })
		if _, err := identity.LoadState(store, "peer", true); err != nil {
			t.Fatal(err)
		}
		return store
	}
	original := open()
	plan, err := identity.PrepareRevocation(original, "peer", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	cert := plan.Certificate()
	signer, err := loadRevocationSigner(original, cert)
	if err != nil {
		t.Fatal(err)
	}
	if signer.PublicKey() != cert.PublicKey {
		t.Fatal("checkpoint signer differs from prepared key")
	}
	if got, err := loadRevocationSigner(open(), cert); got != nil || err == nil || err.Error() != "identity changed before revocation checkpoint" {
		t.Fatalf("different key for the same identity: returned signer=%t, err=%v", got != nil, err)
	}
}

func TestRecoveryRejectsRevocationCheckpointFromDifferentSigner(t *testing.T) {
	root := testutil.PrivateTempDir(t)
	opts := options{configPath: filepath.Join(root, "config.json"), dataDir: filepath.Join(root, "state")}
	if err := runInit([]string{"--identity", "peer"}, opts, io.Discard); err != nil {
		t.Fatal(err)
	}
	cfg, _, log, err := openIdentityOperation(opts)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	store, err := log.OpenState()
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	plan, err := identity.PrepareRevocation(store, "peer", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	cert := plan.Certificate()
	other, err := identity.LoadOrCreate(testutil.PrivateTempDir(t), "peer", true)
	if err != nil {
		t.Fatal(err)
	}
	seq, head, err := log.Head()
	if err != nil {
		t.Fatal(err)
	}
	checkpoint, err := other.Checkpoint(seq, head, strings.Repeat("a", 64), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := saveLifecycleIntent(log, cfg, "revoke", cert.PublicKey, "", map[string]any{"revocation": cert, "checkpoint": checkpoint}); err != nil {
		t.Fatal(err)
	}
	if err := plan.Commit(); err != nil {
		t.Fatal(err)
	}
	seq, head, err = log.Head()
	if err != nil {
		t.Fatal(err)
	}
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "revocation.json")
	if err := runIdentity([]string{"revoke", "--force", "--output", path}, opts, io.Discard); err == nil {
		t.Fatal("published a checkpoint signed by another key")
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("certificate output: %v", err)
	}
	_, _, reopened, err := openIdentityOperation(opts)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	gotSeq, gotHead, err := reopened.Head()
	if err != nil || gotSeq != seq || gotHead != head {
		t.Fatalf("recovery changed the journal: %d %q %v", gotSeq, gotHead, err)
	}
}
