package identity

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/openclaw/turnwire/internal/securestore"
	"github.com/openclaw/turnwire/internal/testutil"
)

func TestIdentityPersistsSignsAndCheckpoints(t *testing.T) {
	dir := filepath.Join(testutil.PrivateTempDir(t), "identity")
	first, err := LoadOrCreate(dir, "work", true)
	if err != nil {
		t.Fatal(err)
	}
	second, err := LoadOrCreate(dir, "work", false)
	if err != nil {
		t.Fatal(err)
	}
	if first.PublicKey() != second.PublicKey() {
		t.Fatal("identity key did not persist")
	}
	value := struct {
		Text string `json:"text"`
	}{Text: "hello"}
	signature, err := first.Sign(value)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(first.PublicKey(), value, signature); err != nil {
		t.Fatal(err)
	}
	value.Text = "tampered"
	if err := Verify(first.PublicKey(), value, signature); err == nil {
		t.Fatal("tampered value verified")
	}
	checkpoint, err := first.Checkpoint(7, "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789", time.Unix(1, 0))
	if err != nil {
		t.Fatal(err)
	}
	if checkpoint.Identity != "work" || checkpoint.Sequence != 7 || checkpoint.Signature == "" {
		t.Fatalf("checkpoint = %#v", checkpoint)
	}
	if err := VerifyCheckpoint(checkpoint); err != nil {
		t.Fatal(err)
	}
	checkpoint.AuditHead = "tampered"
	if err := VerifyCheckpoint(checkpoint); err == nil {
		t.Fatal("tampered checkpoint verified")
	}
}

func TestRotationProvesContinuityAndRevocationDeletesKey(t *testing.T) {
	dir := filepath.Join(testutil.PrivateTempDir(t), "identity")
	original, err := LoadOrCreate(dir, "work", true)
	if err != nil {
		t.Fatal(err)
	}
	store, err := securestore.Open(dir, false, "identity directory")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	rotationPlan, err := PrepareRotation(store, "work", time.Unix(2, 0))
	if err != nil {
		t.Fatal(err)
	}
	rotation := rotationPlan.Certificate()
	if err := VerifyRotation(rotation, "work", original.PublicKey()); err != nil {
		t.Fatal(err)
	}
	beforeCommit, err := LoadOrCreate(dir, "work", false)
	if err != nil || beforeCommit.PublicKey() != original.PublicKey() {
		t.Fatal("preparing rotation changed the identity")
	}
	if err := rotationPlan.Commit(); err != nil {
		t.Fatal(err)
	}
	rotated, err := LoadOrCreate(dir, "work", false)
	if err != nil {
		t.Fatal(err)
	}
	if rotated.PublicKey() != rotation.NewPublicKey || rotated.PublicKey() == original.PublicKey() {
		t.Fatal("rotation did not replace the local identity key")
	}
	tampered := rotation
	tampered.NewPublicKey = original.PublicKey()
	if err := VerifyRotation(tampered, "work", original.PublicKey()); err == nil {
		t.Fatal("tampered rotation verified")
	}
	revocationPlan, err := PrepareRevocation(store, "work", time.Unix(3, 0))
	if err != nil {
		t.Fatal(err)
	}
	revocation := revocationPlan.Certificate()
	if err := VerifyRevocation(revocation, "work", rotated.PublicKey()); err != nil {
		t.Fatal(err)
	}
	if err := VerifyRevocation(revocation, "work", original.PublicKey()); err == nil {
		t.Fatal("revocation accepted the previous key")
	}
	if err := VerifyRevocation(revocation, "other", rotated.PublicKey()); err == nil {
		t.Fatal("revocation accepted a different identity")
	}
	changed := revocation
	changed.CreatedAt = time.Unix(4, 0).UTC().Format(time.RFC3339Nano)
	if err := VerifyRevocation(changed, "work", rotated.PublicKey()); err == nil {
		t.Fatal("revocation accepted a changed timestamp")
	}
	if stillPresent, err := LoadOrCreate(dir, "work", false); err != nil || stillPresent.PublicKey() != rotated.PublicKey() {
		t.Fatal("preparing revocation deleted the identity")
	}
	if err := revocationPlan.Commit(); err != nil {
		t.Fatal(err)
	}
	if got := revocationPlan.Certificate(); got != revocation {
		t.Fatal("committing revocation changed the signed certificate")
	}
	if err := revocationPlan.Commit(); err == nil || err.Error() != "identity revocation plan is unavailable" {
		t.Fatalf("second revocation commit returned %v", err)
	}
	if revocation.PublicKey != rotated.PublicKey() || revocation.Signature == "" {
		t.Fatalf("revocation = %#v", revocation)
	}
	if _, err := LoadOrCreate(dir, "work", false); !errors.Is(err, os.ErrNotExist) && (err == nil || !strings.Contains(err.Error(), "no such file")) {
		t.Fatalf("load revoked identity error = %v", err)
	}
}

func TestRotationRejectsAnotherEncodingOfThePinnedKey(t *testing.T) {
	signer, err := LoadOrCreate(filepath.Join(testutil.PrivateTempDir(t), "identity"), "work", true)
	if err != nil {
		t.Fatal(err)
	}
	key := signer.PublicKey()
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	last := len(key) - 1
	for _, alias := range []string{key + "\n", key[:last] + string(alphabet[strings.IndexByte(alphabet, key[last])|1])} {
		unsigned := unsignedRotation{"work", key, alias, time.Unix(2, 0).UTC().Format(time.RFC3339Nano)}
		previous, err := signer.Sign(unsigned)
		if err != nil {
			t.Fatal(err)
		}
		next, err := signer.Sign(countersignedRotation{unsigned, previous})
		if err != nil {
			t.Fatal(err)
		}
		rotation := Rotation{unsigned.Identity, key, alias, unsigned.CreatedAt, previous, next}
		if err := VerifyRotation(rotation, "work", key); err == nil {
			t.Error("accepted a signed rotation to the same public key")
		}
	}
}

func TestLoadRejectsInconsistentPrivateKey(t *testing.T) {
	dir := filepath.Join(testutil.PrivateTempDir(t), "identity")
	if _, err := LoadOrCreate(dir, "work", true); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, KeyFileName)
	key, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	key[len(key)-1] ^= 1
	if err := os.WriteFile(path, key, 0600); err != nil {
		t.Fatal(err)
	}
	for _, create := range []bool{false, true} {
		if _, err := LoadOrCreate(dir, "work", create); err == nil {
			t.Errorf("loaded inconsistent private key (create=%v)", create)
		}
	}
}
