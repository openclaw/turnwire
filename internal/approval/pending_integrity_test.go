package approval

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/openclaw/turnwire/internal/testutil"
)

func TestPendingRejectsMismatchedRecord(t *testing.T) {
	store, err := Open(testutil.PrivateTempDir(t), true)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	pending := Pending{MessageID: "request", Direction: "outbound", Source: "local", Destination: "peer", Body: "reviewed body", BodySHA256: fmt.Sprintf("%x", sha256.Sum256([]byte("reviewed body")))}
	for _, field := range []string{"body", "message ID"} {
		changed := pending
		if field == "body" {
			changed.Body = "other body"
		} else {
			changed.MessageID = "other"
		}
		data, err := json.Marshal(changed)
		if err != nil {
			t.Fatal(err)
		}
		if err := store.store.Replace("request.pending.json", data); err != nil {
			t.Fatal(err)
		}
		if _, err := store.Pending("request"); err == nil {
			t.Errorf("accepted pending record with changed %s", field)
		}
	}
}

func TestSavePendingRejectsMismatchedBody(t *testing.T) {
	store, err := Open(testutil.PrivateTempDir(t), true)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	p := Pending{MessageID: "request", Direction: "outbound", Source: "local", Destination: "peer", Body: "different", BodySHA256: fmt.Sprintf("%x", sha256.Sum256([]byte("expected")))}
	if err := store.SavePending(p); err == nil {
		t.Fatal("stored a body that disagrees with the approval binding")
	}
	p.Body = "expected"
	if err := store.SavePending(p); err != nil {
		t.Fatal(err)
	}
}
