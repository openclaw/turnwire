package mailbox

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"testing"
	"unicode/utf8"

	"github.com/openclaw/turnwire/internal/identity"
	"github.com/openclaw/turnwire/internal/testutil"
)

// The wire record is the independent source of fields here. Removing its final
// signature member should reproduce the bytes authenticated by each signer.
func checkWireSignature(t *testing.T, key ed25519.PublicKey, record any, signature string) []byte {
	t.Helper()
	wire, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	suffix := []byte(`,"signature":"` + signature + `"}`)
	unsigned, ok := bytes.CutSuffix(wire, suffix)
	if !ok {
		t.Fatal("missing final wire signature")
	}
	payload := append(bytes.Clone(unsigned), '}')
	sig, err := base64.RawStdEncoding.Strict().DecodeString(signature)
	if err != nil || !ed25519.Verify(key, payload, sig) {
		t.Fatal("signature did not authenticate the wire fields")
	}
	return wire
}

func FuzzSignedTransferWire(f *testing.F) {
	endpoint := func(name string) (*identity.Signer, ed25519.PublicKey) {
		f.Helper()
		signer, err := identity.LoadOrCreate(testutil.PrivateTempDir(f), name, true)
		if err != nil {
			f.Fatal(err)
		}
		key, err := identity.ParsePublicKey(signer.PublicKey())
		if err != nil {
			f.Fatal(err)
		}
		return signer, key
	}
	sender, senderKey := endpoint("source")
	receiver, receiverKey := endpoint("destination")
	f.Add("routine", uint64(1))
	f.Add("quote\"<&>\n\u2028\u2029", uint64(1<<53)+1)
	f.Add("tab\tand nul\x00", ^uint64(0))
	f.Fuzz(func(t *testing.T, text string, sequence uint64) {
		if !utf8.ValidString(text) || len(text) > 16384 {
			t.Skip()
		}
		envelope := Envelope{Version: 1, MessageID: "message", RequestID: "request", ConversationID: "thread",
			Source: "source", Destination: "destination", CreatedAt: "2026-01-01T00:00:00Z", Body: text,
			BodySHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(text))), PolicyVersion: "v1", GuardModel: "model",
			GuardDecision: "allow", SourceAuditSequence: sequence, SourceAuditHead: "source-head"}
		if err := signEnvelope(sender, &envelope); err != nil {
			t.Fatal(err)
		}
		wire := checkWireSignature(t, senderKey, envelope, envelope.Signature)
		digest := sha256.Sum256(wire)
		ack := Acknowledgement{Version: 1, MessageID: envelope.MessageID, Source: envelope.Destination, Destination: envelope.Source,
			EnvelopeSHA256: fmt.Sprintf("%x", digest), ReceivedAt: "2026-01-01T00:00:01Z",
			ReceiverAuditSequence: sequence, ReceiverAuditHead: "receiver-head"}
		if err := signAcknowledgement(receiver, &ack); err != nil {
			t.Fatal(err)
		}
		checkWireSignature(t, receiverKey, ack, ack.Signature)
		if err := verifyEnvelope(sender.PublicKey(), envelope); err != nil {
			t.Fatal(err)
		}
		if err := verifyAcknowledgement(receiver.PublicKey(), ack); err != nil {
			t.Fatal(err)
		}
		envelope.SourceAuditSequence ^= 1
		if verifyEnvelope(sender.PublicKey(), envelope) == nil {
			t.Fatal("accepted changed source sequence")
		}
		digest[0] ^= 1
		ack.EnvelopeSHA256 = fmt.Sprintf("%x", digest)
		if verifyAcknowledgement(receiver.PublicKey(), ack) == nil {
			t.Fatal("accepted changed envelope digest")
		}
	})
}
