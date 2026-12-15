package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/openclaw/turnwire/internal/config"
	"github.com/openclaw/turnwire/internal/identity"
	"github.com/openclaw/turnwire/internal/securestore"
	"github.com/openclaw/turnwire/internal/testutil"
)

func TestPeerRotationReadsOneUnambiguousBoundedCertificate(t *testing.T) {
	dir := testutil.PrivateTempDir(t)
	store, err := securestore.Open(filepath.Join(dir, "keys"), true, "test keys")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	s, err := identity.LoadState(store, "other", true)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := identity.PrepareRotation(store, s.Name(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(plan.Certificate())
	if err != nil {
		t.Fatal(err)
	}
	prefix := append(bytes.Clone(data), bytes.Repeat([]byte(" "), (64<<10)-len(data))...)
	withMember := func(leading string) []byte { return append([]byte(leading), data[1:]...) }
	for _, tc := range []struct {
		name string
		data []byte
		ok   bool
	}{
		{"exact limit", prefix, true},
		{"value beyond limit", append(bytes.Clone(prefix), []byte("null")...), false},
		{"whitespace beyond limit", append(bytes.Clone(prefix), ' '), false},
		{"duplicate identity", withMember(`{"identity":"wrong",`), false},
		{"aliased duplicate", withMember(`{"Identity":"wrong",`), false},
		{"malformed overwritten identity", withMember(`{"identity":"\ud800",`), false},
		{"unknown property", withMember(`{"extra":"hint",`), false},
		{"single case variant", bytes.Replace(data, []byte(`"identity":`), []byte(`"Identity":`), 1), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := testutil.PrivateTempDir(t)
			opts := options{configPath: filepath.Join(root, "config.json")}
			cfg := config.Default()
			cfg.Identity.Peers = []config.PeerConfig{{Name: s.Name(), PublicKey: s.PublicKey()}}
			if err := config.Write(opts.configPath, cfg, false); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(root, "certificate.json")
			if err := os.WriteFile(path, tc.data, 0600); err != nil {
				t.Fatal(err)
			}
			err := runPeerRotate([]string{s.Name(), path}, opts, io.Discard)
			if (err == nil) != tc.ok {
				t.Fatalf("rotation success=%t: %v", err == nil, err)
			}
			got, err := config.Load(opts.configPath)
			if err != nil {
				t.Fatal(err)
			}
			want := s.PublicKey()
			if tc.ok {
				want = plan.Certificate().NewPublicKey
			}
			if got.Identity.Peers[0].PublicKey != want {
				t.Fatal("wrong resulting peer pin")
			}
		})
	}
}
