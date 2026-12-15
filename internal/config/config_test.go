package config

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/openclaw/turnwire/internal/testutil"
)

func TestDefaultIsPinnedFailClosedOpenAIGuard(t *testing.T) {
	cfg := Default()
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if cfg.Guard.API != "responses" || cfg.Guard.Model != "gpt-5.4-2026-03-05" {
		t.Fatalf("default guard = %#v", cfg.Guard)
	}
	if cfg.Guard.PromptCacheRetention != "in_memory" || !cfg.Guard.AllowRemote {
		t.Fatalf("default data controls = %#v", cfg.Guard)
	}
	if cfg.Identity.Peers == nil || len(cfg.Identity.Peers) != 0 {
		t.Fatalf("default peers = %#v", cfg.Identity.Peers)
	}
	if cfg.Limits.MaxRequestsPerMinute != defaultMaxRequestsPerMinute || cfg.Limits.MaxGuardCallsPerHour != defaultMaxGuardCallsPerHour {
		t.Fatalf("default budgets = %#v", cfg.Limits)
	}
}

func TestGPT55RejectsUnsupportedInMemoryCache(t *testing.T) {
	cfg := Default()
	cfg.Guard.Model = "gpt-5.5-2026-04-23"
	if err := cfg.Validate(); err == nil {
		t.Fatal("GPT-5.5 accepted in_memory prompt cache retention")
	}
	cfg.Guard.PromptCacheRetention = "24h"
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestModelAliasesAreRejected(t *testing.T) {
	for _, alias := range []string{"gpt-5.4", "gpt-5.5"} {
		cfg := Default()
		cfg.Guard.Model = alias
		if err := cfg.Validate(); err == nil {
			t.Fatalf("model alias %q accepted", alias)
		}
	}
}

func TestRequestBudgetsAreHardBounded(t *testing.T) {
	for _, mutate := range []func(*Config){
		func(cfg *Config) { cfg.Limits.MaxRequestsPerMinute = 0 },
		func(cfg *Config) { cfg.Limits.MaxRequestsPerMinute = maxRequestsPerMinute + 1 },
		func(cfg *Config) { cfg.Limits.MaxGuardCallsPerHour = 0 },
		func(cfg *Config) { cfg.Limits.MaxGuardCallsPerHour = maxGuardCallsPerHour + 1 },
	} {
		cfg := Default()
		mutate(&cfg)
		if err := cfg.Validate(); err == nil {
			t.Fatalf("invalid budgets accepted: %#v", cfg.Limits)
		}
	}
}

func TestRemoteGuardEndpointIsRestrictedToOpenAI(t *testing.T) {
	cfg := Default()
	cfg.Guard.Endpoint = "https://example.com/v1/responses"
	if err := cfg.Validate(); err == nil {
		t.Fatal("arbitrary remote guard endpoint accepted")
	}
	cfg.Guard.Endpoint = "http://127.0.0.1:8080/v1/responses"
	cfg.Guard.AllowRemote = false
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestPeerKeysAreNamedUniqueEd25519Keys(t *testing.T) {
	cfg := Default()
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Identity.Peers = []PeerConfig{{Name: "personal", PublicKey: base64.RawStdEncoding.EncodeToString(publicKey)}}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	canonical := cfg.Identity.Peers[0].PublicKey
	cfg.Identity.Peers[0].PublicKey = canonical + "\n"
	if err := cfg.Validate(); err == nil {
		t.Fatal("accepted an alternate spelling of a peer key")
	}
	cfg.Identity.Peers[0].PublicKey = canonical
	cfg.Identity.Peers = append(cfg.Identity.Peers, cfg.Identity.Peers[0])
	if err := cfg.Validate(); err == nil {
		t.Fatal("duplicate peer accepted")
	}
}

func TestWriteLoadRoundTrip(t *testing.T) {
	cfg := Default()
	cfg.Identity.Name = "work"
	path := filepath.Join(testutil.PrivateTempDir(t), "config", "config.json")
	if err := Write(path, cfg, false); err != nil {
		t.Fatal(err)
	}
	encoded, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), `"version"`) {
		t.Fatalf("config contains a redundant format version: %s", encoded)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Identity.Name != "work" || loaded.Guard.Model != cfg.Guard.Model {
		t.Fatalf("loaded = %#v", loaded)
	}
}

func TestWriteLoadPreservesExplicitGuardSettings(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*GuardConfig)
	}{
		{"empty API key environment", func(guard *GuardConfig) {
			guard.APIKeyEnv = ""
		}},
		{"disabled remote access", func(guard *GuardConfig) {
			guard.Endpoint = "http://127.0.0.1:8080/v1/responses"
			guard.AllowRemote = false
		}},
		{"empty cache retention", func(guard *GuardConfig) {
			guard.PromptCacheRetention = ""
		}},
		{"GPT-5.5 empty cache retention", func(guard *GuardConfig) {
			guard.Model = "gpt-5.5-2026-04-23"
			guard.PromptCacheRetention = ""
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg := Default()
			test.mutate(&cfg.Guard)
			path := filepath.Join(testutil.PrivateTempDir(t), "config.json")
			if err := Write(path, cfg, false); err != nil {
				t.Fatal(err)
			}
			loaded, err := Load(path)
			if err != nil {
				t.Fatal(err)
			}
			if loaded.Guard != cfg.Guard {
				t.Fatalf("guard settings changed after saving: got %#v, want %#v", loaded.Guard, cfg.Guard)
			}
		})
	}
}

func TestLoadRejectsConflictingConfigFields(t *testing.T) {
	for _, input := range []string{
		`{"identity":{"name":"work","name":"personal"}}`,
		`{"guard":{"allow_remote":false,"ALLOW_REMOTE":true}}`,
		`{"identity":{"name":"work"},"\u0069dentity":{"name":"personal"}}`,
	} {
		path := filepath.Join(testutil.PrivateTempDir(t), "config.json")
		if err := os.WriteFile(path, []byte(input), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(path); err == nil {
			t.Errorf("conflicting configuration accepted: %q", input)
		}
	}
}

func TestLoadRejectsNULInAuditDir(t *testing.T) {
	dir := testutil.PrivateTempDir(t)
	path := filepath.Join(dir, "config.json")
	for _, auditDir := range []string{dir, dir + "\x00archive"} {
		raw, err := json.Marshal(map[string]string{"audit_dir": auditDir})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
		cfg, err := Load(path)
		if auditDir == dir && (err != nil || cfg.AuditDir != dir) {
			t.Fatalf("load valid audit directory: %v", err)
		}
		if auditDir != dir && (err == nil || !strings.Contains(err.Error(), "audit_dir")) {
			t.Fatalf("expected invalid audit directory error, got %v", err)
		}
	}
}

func TestWritePreservesConfigOnInvalidAuditDir(t *testing.T) {
	dir := testutil.PrivateTempDir(t)
	path := filepath.Join(dir, "config.json")
	const original = "{\"identity\":{\"name\":\"work\"}}\n"
	if err := os.WriteFile(path, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := Default()
	cfg.AuditDir = dir + "\x00archive"
	if err := Write(path, cfg, true); err == nil || !strings.Contains(err.Error(), "audit_dir") {
		t.Fatalf("expected invalid audit directory error, got %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != original {
		t.Fatalf("original configuration changed after failed replacement: %q, %v", got, err)
	}
}

func TestLoadPreservesExactConfigText(t *testing.T) {
	path := filepath.Join(testutil.PrivateTempDir(t), "config.json")
	write := func(data string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, value := range []string{string([]byte{0xff}), `\uD800`, `\uDC00`} {
		write(`{"guard":{"policy":"` + value + `"}}`)
		if _, err := Load(path); err == nil {
			t.Errorf("invalid policy text accepted: %q", value)
		}
	}
	write(`{"GUARD":{"POLICY":"allow \uD83D\uDC3E"}}`)
	cfg, err := Load(path)
	if err != nil || cfg.Guard.Policy != "allow 🐾" {
		t.Fatalf("valid single alias and surrogate pair: %q, %v", cfg.Guard.Policy, err)
	}
}

func TestLoadRequiresAnObjectForExplicitConfiguration(t *testing.T) {
	path := filepath.Join(testutil.PrivateTempDir(t), "config.json")
	for _, input := range []string{"null", "true", "[]", "42"} {
		if err := os.WriteFile(path, []byte(input), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(path); err == nil {
			t.Errorf("non-object config %q loaded as defaults", input)
		}
	}
	if err := os.WriteFile(path, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil || cfg.Identity.Name != Default().Identity.Name {
		t.Fatalf("empty object overlay: %v", err)
	}
}

func TestGuardEndpointRequiresUsableExplicitPort(t *testing.T) {
	for _, host := range []string{"127.0.0.1", "[::1]"} {
		for _, port := range []string{"0", "65536", "1000000000000000000000"} {
			cfg := Default()
			cfg.Guard.Endpoint = "http://" + host + ":" + port + "/v1/responses"
			if err := cfg.Validate(); err == nil {
				t.Errorf("accepted unusable port %q on %s", port, host)
			}
		}
		for _, port := range []string{"", ":", ":1", ":65535"} {
			cfg := Default()
			cfg.Guard.Endpoint = "http://" + host + port + "/v1/responses"
			if err := cfg.Validate(); err != nil {
				t.Errorf("valid endpoint %q: %v", cfg.Guard.Endpoint, err)
			}
		}
	}
}
