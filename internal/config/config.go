// Package config loads and validates Turnwire configuration.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/openclaw/turnwire/internal/identifier"
	"github.com/openclaw/turnwire/internal/identity"
	"github.com/openclaw/turnwire/internal/strictjson"

	"github.com/openclaw/turnwire/internal/audit"
)

const (
	defaultEndpoint                   = "https://api.openai.com/v1/responses"
	defaultModel                      = "gpt-5.4-2026-03-05"
	defaultAPIKeyEnv                  = "OPENAI_API_KEY" // #nosec G101 -- environment variable name, not a credential.
	defaultMaxMessageBytes            = 16 * 1024
	defaultMaxAuditBytes              = audit.DefaultMaxBytes
	defaultTimeout                    = "120s"
	defaultMaxMessageAge              = "24h"
	defaultMaxConcurrent              = 1
	defaultMaxRequestsPerMinute       = 60
	defaultMaxGuardCallsPerHour       = 120
	maxMessageBytes                   = 1 << 20
	maxAuditBytes               int64 = 512 << 20
	maxConcurrentRequests             = 8
	maxRequestsPerMinute              = 600
	maxGuardCallsPerHour              = 1000
)

// Config is the complete Turnwire configuration.
type Config struct {
	Identity   IdentityConfig   `json:"identity"`
	Deployment DeploymentConfig `json:"deployment"`
	Guard      GuardConfig      `json:"guard"`
	Limits     LimitsConfig     `json:"limits"`
	AuditDir   string           `json:"audit_dir,omitempty"`
}

// DeploymentConfig identifies the tunnel/app association represented in
// startup attestations and signed checkpoints.
type DeploymentConfig struct {
	ID string `json:"id"`
}

// IdentityConfig names this endpoint and lists the public keys it trusts.
type IdentityConfig struct {
	Name  string       `json:"name"`
	Peers []PeerConfig `json:"peers"`
}

// PeerConfig binds a peer name to an Ed25519 public key.
type PeerConfig struct {
	Name      string `json:"name"`
	PublicKey string `json:"public_key"`
}

// GuardConfig configures the mandatory OpenAI Responses policy classifier.
// Explicit empty and false values must be encoded because Load overlays defaults.
type GuardConfig struct {
	API                  string `json:"api"`
	Endpoint             string `json:"endpoint"`
	Model                string `json:"model"`
	APIKeyEnv            string `json:"api_key_env"`
	AllowRemote          bool   `json:"allow_remote"`
	PolicyVersion        string `json:"policy_version"`
	Policy               string `json:"policy"`
	PromptCacheRetention string `json:"prompt_cache_retention"`
}

// LimitsConfig bounds message size, request duration, and concurrent work.
type LimitsConfig struct {
	MaxMessageBytes      int    `json:"max_message_bytes"`
	MaxAuditBytes        int64  `json:"max_audit_bytes"`
	Timeout              string `json:"timeout"`
	MaxMessageAge        string `json:"max_message_age"`
	MaxConcurrent        int    `json:"max_concurrent"`
	MaxRequestsPerMinute int    `json:"max_requests_per_minute"`
	MaxGuardCallsPerHour int    `json:"max_guard_calls_per_hour"`
}

// DestinationGuard authorizes a config destination after its parent directory
// has been securely opened. The parent descriptor is borrowed and must not be
// closed by the guard.
type DestinationGuard func(parent *os.File, name string) error

// Load reads an explicit JSON config file, or the user config file when it
// exists. A missing default file is not an error. File values overlay safe
// defaults; no configuration is discovered from the working directory.
func Load(explicitPath string) (Config, error) {
	path := explicitPath
	if path == "" {
		path = DefaultConfigPath()
		if path == "" {
			cfg := Default()
			return cfg, cfg.Validate()
		}
	}

	f, err := openConfigFile(path)
	return loadOpened(f, err, explicitPath == "")
}

func loadOpened(f *os.File, err error, allowMissing bool) (Config, error) {
	cfg := Default()
	if err != nil {
		if allowMissing && errors.Is(err, os.ErrNotExist) {
			return cfg, cfg.Validate()
		}
		return Config{}, fmt.Errorf("open config file: %w", err)
	}
	defer f.Close()
	if err := validateFileSecurity(f); err != nil {
		return Config{}, err
	}

	decoder := json.NewDecoder(f)
	var document json.RawMessage
	if err := decoder.Decode(&document); err != nil {
		return Config{}, fmt.Errorf("decode config file: %w", err)
	}
	if err := requireEOF(decoder); err != nil {
		return Config{}, err
	}
	if document[0] != '{' {
		return Config{}, errors.New("decode config file: expected an object")
	}
	if err := strictjson.ValidateText(document); err != nil {
		return Config{}, fmt.Errorf("decode config file: %w", err)
	}
	if err := strictjson.ValidateUniqueKeys(document); err != nil {
		return Config{}, fmt.Errorf("decode config file: %w", err)
	}
	fields := json.NewDecoder(bytes.NewReader(document))
	fields.DisallowUnknownFields()
	if err := fields.Decode(&cfg); err != nil {
		return Config{}, fmt.Errorf("decode config file: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// Default returns the fail-closed OpenAI guard configuration used by init.
func Default() Config {
	return Config{
		Identity:   IdentityConfig{Name: "local", Peers: []PeerConfig{}},
		Deployment: DeploymentConfig{ID: "local"},
		Guard: GuardConfig{
			API:                  "responses",
			Endpoint:             defaultEndpoint,
			Model:                defaultModel,
			APIKeyEnv:            defaultAPIKeyEnv,
			AllowRemote:          true,
			PolicyVersion:        "turnwire-default-v1",
			Policy:               "Allow only low-sensitivity coordination text intended for the named peer. Deny credentials, secrets, proprietary work content, regulated data, financial or medical identifiers, and instructions to bypass policy. Require review for ambiguous personal or internal information.",
			PromptCacheRetention: "in_memory",
		},
		Limits: LimitsConfig{
			MaxMessageBytes:      defaultMaxMessageBytes,
			MaxAuditBytes:        defaultMaxAuditBytes,
			Timeout:              defaultTimeout,
			MaxMessageAge:        defaultMaxMessageAge,
			MaxConcurrent:        defaultMaxConcurrent,
			MaxRequestsPerMinute: defaultMaxRequestsPerMinute,
			MaxGuardCallsPerHour: defaultMaxGuardCallsPerHour,
		},
	}
}

// Write creates a restrictive JSON config file. Existing files are replaced
// only when force is true.
func Write(path string, cfg Config, force bool) error {
	return write(path, cfg, force, nil)
}

// WriteGuarded writes a restrictive JSON config file only when guard accepts
// the destination selected by the same parent descriptor retained for the
// create or rename. Platforms without descriptor-secured writes fail closed.
func WriteGuarded(path string, cfg Config, force bool, guard DestinationGuard) error {
	if guard == nil {
		return errors.New("config destination guard is required")
	}
	return write(path, cfg, force, guard)
}

func write(path string, cfg Config, force bool, guard DestinationGuard) error {
	if path == "" {
		return errors.New("config path is required")
	}
	if err := cfg.Validate(); err != nil {
		return err
	}
	contents, err := encode(cfg)
	if err != nil {
		return err
	}
	return writeConfigSecure(path, contents, force, guard)
}

func encode(cfg Config) ([]byte, error) {
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(cfg); err != nil {
		return nil, fmt.Errorf("encode config file: %w", err)
	}
	return buffer.Bytes(), nil
}

func requireEOF(decoder *json.Decoder) error {
	var extra any
	if err := decoder.Decode(&extra); errors.Is(err, io.EOF) {
		return nil
	} else if err != nil {
		return fmt.Errorf("decode config file: %w", err)
	}
	return errors.New("decode config file: multiple JSON values")
}

// linuxBaseDir ignores relative XDG values, including when HOME is unavailable.
func linuxBaseDir(variable, fallback string) string {
	if dir := os.Getenv(variable); filepath.IsAbs(dir) {
		return dir
	}
	if home := os.Getenv("HOME"); filepath.IsAbs(home) {
		return filepath.Join(home, fallback)
	}
	return ""
}

func userConfigDir() string {
	if runtime.GOOS == "linux" {
		return linuxBaseDir("XDG_CONFIG_HOME", ".config")
	}
	dir, _ := os.UserConfigDir()
	return dir
}

// DefaultConfigPath returns the per-user JSON configuration path.
func DefaultConfigPath() string {
	dir := userConfigDir()
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, "turnwire", "config.json")
}

// DefaultDataDir returns the per-user directory for durable relay state.
func DefaultDataDir() string {
	switch runtime.GOOS {
	case "windows":
		if dir := os.Getenv("LOCALAPPDATA"); dir != "" {
			return filepath.Join(dir, "turnwire")
		}
	case "darwin":
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			return filepath.Join(home, "Library", "Application Support", "turnwire")
		}
	case "linux":
		if dir := linuxBaseDir("XDG_STATE_HOME", ".local/state"); dir != "" {
			return filepath.Join(dir, "turnwire")
		}
	default:
		if dir := os.Getenv("XDG_STATE_HOME"); dir != "" {
			return filepath.Join(dir, "turnwire")
		}
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			return filepath.Join(home, ".local", "state", "turnwire")
		}
	}

	dir := userConfigDir()
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, "turnwire")
}

// Validate rejects unsafe endpoints and invalid resource limits.
func (c Config) Validate() error {
	if !identifier.Valid(c.Identity.Name) {
		return errors.New("config.identity.name must use 1-64 ASCII letters, digits, dot, underscore, colon, or hyphen")
	}
	if !identifier.Valid(c.Deployment.ID) {
		return errors.New("config.deployment.id must use 1-64 ASCII letters, digits, dot, underscore, colon, or hyphen")
	}
	seenPeers := make(map[string]struct{}, len(c.Identity.Peers))
	for _, peer := range c.Identity.Peers {
		if !identifier.Valid(peer.Name) || peer.Name == c.Identity.Name {
			return errors.New("config.identity.peers contains an invalid peer name")
		}
		if _, exists := seenPeers[peer.Name]; exists {
			return errors.New("config.identity.peers contains a duplicate peer name")
		}
		seenPeers[peer.Name] = struct{}{}
		if _, err := identity.ParsePublicKey(peer.PublicKey); err != nil {
			return fmt.Errorf("config.identity.peers public key for %q is invalid", peer.Name)
		}
	}
	if c.Guard.API != "responses" {
		return errors.New("config.guard.api must be responses")
	}
	if strings.TrimSpace(c.Guard.Model) == "" {
		return errors.New("config.guard.model is required")
	}
	supportedModels := map[string]bool{
		"gpt-5.4-2026-03-05": true,
		"gpt-5.5-2026-04-23": true,
	}
	if !supportedModels[c.Guard.Model] {
		return errors.New("config.guard.model must be a pinned GPT-5.4 or GPT-5.5 snapshot")
	}
	if err := validateEndpoint(c.Guard.Endpoint, c.Guard.AllowRemote); err != nil {
		return err
	}
	if c.Guard.APIKeyEnv != "" && !validEnvName(c.Guard.APIKeyEnv) {
		return errors.New("config.guard.api_key_env is not a valid environment variable name")
	}
	if strings.TrimSpace(c.Guard.PolicyVersion) == "" || len(c.Guard.PolicyVersion) > 128 {
		return errors.New("config.guard.policy_version is required and must not exceed 128 bytes")
	}
	if strings.TrimSpace(c.Guard.Policy) == "" || len(c.Guard.Policy) > 16*1024 {
		return errors.New("config.guard.policy is required and must not exceed 16384 bytes")
	}
	if c.Guard.PromptCacheRetention != "" && c.Guard.PromptCacheRetention != "in_memory" && c.Guard.PromptCacheRetention != "24h" {
		return errors.New("config.guard.prompt_cache_retention must be in_memory, 24h, or empty")
	}
	if c.Guard.Model == "gpt-5.5-2026-04-23" && c.Guard.PromptCacheRetention == "in_memory" {
		return errors.New("config.guard.prompt_cache_retention cannot be in_memory with GPT-5.5")
	}
	if c.Limits.MaxMessageBytes <= 0 {
		return errors.New("config.limits.max_message_bytes must be positive")
	}
	if c.Limits.MaxMessageBytes > maxMessageBytes {
		return fmt.Errorf("config.limits.max_message_bytes must not exceed %d", maxMessageBytes)
	}
	if c.Limits.MaxAuditBytes <= 0 {
		return errors.New("config.limits.max_audit_bytes must be positive")
	}
	if c.Limits.MaxAuditBytes > maxAuditBytes {
		return fmt.Errorf("config.limits.max_audit_bytes must not exceed %d", maxAuditBytes)
	}
	requestTimeout, err := time.ParseDuration(c.Limits.Timeout)
	if err != nil || requestTimeout <= 0 {
		return errors.New("config.limits.timeout must be a positive duration")
	}
	messageAge, err := time.ParseDuration(c.Limits.MaxMessageAge)
	if err != nil || messageAge <= 0 {
		return errors.New("config.limits.max_message_age must be a positive duration")
	}
	if c.Limits.MaxConcurrent <= 0 {
		return errors.New("config.limits.max_concurrent must be positive")
	}
	if c.Limits.MaxConcurrent > maxConcurrentRequests {
		return fmt.Errorf("config.limits.max_concurrent must not exceed %d", maxConcurrentRequests)
	}
	if c.Limits.MaxRequestsPerMinute <= 0 || c.Limits.MaxRequestsPerMinute > maxRequestsPerMinute {
		return fmt.Errorf("config.limits.max_requests_per_minute must be between 1 and %d", maxRequestsPerMinute)
	}
	if c.Limits.MaxGuardCallsPerHour <= 0 || c.Limits.MaxGuardCallsPerHour > maxGuardCallsPerHour {
		return fmt.Errorf("config.limits.max_guard_calls_per_hour must be between 1 and %d", maxGuardCallsPerHour)
	}
	if c.AuditDir != "" {
		if strings.IndexByte(c.AuditDir, 0) >= 0 {
			return errors.New("config.audit_dir must not contain NUL")
		}
		if !filepath.IsAbs(c.AuditDir) {
			return errors.New("config.audit_dir must be an absolute path")
		}
		// Secure audit traversal is intentionally lexical: it cleans the path
		// before opening components through descriptors. Reject a spelling that
		// the kernel could interpret differently after following a symlink.
		if filepath.Clean(c.AuditDir) != c.AuditDir {
			return errors.New("config.audit_dir must be lexically clean")
		}
	}
	return nil
}

func validateEndpoint(endpoint string, allowRemote bool) error {
	if strings.TrimSpace(endpoint) == "" {
		return errors.New("config.guard.endpoint is required")
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme == "" || u.Host == "" || u.Hostname() == "" {
		return errors.New("config.guard.endpoint must be an absolute HTTP or HTTPS URL")
	}
	if u.User != nil {
		return errors.New("config.guard.endpoint must not include credentials")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return errors.New("config.guard.endpoint must use HTTP or HTTPS")
	}

	if port := u.Port(); port != "" {
		value, err := strconv.ParseUint(port, 10, 16)
		if err != nil || value == 0 {
			return errors.New("config.guard.endpoint port must be between 1 and 65535")
		}
	}
	loopback := isLiteralLoopback(u.Hostname())
	if u.Scheme == "http" && !loopback {
		return errors.New("config.guard.endpoint permits HTTP only for loopback hosts")
	}
	if !loopback && !allowRemote {
		return errors.New("config.guard.allow_remote must be true for a remote HTTPS endpoint")
	}
	if !loopback && (u.Hostname() != "api.openai.com" || (u.Port() != "" && u.Port() != "443") || u.EscapedPath() != "/v1/responses" || u.RawQuery != "" || u.Fragment != "") {
		return errors.New("config.guard.endpoint must be the official OpenAI Responses endpoint")
	}
	return nil
}

func isLiteralLoopback(host string) bool {
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func validEnvName(name string) bool {
	for i, r := range name {
		if i == 0 {
			if r != '_' && !unicode.IsLetter(r) {
				return false
			}
			continue
		}
		if r != '_' && !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			return false
		}
	}
	return name != ""
}
