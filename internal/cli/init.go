package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"

	"github.com/openclaw/turnwire/internal/approval"
	"github.com/openclaw/turnwire/internal/audit"
	"github.com/openclaw/turnwire/internal/config"
	"github.com/openclaw/turnwire/internal/identity"
)

func runInit(args []string, opts options, stdout io.Writer) error {
	cfg := config.Default()
	flags := flag.NewFlagSet("init", flag.ContinueOnError)
	var force bool
	flags.BoolVar(&force, "force", false, "replace an existing configuration")
	flags.StringVar(&cfg.Identity.Name, "identity", cfg.Identity.Name, "endpoint identity name")
	flags.StringVar(&cfg.Deployment.ID, "deployment-id", cfg.Deployment.ID, "tunnel or app deployment identity")
	flags.StringVar(&cfg.Guard.Endpoint, "endpoint", cfg.Guard.Endpoint, "OpenAI Responses endpoint")
	flags.StringVar(&cfg.Guard.Model, "model", cfg.Guard.Model, "guard model")
	flags.StringVar(&cfg.Guard.APIKeyEnv, "api-key-env", cfg.Guard.APIKeyEnv, "API key environment variable")
	flags.StringVar(&cfg.Guard.Policy, "policy", cfg.Guard.Policy, "channel policy")
	flags.StringVar(&cfg.Guard.PolicyVersion, "policy-version", cfg.Guard.PolicyVersion, "policy version")
	flags.StringVar(&cfg.Guard.PromptCacheRetention, "prompt-cache-retention", cfg.Guard.PromptCacheRetention, "in_memory, 24h, or empty")
	flags.BoolVar(&cfg.Guard.AllowRemote, "allow-remote", cfg.Guard.AllowRemote, "permit a remote HTTPS endpoint")
	rest, help, err := parseFlags(flags, args, stdout, initHelp)
	if err != nil || help {
		return err
	}
	if err := requireNoArgs(rest); err != nil {
		return err
	}

	specified := make(map[string]bool)
	flags.Visit(func(f *flag.Flag) { specified[f.Name] = true })
	if !specified["deployment-id"] {
		cfg.Deployment.ID = cfg.Identity.Name
	}
	if cfg.Guard.Model == "gpt-5.5-2026-04-23" && !specified["prompt-cache-retention"] {
		cfg.Guard.PromptCacheRetention = "24h"
	}

	configPath := opts.configPath
	if configPath == "" {
		configPath = config.DefaultConfigPath()
	}
	if configPath == "" {
		return errors.New("cannot determine the default config path; use --config")
	}
	cfg.AuditDir, err = resolveAuditDir(cfg, opts.dataDir)
	if err != nil {
		return err
	}
	if err := cfg.Validate(); err != nil {
		return usageError("%v", err)
	}
	log, err := openInitAudit(cfg.AuditDir, cfg.Identity.Name, cfg.Limits.MaxAuditBytes)
	if err != nil {
		return fmt.Errorf("initialize audit log: %w", err)
	}
	defer log.Close()
	if err := requireAuditCapacity(log); err != nil {
		return fmt.Errorf("initialize audit log: %w", err)
	}
	store, err := log.OpenState()
	if err != nil {
		return err
	}
	defer store.Close()
	// A revoked key may be absent while its signed certificate is still
	// pending publication. Recreating it here would prevent recovery.
	pending, err := unfinishedCertificate(log)
	if err != nil {
		return err
	}
	if pending != nil {
		committed, err := pending.committed(store)
		if err != nil {
			return err
		}
		if committed {
			return fmt.Errorf("finish identity %s for %q before reinitializing", pending.operation, pending.identity)
		}
	}
	signer, err := identity.LoadState(store, cfg.Identity.Name, true)
	if err != nil {
		return fmt.Errorf("initialize identity: %w", err)
	}
	approvalStore, err := approval.Open(cfg.AuditDir, true)
	if err != nil {
		return fmt.Errorf("initialize approvals: %w", err)
	}
	defer approvalStore.Close()
	aliasesAudit, err := log.AliasesPath(configPath)
	if err != nil {
		return fmt.Errorf("validate config path: %w", err)
	}
	if aliasesAudit {
		return errors.New("config path must not name the audit log")
	}
	guardDestination := func(parent *os.File, name string) error {
		aliasesState, guardErr := log.AliasesDirectory(parent)
		if guardErr != nil {
			return guardErr
		}
		aliasesApprovals, guardErr := approvalStore.AliasesDirectory(parent)
		if guardErr != nil {
			return guardErr
		}
		if aliasesState || aliasesApprovals {
			return errors.New("config path must be outside Turnwire state directories")
		}
		aliases, guardErr := log.AliasesEntry(parent, name)
		if guardErr != nil {
			return guardErr
		}
		if aliases {
			return errors.New("config path must not name the audit log")
		}
		return nil
	}
	if err := config.WriteGuarded(configPath, cfg, force, guardDestination); err != nil {
		return err
	}
	if !opts.quiet {
		lines := []string{
			"Initialized Turnwire\n",
			fmt.Sprintf("Identity: %s\n", strconv.Quote(cfg.Identity.Name)),
			fmt.Sprintf("Public key: %s\n", signer.PublicKey()),
			fmt.Sprintf("Config: %s\n", strconv.Quote(configPath)),
			fmt.Sprintf("Audit:  %s\n", strconv.Quote(cfg.AuditDir)),
			"Next: exchange public keys, run `turnwire peer add`, then `turnwire doctor --probe`\n",
		}
		for _, line := range lines {
			if err := writeOutput(stdout, []byte(line)); err != nil {
				return err
			}
		}
	}
	return nil
}

// Only bootstrap a missing history for a directory without an established
// identity. --force replaces the configuration, never the replay history.
func openInitAudit(dir, name string, limit int64) (*audit.Log, error) {
	log, err := audit.OpenExistingWithQuota(dir, limit)
	if !errors.Is(err, os.ErrNotExist) {
		return log, err
	}
	if _, keyErr := identity.LoadOrCreate(dir, name, false); keyErr == nil {
		return nil, fmt.Errorf("existing identity is missing its audit history: %w", err)
	} else if !errors.Is(keyErr, os.ErrNotExist) {
		return nil, keyErr
	}
	return audit.OpenWithQuota(dir, limit)
}
