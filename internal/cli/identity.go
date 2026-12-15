package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"strconv"
	"time"

	"github.com/openclaw/turnwire/internal/attestation"
	"github.com/openclaw/turnwire/internal/audit"
	"github.com/openclaw/turnwire/internal/config"
	"github.com/openclaw/turnwire/internal/identity"
	"github.com/openclaw/turnwire/internal/securestore"
)

func runIdentity(args []string, opts options, stdout io.Writer) error {
	if len(args) == 0 {
		return usageError("usage: turnwire identity <show|rotate|revoke>")
	}
	switch args[0] {
	case "show":
		return runIdentityShow(args[1:], opts, stdout)
	case "rotate":
		return runIdentityRotate(args[1:], opts, stdout)
	case "revoke":
		return runIdentityRevoke(args[1:], opts, stdout)
	default:
		return usageError("unknown identity command %q", args[0])
	}
}

func runIdentityShow(args []string, opts options, stdout io.Writer) error {
	flags := flag.NewFlagSet("identity show", flag.ContinueOnError)
	var asJSON bool
	flags.BoolVar(&asJSON, "json", false, "emit JSON")
	rest, help, err := parseFlags(flags, args, stdout, identityHelp)
	if err != nil || help {
		return err
	}
	if err := requireNoArgs(rest); err != nil {
		return err
	}
	cfg, err := config.Load(opts.configPath)
	if err != nil {
		return err
	}
	auditDir, err := resolveAuditDir(cfg, opts.dataDir)
	if err != nil {
		return err
	}
	signer, err := identity.LoadOrCreate(auditDir, cfg.Identity.Name, false)
	if err != nil {
		return err
	}
	value := map[string]string{"identity": cfg.Identity.Name, "public_key": signer.PublicKey()}
	if asJSON {
		return writeJSONOutput(stdout, value)
	}
	_, err = fmt.Fprintf(stdout, "Identity: %s\nPublic key: %s\n", cfg.Identity.Name, signer.PublicKey())
	return err
}

func runIdentityRotate(args []string, opts options, stdout io.Writer) error {
	flags := flag.NewFlagSet("identity rotate", flag.ContinueOnError)
	var force bool
	var output string
	flags.BoolVar(&force, "force", false, "confirm private-key replacement")
	flags.StringVar(&output, "output", "", "new owner-only transition certificate path")
	rest, help, err := parseFlags(flags, args, stdout, identityHelp)
	if err != nil || help {
		return err
	}
	if err := requireNoArgs(rest); err != nil {
		return err
	}
	if !force {
		return usageError("identity rotate requires --force")
	}
	if output == "" {
		return usageError("identity rotate requires --output")
	}
	cfg, _, log, err := openIdentityOperation(opts)
	if err != nil {
		return err
	}
	defer log.Close()
	store, err := log.OpenState()
	if err != nil {
		return err
	}
	defer store.Close()
	destination, err := openCertificateOutput(output)
	if err != nil {
		return err
	}
	defer destination.parent.Close()
	if resumed, err := resumeCertificate(log, store, cfg.Identity.Name, "rotate", destination); err != nil {
		return err
	} else if resumed {
		return reportIdentityChange(stdout, opts, "Rotated", output)
	}
	plan, err := identity.PrepareRotation(store, cfg.Identity.Name, time.Now())
	if err != nil {
		return err
	}
	rotation := plan.Certificate()
	if _, err := log.Append(audit.Event{
		EventID: "identity-rotation-prepared:" + rotation.NewPublicKey, ExchangeID: "identity:" + cfg.Identity.Name,
		RequestID: "identity-rotation", ConversationID: "deployment:" + cfg.Deployment.ID,
		Type: "identity_rotation_prepared", Status: "prepared",
		Details: map[string]string{
			"previous_public_key": rotation.PreviousPublicKey, "new_public_key": rotation.NewPublicKey,
			"created_at": rotation.CreatedAt, "previous_signature": rotation.PreviousSignature,
			"new_signature": rotation.NewSignature,
		},
	}); err != nil {
		return fmt.Errorf("record prepared identity rotation: %w", err)
	}
	intent, err := saveLifecycleIntent(log, cfg, "rotate", rotation.PreviousPublicKey, rotation.NewPublicKey, rotation)
	if err != nil {
		return fmt.Errorf("record identity certificate: %w", err)
	}
	if err := plan.Commit(); err != nil {
		return err
	}
	if err := intent.publish(log, destination, false); err != nil {
		return err
	}
	return reportIdentityChange(stdout, opts, "Rotated", output)
}

func runIdentityRevoke(args []string, opts options, stdout io.Writer) error {
	flags := flag.NewFlagSet("identity revoke", flag.ContinueOnError)
	var force bool
	var output string
	flags.BoolVar(&force, "force", false, "confirm private-key destruction")
	flags.StringVar(&output, "output", "", "new owner-only revocation certificate path")
	rest, help, err := parseFlags(flags, args, stdout, identityHelp)
	if err != nil || help {
		return err
	}
	if err := requireNoArgs(rest); err != nil {
		return err
	}
	if !force {
		return usageError("identity revoke requires --force")
	}
	if output == "" {
		return usageError("identity revoke requires --output")
	}
	cfg, _, log, err := openIdentityOperation(opts)
	if err != nil {
		return err
	}
	defer log.Close()
	store, err := log.OpenState()
	if err != nil {
		return err
	}
	defer store.Close()
	destination, err := openCertificateOutput(output)
	if err != nil {
		return err
	}
	defer destination.parent.Close()
	if resumed, err := resumeCertificate(log, store, cfg.Identity.Name, "revoke", destination); err != nil {
		return err
	} else if resumed {
		return reportIdentityChange(stdout, opts, "Revoked", output)
	}
	plan, err := identity.PrepareRevocation(store, cfg.Identity.Name, time.Now())
	if err != nil {
		return err
	}
	revocation := plan.Certificate()
	if _, err := log.Append(audit.Event{
		EventID: "identity-revocation-prepared:" + revocation.PublicKey, ExchangeID: "identity:" + cfg.Identity.Name,
		RequestID: "identity-revocation", ConversationID: "deployment:" + cfg.Deployment.ID,
		Type: "identity_revocation_prepared", Status: "prepared",
		Details: map[string]string{
			"public_key": revocation.PublicKey, "created_at": revocation.CreatedAt,
			"signature": revocation.Signature,
		},
	}); err != nil {
		return fmt.Errorf("record prepared identity revocation: %w", err)
	}
	sequence, head, err := log.Head()
	if err != nil {
		return err
	}
	signer, err := loadRevocationSigner(store, revocation)
	if err != nil {
		return err
	}
	deployment, err := attestation.Measure(cfg, signer.PublicKey())
	if err != nil {
		return err
	}
	checkpoint, err := signer.Checkpoint(sequence, head, deployment.Digest, time.Now())
	if err != nil {
		return err
	}
	bundle := struct {
		Revocation identity.Revocation `json:"revocation"`
		Checkpoint identity.Checkpoint `json:"checkpoint"`
	}{Revocation: revocation, Checkpoint: checkpoint}
	intent, err := saveLifecycleIntent(log, cfg, "revoke", revocation.PublicKey, "", bundle)
	if err != nil {
		return err
	}
	if err := plan.Commit(); err != nil {
		return err
	}
	if err := intent.publish(log, destination, false); err != nil {
		return err
	}
	return reportIdentityChange(stdout, opts, "Revoked", output)
}

func loadRevocationSigner(store *securestore.Store, cert identity.Revocation) (*identity.Signer, error) {
	signer, err := identity.LoadState(store, cert.Identity, false)
	if err != nil {
		return nil, err
	}
	if signer.PublicKey() != cert.PublicKey {
		return nil, errors.New("identity changed before revocation checkpoint")
	}
	return signer, nil
}

func reportIdentityChange(stdout io.Writer, opts options, verb, path string) error {
	if opts.quiet {
		return nil
	}
	_, err := fmt.Fprintf(stdout, "%s identity; certificate: %s\n", verb, strconv.Quote(path))
	return err
}

func openIdentityOperation(opts options) (config.Config, string, *audit.Log, error) {
	cfg, err := config.Load(opts.configPath)
	if err != nil {
		return config.Config{}, "", nil, err
	}
	auditDir, err := resolveAuditDir(cfg, opts.dataDir)
	if err != nil {
		return config.Config{}, "", nil, err
	}
	log, err := audit.OpenExistingWithQuota(auditDir, cfg.Limits.MaxAuditBytes)
	if err != nil {
		return config.Config{}, "", nil, fmt.Errorf("lock endpoint state: %w", err)
	}
	return cfg, auditDir, log, nil
}

func runCheckpoint(args []string, opts options, stdout io.Writer) error {
	if len(args) != 0 {
		return usageError("checkpoint accepts no arguments")
	}
	cfg, _, log, err := openIdentityOperation(opts)
	if err != nil {
		return err
	}
	defer log.Close()
	checkpoint, err := signAuditHead(log, cfg)
	if err != nil {
		return err
	}
	return writeJSONOutput(stdout, checkpoint)
}

func signAuditHead(log *audit.Log, cfg config.Config) (identity.Checkpoint, error) {
	store, err := log.OpenState()
	if err != nil {
		return identity.Checkpoint{}, err
	}
	defer store.Close()
	signer, err := identity.LoadState(store, cfg.Identity.Name, false)
	if err != nil {
		return identity.Checkpoint{}, err
	}
	seq, head, err := log.Head()
	if err != nil {
		return identity.Checkpoint{}, err
	}
	deployment, err := attestation.Measure(cfg, signer.PublicKey())
	if err != nil {
		return identity.Checkpoint{}, err
	}
	return signer.Checkpoint(seq, head, deployment.Digest, time.Now())
}
