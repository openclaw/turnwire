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
	case "rotate", "revoke":
		return runIdentityChange(args[0], args[1:], opts, stdout)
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
	cfg, auditDir, err := loadEndpoint(opts)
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

func runIdentityChange(op string, args []string, opts options, stdout io.Writer) error {
	flags := flag.NewFlagSet("identity "+op, flag.ContinueOnError)
	force := flags.Bool("force", false, "confirm private-key change")
	output := flags.String("output", "", "new owner-only certificate path")
	rest, help, err := parseFlags(flags, args, stdout, identityHelp)
	if err != nil || help {
		return err
	}
	if err := requireNoArgs(rest); err != nil {
		return err
	}
	if !*force {
		return usageError("identity %s requires --force", op)
	}
	if *output == "" {
		return usageError("identity %s requires --output", op)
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
	destination, err := openCertificateOutput(*output)
	if err != nil {
		return err
	}
	defer destination.parent.Close()
	resumed, err := resumeCertificate(log, store, cfg.Identity.Name, op, destination)
	if err != nil {
		return err
	}
	var verb string
	switch op {
	case "rotate":
		verb = "Rotated"
		if !resumed {
			err = rotateIdentity(cfg, log, store, destination)
		}
	case "revoke":
		verb = "Revoked"
		if !resumed {
			err = revokeIdentity(cfg, log, store, destination)
		}
	}
	if err == nil && !opts.quiet {
		_, err = fmt.Fprintf(stdout, "%s identity; certificate: %s\n", verb, strconv.Quote(*output))
	}
	return err
}

func rotateIdentity(cfg config.Config, log *audit.Log, store *securestore.Store, destination *certificateOutput) error {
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
	return intent.publish(log, destination, false)
}

func revokeIdentity(cfg config.Config, log *audit.Log, store *securestore.Store, destination *certificateOutput) error {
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
	bundle := revocationBundle{Revocation: revocation, Checkpoint: checkpoint}
	intent, err := saveLifecycleIntent(log, cfg, "revoke", revocation.PublicKey, "", bundle)
	if err != nil {
		return err
	}
	if err := plan.Commit(); err != nil {
		return err
	}
	return intent.publish(log, destination, false)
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

func openIdentityOperation(opts options) (config.Config, string, *audit.Log, error) {
	cfg, auditDir, err := loadEndpoint(opts)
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
