package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/openclaw/turnwire/internal/approval"
	"github.com/openclaw/turnwire/internal/audit"
	"github.com/openclaw/turnwire/internal/config"
	"github.com/openclaw/turnwire/internal/identity"
	"github.com/openclaw/turnwire/internal/owneronly"
	"github.com/openclaw/turnwire/internal/securestore"
	"github.com/openclaw/turnwire/internal/strictjson"
)

type certificateOutput struct {
	parent *os.File
	name   string
}

func openCertificateOutput(path string) (*certificateOutput, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("resolve identity certificate path: %w", err)
	}
	parent, _, err := owneronly.OpenDirectoryPathDurable(filepath.Dir(absolute), false, owneronly.DirectoryOwnerControlled, "certificate parent directory")
	if err != nil {
		return nil, err
	}
	return &certificateOutput{parent: parent, name: filepath.Base(absolute)}, nil
}

func (o *certificateOutput) requireNew() error {
	f, err := owneronly.OpenAtNoFollow(o.parent, o.name, os.O_RDONLY, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	_ = f.Close()
	return fmt.Errorf("identity certificate already exists: %w", os.ErrExist)
}

func (o *certificateOutput) publish(data []byte, replay bool) error {
	data = append(bytes.Clone(data), '\n')
	err := securestore.CreateAt(o.parent, o.name, data)
	if !replay || !errors.Is(err, os.ErrExist) {
		return err
	}
	// A completed rename can survive a crash before the completion event.
	// CreateAt syncs the directory even on EEXIST. Accept only our exact file.
	f, err := owneronly.OpenAtNoFollow(o.parent, o.name, os.O_RDONLY, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := owneronly.Validate(f, owneronly.RegularFile, "identity certificate"); err != nil {
		return err
	}
	got, err := io.ReadAll(io.LimitReader(f, int64(len(data))+1))
	if err != nil {
		return err
	}
	if !bytes.Equal(got, data) {
		return fmt.Errorf("identity certificate destination is occupied: %w", os.ErrExist)
	}
	return nil
}

// The audit lock serializes key changes. The encrypted journal retains only
// the signed public certificate, sufficient to recover after key replacement
// or deletion without keeping an additional copy of a private key.
type lifecycleIntent struct {
	operation   string
	identity    string
	deployment  string
	oldKey      string
	newKey      string
	certificate string
}

const certificateReady = "identity_certificate_ready"

func saveLifecycleIntent(log *audit.Log, cfg config.Config, op, oldKey, newKey string, value any) (lifecycleIntent, error) {
	data, err := json.Marshal(value)
	if err != nil {
		return lifecycleIntent{}, err
	}
	intent := lifecycleIntent{op, cfg.Identity.Name, cfg.Deployment.ID, oldKey, newKey, string(data)}
	_, err = log.Append(audit.Event{EventID: "certificate-ready:" + oldKey + ":" + newKey, ExchangeID: "identity:" + cfg.Identity.Name,
		RequestID: "identity-" + op, ConversationID: "deployment:" + cfg.Deployment.ID, Type: certificateReady, Status: "prepared", Text: string(data),
		Details: map[string]string{"operation": op, "identity": cfg.Identity.Name, "deployment": cfg.Deployment.ID, "previous_public_key": oldKey,
			"new_public_key": newKey}})
	return intent, err
}

func unfinishedCertificate(log *audit.Log) (*lifecycleIntent, error) {
	var pending *lifecycleIntent
	err := log.Scan(func(e audit.Entry) error {
		switch e.Type {
		case certificateReady:
			p := lifecycleIntent{e.Details["operation"], e.Details["identity"], e.Details["deployment"], e.Details["previous_public_key"],
				e.Details["new_public_key"], e.Text}
			if (p.operation != "rotate" && p.operation != "revoke") || p.identity == "" || p.oldKey == "" ||
				(p.operation == "rotate") != (p.newKey != "") || !json.Valid([]byte(p.certificate)) {
				return errors.New("invalid pending identity certificate")
			}
			pending = &p
		case "identity_rotated":
			if pending != nil && pending.operation == "rotate" && e.Details["new_public_key"] == pending.newKey {
				pending = nil
			}
		case "identity_revoked":
			if pending != nil && pending.operation == "revoke" && e.Details["public_key"] == pending.oldKey {
				pending = nil
			}
		}
		return nil
	})
	return pending, err
}

func (p lifecycleIntent) publish(log *audit.Log, output *certificateOutput, retry bool) error {
	if err := output.publish([]byte(p.certificate), retry); err != nil {
		return fmt.Errorf("publish committed identity certificate (rerun identity %s with a new output to recover): %w", p.operation, err)
	}
	event := audit.Event{ExchangeID: "identity:" + p.identity, ConversationID: "deployment:" + p.deployment, Status: "completed"}
	if p.operation == "rotate" {
		event.EventID = "identity-rotation-completed:" + p.newKey
		event.RequestID = "identity-rotation"
		event.Type = "identity_rotated"
		event.Details = map[string]string{"previous_public_key": p.oldKey, "new_public_key": p.newKey}
	} else {
		event.EventID = "identity-revocation-completed:" + p.oldKey
		event.RequestID = "identity-revocation"
		event.Type = "identity_revoked"
		event.Details = map[string]string{"public_key": p.oldKey}
	}
	_, err := log.Append(event)
	return err
}

func (p lifecycleIntent) committed(store *securestore.Store) (bool, error) {
	signer, err := identity.LoadState(store, p.identity, false)
	if errors.Is(err, os.ErrNotExist) && p.operation == "revoke" {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	if signer.PublicKey() == p.oldKey {
		return false, nil
	}
	if p.operation == "rotate" && signer.PublicKey() == p.newKey {
		return true, nil
	}
	return false, errors.New("pending certificate disagrees with installed identity")
}

// External artifacts must not claim a filename reserved for future state.
func requireExternalOutput(store *securestore.Store, parent *os.File) error {
	inState, err := store.AliasesDirectory(parent)
	if err != nil {
		return err
	}
	if inState {
		return errors.New("certificate output must be outside the state directory")
	}
	approvals, err := approval.OpenState(store, false)
	if err == nil {
		defer approvals.Close()
		inApprovals, err := approvals.AliasesDirectory(parent)
		if err != nil {
			return err
		}
		if inApprovals {
			return errors.New("certificate output must be outside the approvals directory")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

type revocationBundle struct {
	Revocation identity.Revocation `json:"revocation"`
	Checkpoint identity.Checkpoint `json:"checkpoint"`
}

func (p lifecycleIntent) verifyRevocation() error {
	data := []byte(p.certificate)
	if err := strictjson.ValidateUniqueKeys(data); err != nil {
		return err
	}
	var bundle revocationBundle
	if err := json.Unmarshal(data, &bundle); err != nil {
		return err
	}
	if err := identity.VerifyRevocation(bundle.Revocation, p.identity, p.oldKey); err != nil {
		return err
	}
	if bundle.Checkpoint.Identity != p.identity || bundle.Checkpoint.PublicKey != p.oldKey {
		return errors.New("checkpoint does not match the revoked identity")
	}
	return identity.VerifyCheckpoint(bundle.Checkpoint)
}

func resumeCertificate(log *audit.Log, store *securestore.Store, name, op string, out *certificateOutput) (bool, error) {
	if err := requireExternalOutput(store, out.parent); err != nil {
		return false, err
	}
	p, err := unfinishedCertificate(log)
	if err != nil {
		return false, err
	}
	if p != nil {
		committed, err := p.committed(store)
		if err != nil {
			return false, err
		}
		if committed {
			if op != p.operation || name != p.identity {
				return false, fmt.Errorf("finish identity %s for %q before changing the key again", p.operation, p.identity)
			}
			if op == "revoke" {
				if err := p.verifyRevocation(); err != nil {
					return false, fmt.Errorf("verify pending revocation: %w", err)
				}
			}
			return true, p.publish(log, out, true)
		}
	}
	return false, out.requireNew()
}
