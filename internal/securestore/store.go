// Package securestore provides small immutable files in an owner-only directory.
package securestore

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/openclaw/turnwire/internal/owneronly"
)

const maxFileBytes = 2 << 20

// ErrPublishedNotSynced means this write installed its value at the final
// name, but syncing the parent directory failed.
var ErrPublishedNotSynced = errors.New("stored value published without a successful directory sync")

// Fits reports whether data is a non-empty value within the file size cap.
func Fits(data []byte) bool {
	return len(data) > 0 && len(data) <= maxFileBytes
}

// Store holds a validated directory descriptor for no-follow file operations.
type Store struct {
	directory     *os.File
	syncDirectory func(*os.File) error
}

// Open opens or creates an owner-only directory.
func Open(path string, create bool, label string) (*Store, error) {
	directory, _, err := owneronly.OpenDirectoryPathDurable(
		path,
		create,
		owneronly.DirectoryOwnerOnly,
		label,
	)
	if err != nil {
		return nil, err
	}
	return &Store{directory: directory, syncDirectory: (*os.File).Sync}, nil
}

// OpenDirectory returns a store bound to the caller's directory inode. The
// caller and the returned store each own an independent descriptor.
func OpenDirectory(dir *os.File) (*Store, error) {
	held, err := owneronly.ReopenDirectory(dir)
	if err != nil {
		return nil, err
	}
	if _, err := owneronly.Validate(held, owneronly.Directory, "state directory"); err != nil {
		_ = held.Close()
		return nil, err
	}
	return &Store{directory: held, syncDirectory: (*os.File).Sync}, nil
}

// OpenChild opens an owner-only child of the held directory, optionally creating it.
func (s *Store) OpenChild(name string, create bool) (*Store, error) {
	if s == nil || s.directory == nil {
		return nil, errors.New("secure store directory is not open")
	}
	child, err := owneronly.OpenDirectoryAtNoFollow(s.directory, name)
	created := false
	if create && errors.Is(err, os.ErrNotExist) {
		mkdirErr := owneronly.MkdirAt(s.directory, name, 0o700)
		if mkdirErr != nil && !errors.Is(mkdirErr, os.ErrExist) {
			return nil, mkdirErr
		}
		created = mkdirErr == nil
		child, err = owneronly.OpenDirectoryAtNoFollow(s.directory, name)
	}
	if err != nil {
		return nil, err
	}
	fail := func(err error) (*Store, error) {
		_ = child.Close()
		return nil, err
	}
	if created {
		if err := child.Chmod(0o700); err != nil {
			return fail(err)
		}
	}
	if _, err := owneronly.Validate(child, owneronly.Directory, name); err != nil {
		return fail(err)
	}
	// A previous creator may have been interrupted between mkdir and sync.
	if create {
		if err := s.syncDirectory(child); err != nil {
			return fail(err)
		}
		if err := s.syncDirectory(s.directory); err != nil {
			return fail(err)
		}
	}
	return &Store{directory: child, syncDirectory: s.syncDirectory}, nil
}

// Close releases the held directory descriptor.
func (s *Store) Close() error {
	if s == nil || s.directory == nil {
		return nil
	}
	err := s.directory.Close()
	s.directory = nil
	return err
}

// AliasesDirectory reports whether candidate is this store's held directory.
func (s *Store) AliasesDirectory(candidate *os.File) (bool, error) {
	if s == nil || s.directory == nil || candidate == nil {
		return false, errors.New("secure store directory is not open")
	}
	storeInfo, err := s.directory.Stat()
	if err != nil {
		return false, fmt.Errorf("inspect secure store directory: %w", err)
	}
	candidateInfo, err := candidate.Stat()
	if err != nil {
		return false, fmt.Errorf("inspect candidate directory: %w", err)
	}
	return os.SameFile(storeInfo, candidateInfo), nil
}

// Create writes and syncs a new immutable owner-only file.
func (s *Store) Create(name string, data []byte) error {
	return s.write(name, data, owneronly.RenameExclusiveAt)
}

// Replace atomically writes and syncs an owner-only value. The destination is
// selected relative to the already-validated directory descriptor.
func (s *Store) Replace(name string, data []byte) error {
	return s.write(name, data, owneronly.RenameAt)
}

// Stage and sync the complete value before making its final name visible.
func (s *Store) write(name string, data []byte, publish func(*os.File, string, string) error) error {
	if err := validateName(name); err != nil {
		return err
	}
	return s.publish(name, data, publish)
}

func (s *Store) publish(name string, data []byte, publish func(*os.File, string, string) error) error {
	if len(data) == 0 || len(data) > maxFileBytes {
		return errors.New("secure store value has an invalid size")
	}
	return s.stage(name, func(w io.Writer) error { return writeAll(w, data) }, publish)
}

// stage publishes only after the producer finishes and the staged inode is synced.
func (s *Store) stage(name string, write func(io.Writer) error, publish func(*os.File, string, string) error) error {
	var temporaryName string
	var temporary *os.File
	for attempt := 0; attempt < 100; attempt++ {
		var random [12]byte
		if _, err := rand.Read(random[:]); err != nil {
			return fmt.Errorf("generate secure store temporary name: %w", err)
		}
		temporaryName = ".turnwire-" + hex.EncodeToString(random[:]) + ".tmp"
		file, err := owneronly.OpenAtNoFollow(s.directory, temporaryName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if errors.Is(err, os.ErrExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("create secure store temporary value: %w", err)
		}
		temporary = file
		break
	}
	if temporary == nil {
		return errors.New("create secure store temporary value: too many name collisions")
	}
	cleanup := true
	defer func() {
		_ = temporary.Close()
		if cleanup {
			_ = owneronly.UnlinkAt(s.directory, temporaryName)
		}
	}()
	if err := temporary.Chmod(0o600); err != nil {
		return fmt.Errorf("secure stored value: %w", err)
	}
	if _, err := owneronly.Validate(temporary, owneronly.RegularFile, "secure stored value"); err != nil {
		return err
	}
	if err := write(temporary); err != nil {
		return fmt.Errorf("write secure stored value: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		return fmt.Errorf("sync secure stored value: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close secure stored value: %w", err)
	}
	publishErr := publish(s.directory, temporaryName, name)
	if publishErr != nil {
		if !errors.Is(publishErr, os.ErrExist) {
			return fmt.Errorf("publish secure stored value: %w", publishErr)
		}
		if err := owneronly.UnlinkAt(s.directory, temporaryName); err != nil {
			return fmt.Errorf("remove unpublished temporary value: %w", err)
		}
	}
	cleanup = false
	// An existing value may have been renamed by a writer whose directory
	// sync failed. Establish durability before the caller accepts a replay.
	if err := s.syncDirectory(s.directory); err != nil {
		if publishErr == nil {
			return fmt.Errorf("%w: %w", ErrPublishedNotSynced, err)
		}
		return fmt.Errorf("sync secure store directory: %w", err)
	}
	return publishErr
}

// CreateAt publishes a complete owner-only file in a caller-validated
// directory. The borrowed descriptor stays open and the final name must be new.
func CreateAt(directory *os.File, name string, data []byte) error {
	store := Store{directory: directory, syncDirectory: (*os.File).Sync}
	return store.publish(name, data, owneronly.RenameExclusiveAt)
}

// CreateStreamAt publishes an owner-only file without buffering the full
// stream. An interrupted or failed producer cannot expose a partial final file.
func CreateStreamAt(directory *os.File, name string, write func(io.Writer) error) error {
	exists, err := owneronly.EntryExistsAt(directory, name)
	if err != nil {
		return err
	}
	if exists {
		return os.ErrExist
	}
	// A competing producer can still win after this check.

	store := Store{directory: directory, syncDirectory: (*os.File).Sync}
	return store.stage(name, write, owneronly.RenameExclusiveAt)
}

// Delete durably removes one secure value.
func (s *Store) Delete(name string) error {
	if err := validateName(name); err != nil {
		return err
	}
	if err := owneronly.UnlinkAt(s.directory, name); err != nil {
		return err
	}
	return s.directory.Sync()
}

// Read reads one validated owner-only file with a fixed memory bound.
func (s *Store) Read(name string) ([]byte, error) {
	if err := validateName(name); err != nil {
		return nil, err
	}
	file, err := owneronly.OpenAtNoFollow(s.directory, name, os.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	if _, err := owneronly.Validate(file, owneronly.RegularFile, "secure stored value"); err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(file, maxFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read secure stored value: %w", err)
	}
	if len(data) == 0 || len(data) > maxFileBytes {
		return nil, errors.New("secure stored value has an invalid size")
	}
	return data, nil
}

func validateName(name string) error {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\\\x00") {
		return errors.New("secure store file name is invalid")
	}
	return nil
}

func writeAll(writer io.Writer, data []byte) error {
	for len(data) > 0 {
		written, err := writer.Write(data)
		if err != nil {
			return err
		}
		if written == 0 {
			return io.ErrShortWrite
		}
		data = data[written:]
	}
	return nil
}
