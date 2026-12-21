package audit

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"

	"github.com/openclaw/turnwire/internal/testutil"
)

func TestAppendReadAllPreservesExactUnicodeAndPermissions(t *testing.T) {
	dir := filepath.Join(testutil.PrivateTempDir(t), "audit")
	log, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })

	text := "precomposed caf\u00e9 / decomposed cafe\u0301\r\nemoji: \U0001f9d1\U0001f3fd\u200d\U0001f4bb\nquotes: \\\" <>& \u2028"
	event := testEvent("event-1", text)
	event.Details = map[string]string{"model_explanation": "sensitive-derived-detail"}
	entry, err := log.Append(event)
	if err != nil {
		t.Fatal(err)
	}
	if entry.Text != text || len(entry.Text) != len(text) || !utf8.ValidString(entry.Text) {
		t.Fatalf("text changed during append: got %q, want %q", entry.Text, text)
	}
	if !strings.HasSuffix(entry.Timestamp, "Z") {
		t.Fatalf("timestamp is not UTC: %q", entry.Timestamp)
	}
	if entry.PreviousHash != genesisHash {
		t.Fatalf("first previous hash = %q, want genesis hash", entry.PreviousHash)
	}

	entries, err := log.ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Text != text {
		t.Fatalf("read text changed: %#v", entries)
	}
	if err := log.Verify(); err != nil {
		t.Fatalf("Verify() = %v", err)
	}
	var scanned []string
	if err := log.Scan(func(entry Entry) error {
		scanned = append(scanned, entry.Text)
		return nil
	}); err != nil {
		t.Fatalf("Scan() = %v", err)
	}
	if len(scanned) != 1 || scanned[0] != text {
		t.Fatalf("scanned text changed: %#v", scanned)
	}

	dirInfo, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := dirInfo.Mode().Perm(); got != 0o700 {
		t.Fatalf("directory mode = %o, want 700", got)
	}
	fileInfo, err := os.Stat(log.Path())
	if err != nil {
		t.Fatal(err)
	}
	if got := fileInfo.Mode().Perm(); got != 0o600 {
		t.Fatalf("file mode = %o, want 600", got)
	}
	raw, err := os.ReadFile(log.Path())
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte(text)) || bytes.Contains(raw, []byte("sensitive-derived-detail")) || !bytes.Contains(raw, []byte(`"payload_ciphertext"`)) {
		t.Fatalf("audit record exposed plaintext or omitted ciphertext: %q", raw)
	}
	keyInfo, err := os.Stat(filepath.Join(dir, keyFileName))
	if err != nil {
		t.Fatal(err)
	}
	if got := keyInfo.Mode().Perm(); got != 0o600 {
		t.Fatalf("key mode = %o, want 600", got)
	}
}

func TestAppendWithReferenceCopiesDetails(t *testing.T) {
	log, err := Open(filepath.Join(testutil.PrivateTempDir(t), "audit"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })

	for i, details := range []map[string]string{nil, {}} {
		event := testEvent(fmt.Sprintf("empty-%d", i), "body")
		event.Details = details
		entry, _, err := log.AppendWithReference(event)
		if err != nil {
			t.Fatal(err)
		}
		if entry.Details != nil {
			t.Fatalf("empty details %#v returned as %#v, want nil", details, entry.Details)
		}
	}

	event := testEvent("with-details", "body")
	event.Details = map[string]string{"step": "issued"}
	entry, ref, err := log.AppendWithReference(event)
	if err != nil {
		t.Fatal(err)
	}
	event.Details["step"] = "changed input"
	if got := entry.Details["step"]; got != "issued" {
		t.Fatalf("returned entry changed with input: %q", got)
	}
	entry.Details["step"] = "changed result"
	stored, err := log.ReadReference(ref)
	if err != nil {
		t.Fatal(err)
	}
	if got := stored.Details["step"]; got != "issued" {
		t.Fatalf("stored details changed after append: %q", got)
	}
}

func TestEntryReferencesSupportVerifiedIndexedReads(t *testing.T) {
	log, err := Open(filepath.Join(testutil.PrivateTempDir(t), "audit"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })

	first, firstReference, err := log.AppendWithReference(testEvent("event-1", "first"))
	if err != nil {
		t.Fatal(err)
	}
	second, secondReference, err := log.AppendWithReference(testEvent("event-2", "second reply \U0001f30d"))
	if err != nil {
		t.Fatal(err)
	}
	if firstReference.offset != 0 || firstReference.length <= 1 ||
		firstReference.seq != first.Seq || firstReference.entryHash != first.EntryHash {
		t.Fatalf("first reference = %#v for entry %#v", firstReference, first)
	}
	if secondReference.offset != firstReference.length ||
		secondReference.seq != second.Seq || secondReference.entryHash != second.EntryHash {
		t.Fatalf("second reference = %#v after %#v", secondReference, firstReference)
	}

	var scanned []EntryReference
	if err := log.ScanWithReferences(func(_ Entry, reference EntryReference) error {
		scanned = append(scanned, reference)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(scanned) != 2 || scanned[0] != firstReference || scanned[1] != secondReference {
		t.Fatalf("scanned references = %#v, want %#v, %#v", scanned, firstReference, secondReference)
	}
	got, err := log.ReadReference(secondReference)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, second) {
		t.Fatalf("referenced entry = %#v, want %#v", got, second)
	}

	wrongIdentity := secondReference
	wrongIdentity.entryHash = first.EntryHash
	if _, err := log.ReadReference(wrongIdentity); err == nil {
		t.Fatal("ReadReference accepted a mismatched entry identity")
	}
	outside := secondReference
	outside.offset++
	if _, err := log.ReadReference(outside); err == nil {
		t.Fatal("ReadReference accepted a reference past the verified boundary")
	}
}

func TestScanRejectsCRLFInsteadOfDriftingReferenceOffsets(t *testing.T) {
	dir := filepath.Join(testutil.PrivateTempDir(t), "audit")
	log, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := log.Append(testEvent("event-1", "first")); err != nil {
		t.Fatal(err)
	}
	if _, err := log.Append(testEvent("event-2", "second")); err != nil {
		t.Fatal(err)
	}
	path := log.Path()
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	crlf := strings.ReplaceAll(string(raw), "\n", "\r\n")
	if err := os.WriteFile(path, []byte(crlf), 0o600); err != nil {
		t.Fatal(err)
	}

	if reopened, err := Open(dir); err == nil {
		_ = reopened.Close()
		t.Fatal("Open accepted noncanonical CRLF audit records")
	}
}

func TestConcurrentAppendProducesSingleValidChain(t *testing.T) {
	dir := filepath.Join(testutil.PrivateTempDir(t), "audit")
	log, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })

	const count = 128
	errs := make(chan error, count)
	var wg sync.WaitGroup
	for i := 0; i < count; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, appendErr := log.Append(testEvent(fmt.Sprintf("event-%03d", i), fmt.Sprintf("text-%03d", i)))
			errs <- appendErr
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}

	entries, err := log.ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != count {
		t.Fatalf("entry count = %d, want %d", len(entries), count)
	}
	previousHash := genesisHash
	seen := make(map[string]bool, count)
	for i, entry := range entries {
		if entry.Seq != uint64(i+1) {
			t.Fatalf("entry %d sequence = %d", i, entry.Seq)
		}
		if entry.PreviousHash != previousHash {
			t.Fatalf("entry %d previous hash does not link", i)
		}
		if seen[entry.EventID] {
			t.Fatalf("duplicate event ID %q", entry.EventID)
		}
		seen[entry.EventID] = true
		previousHash = entry.EntryHash
	}
	if err := log.Verify(); err != nil {
		t.Fatalf("Log.Verify() = %v", err)
	}
}

func TestTamperingIsDetectedAndOpenRefusesLog(t *testing.T) {
	dir := filepath.Join(testutil.PrivateTempDir(t), "audit")
	log, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if _, err := log.Append(testEvent(fmt.Sprintf("event-%d", i), fmt.Sprintf("original-%d", i))); err != nil {
			t.Fatal(err)
		}
	}
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}

	entries, err := readEntries(dir)
	if err != nil {
		t.Fatal(err)
	}
	entries[1].Text = "tampered"
	file, err := os.OpenFile(filepath.Join(dir, FileName), os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	writer := bufio.NewWriter(file)
	for _, entry := range entries {
		line, marshalErr := json.Marshal(entry)
		if marshalErr != nil {
			t.Fatal(marshalErr)
		}
		if _, err := writer.Write(append(line, '\n')); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}

	if _, _, err := VerifiedHead(dir); err == nil {
		t.Fatal("VerifiedHead() accepted a modified entry")
	}
	if reopened, err := Open(dir); err == nil {
		_ = reopened.Close()
		t.Fatal("Open() accepted a modified entry")
	}
}

func TestTruncatedEntryIsDetected(t *testing.T) {
	dir := filepath.Join(testutil.PrivateTempDir(t), "audit")
	log, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := log.Append(testEvent("event-1", "reply")); err != nil {
		t.Fatal(err)
	}
	path := log.Path()
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}

	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, content[:len(content)-1], 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := VerifiedHead(dir); err == nil || !strings.Contains(err.Error(), "incomplete") {
		t.Fatalf("VerifiedHead() = %v, want incomplete-entry error", err)
	}
}

func TestScanRejectsJournalShortenedDuringVisit(t *testing.T) {
	for _, cut := range []string{"after-complete-entry", "before-final-newline"} {
		t.Run(cut, func(t *testing.T) {
			log, err := Open(filepath.Join(testutil.PrivateTempDir(t), "audit"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = log.Close() })
			var middle, end int64
			for i, body := range []string{"first", strings.Repeat("x", 128*1024), "last"} {
				_, ref, err := log.AppendWithReference(testEvent(fmt.Sprintf("event-%d", i), body))
				if err != nil {
					t.Fatal(err)
				}
				end = ref.offset + ref.length
				if i == 1 {
					middle = end
				}
			}
			size := middle
			if cut == "before-final-newline" {
				size = end - 1
			}
			visits := 0
			err = log.Scan(func(Entry) error {
				visits++
				if visits == 1 {
					if err := os.Truncate(log.Path(), size); err != nil {
						t.Fatal(err)
					}
				}
				return nil
			})
			if visits != 2 || !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatalf("scan visited %d entries and returned %v after truncation", visits, err)
			}
		})
	}
}

func TestReopenContinuesVerifiedChain(t *testing.T) {
	dir := filepath.Join(testutil.PrivateTempDir(t), "audit")
	first, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	entry1, err := first.Append(testEvent("event-1", "one"))
	if err != nil {
		t.Fatal(err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}

	second, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = second.Close() })
	entry2, err := second.Append(testEvent("event-2", "two"))
	if err != nil {
		t.Fatal(err)
	}
	if entry2.Seq != 2 || entry2.PreviousHash != entry1.EntryHash {
		t.Fatalf("chain was not continued: %#v", entry2)
	}
}

func TestMissingEncryptionKeyFailsClosedWithoutReplacement(t *testing.T) {
	dir := filepath.Join(testutil.PrivateTempDir(t), "audit")
	log, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := log.Append(testEvent("event-1", "secret text")); err != nil {
		t.Fatal(err)
	}
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, keyFileName)
	if err := os.Remove(keyPath); err != nil {
		t.Fatal(err)
	}
	if reopened, err := Open(dir); err == nil {
		_ = reopened.Close()
		t.Fatal("Open regenerated a missing key for a non-empty log")
	}
	if _, err := os.Stat(keyPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing key was replaced: %v", err)
	}
}

func TestOpenRejectsConcurrentWriter(t *testing.T) {
	dir := filepath.Join(testutil.PrivateTempDir(t), "audit")
	first, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}

	second, err := Open(dir)
	if second != nil {
		_ = second.Close()
		t.Fatal("second Open returned a writer")
	}
	if !errors.Is(err, ErrLocked) {
		t.Fatalf("second Open error = %v, want ErrLocked", err)
	}
	if _, _, err := VerifiedHead(dir); !errors.Is(err, ErrLocked) {
		t.Fatalf("VerifiedHead during live writer = %v, want ErrLocked", err)
	}

	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(dir)
	if err != nil {
		t.Fatalf("Open after close: %v", err)
	}
	if err := reopened.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestOpenRejectsBroadExistingDirectoryWithoutChangingIt(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix permission test")
	}
	dir := filepath.Join(testutil.PrivateTempDir(t), "audit")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if log, err := Open(dir); err == nil {
		_ = log.Close()
		t.Fatal("Open accepted a broadly accessible existing directory")
	}
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o755 {
		t.Fatalf("Open changed existing directory mode to %o", got)
	}
}

func TestOpenRejectsUnsafeAuditFileEntries(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix filesystem security test")
	}
	t.Run("symbolic link", func(t *testing.T) {
		root := testutil.PrivateTempDir(t)
		dir := filepath.Join(root, "audit")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		target := filepath.Join(root, "target")
		if err := os.WriteFile(target, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(dir, FileName)); err != nil {
			t.Skipf("cannot create symlink: %v", err)
		}
		if log, err := Open(dir); err == nil {
			_ = log.Close()
			t.Fatal("Open accepted a symbolic-link audit file")
		}
	})

	t.Run("broad permissions", func(t *testing.T) {
		dir := filepath.Join(testutil.PrivateTempDir(t), "audit")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, FileName)
		if err := os.WriteFile(path, nil, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0o644); err != nil {
			t.Fatal(err)
		}
		if log, err := Open(dir); err == nil {
			_ = log.Close()
			t.Fatal("Open accepted a broadly accessible audit file")
		}
	})
}

func TestAuditFileOpenRemainsAnchoredWhenDirectoryPathChanges(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("descriptor-relative open test")
	}
	root := testutil.PrivateTempDir(t)
	dir := filepath.Join(root, "audit")
	log, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}

	directory, _, err := openAuditDirectory(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	defer directory.Close()
	moved := filepath.Join(root, "moved-audit")
	if err := os.Rename(dir, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	decoy := filepath.Join(root, "decoy")
	if err := os.WriteFile(decoy, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(decoy, filepath.Join(dir, FileName)); err != nil {
		t.Skipf("cannot create symlink: %v", err)
	}

	file, _, err := openAuditFile(directory, false, false)
	if err != nil {
		t.Fatalf("descriptor-relative open followed replacement path: %v", err)
	}
	defer file.Close()
	openedInfo, err := file.Stat()
	if err != nil {
		t.Fatal(err)
	}
	originalInfo, err := os.Stat(filepath.Join(moved, FileName))
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(openedInfo, originalInfo) {
		t.Fatal("descriptor-relative open escaped the validated audit directory")
	}
}

func TestOpenRejectsNonStickyWritableAncestorEvenForExistingLog(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("secure ancestor traversal test")
	}
	root := testutil.PrivateTempDir(t)
	shared := filepath.Join(root, "shared")
	if err := os.Mkdir(shared, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(shared, 0o777); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(shared, "audit")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, FileName), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if log, err := Open(dir); err == nil {
		_ = log.Close()
		t.Fatal("Open accepted an audit log replaceable through a non-sticky writable ancestor")
	} else if !strings.Contains(err.Error(), "without sticky-directory protection") {
		t.Fatalf("Open error = %v, want unsafe-ancestor rejection", err)
	}
}

func TestOpenAllowsStickyWritableAncestorAndReopensChain(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("secure ancestor traversal test")
	}
	root := testutil.PrivateTempDir(t)
	shared := filepath.Join(root, "sticky")
	if err := os.Mkdir(shared, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(shared, 0o777|os.ModeSticky); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(shared, "audit")
	first, err := Open(dir)
	if err != nil {
		t.Fatalf("Open under sticky ancestor: %v", err)
	}
	entry, err := first.Append(testEvent("sticky-event", "durable"))
	if err != nil {
		t.Fatal(err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	second, err := Open(dir)
	if err != nil {
		t.Fatalf("reopen under sticky ancestor: %v", err)
	}
	defer second.Close()
	entries, err := second.ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].EntryHash != entry.EntryHash {
		t.Fatalf("reopened entries = %#v, want committed sticky event", entries)
	}
}

func TestOpenSupportsSystemStickyTemporaryAncestor(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("secure ancestor traversal test")
	}
	stickyRoot := "/tmp"
	if runtime.GOOS == "darwin" {
		stickyRoot = "/private/tmp"
	}
	parent, err := os.MkdirTemp(stickyRoot, "turnwire-ancestor-test-")
	if err != nil {
		t.Skipf("cannot create system temporary test directory: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(parent) })
	log, err := Open(filepath.Join(parent, "audit"))
	if err != nil {
		t.Fatalf("Open under system sticky temporary ancestor: %v", err)
	}
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestOpenRejectsFinalAuditDirectorySymlink(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("secure ancestor traversal test")
	}
	root := testutil.PrivateTempDir(t)
	target := filepath.Join(root, "target")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(target, FileName), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, "audit")
	if err := os.Symlink(target, dir); err != nil {
		t.Skipf("cannot create symlink: %v", err)
	}
	if log, err := Open(dir); err == nil {
		_ = log.Close()
		t.Fatal("Open accepted a symbolic-link audit directory")
	}
}

func TestOpenResolvesProtectedAncestorSymlink(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("secure ancestor traversal test")
	}
	root := testutil.PrivateTempDir(t)
	realParent := filepath.Join(root, "real-parent")
	if err := os.Mkdir(realParent, 0o700); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(root, "alias")
	if err := os.Symlink(realParent, alias); err != nil {
		t.Skipf("cannot create symlink: %v", err)
	}
	log, err := Open(filepath.Join(alias, "audit"))
	if err != nil {
		t.Fatalf("Open through protected ancestor symlink: %v", err)
	}
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(realParent, "audit", FileName)); err != nil {
		t.Fatalf("resolved audit file: %v", err)
	}
}

func TestAppendRejectsInvalidUTF8WithoutWriting(t *testing.T) {
	dir := filepath.Join(testutil.PrivateTempDir(t), "audit")
	log, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })

	event := testEvent("event-1", "ok")
	event.Text = string([]byte{0xff, 0xfe})
	if _, err := log.Append(event); err == nil {
		t.Fatal("Append() accepted invalid UTF-8")
	}
	entries, err := log.ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("invalid event was written: %#v", entries)
	}
}

func TestQuotaRejectsBeforeWriteWithoutPoisoningHandle(t *testing.T) {
	dir := filepath.Join(testutil.PrivateTempDir(t), "audit")
	ops := defaultAuditIO()
	writeCalls := 0
	writeFile := ops.writeFile
	ops.writeFile = func(file *os.File, data []byte) error {
		writeCalls++
		return writeFile(file, data)
	}
	log, err := openWithQuotaAndIO(dir, 1024, ops, true, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })

	large := testEvent("large-event", strings.Repeat("x", 1024))
	if _, err := log.Append(large); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("Append(large) error = %v, want ErrQuotaExceeded", err)
	} else if errors.Is(err, ErrUncertainDurability) {
		t.Fatalf("clean quota rejection reported uncertain durability: %v", err)
	}
	if writeCalls != 0 {
		t.Fatalf("write calls after quota rejection = %d, want 0", writeCalls)
	}
	usedBytes, maxBytes, err := log.Usage()
	if err != nil {
		t.Fatalf("Usage after quota rejection: %v", err)
	}
	if usedBytes != 0 || maxBytes != 1024 {
		t.Fatalf("Usage after quota rejection = %d/%d, want 0/1024", usedBytes, maxBytes)
	}
	if err := log.Verify(); err != nil {
		t.Fatalf("Verify after quota rejection: %v", err)
	}
	entries, err := log.ReadAll()
	if err != nil {
		t.Fatalf("ReadAll after quota rejection: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("entries after quota rejection = %#v, want none", entries)
	}

	entry, reference, err := log.AppendWithReference(testEvent("small-event", "small"))
	if err != nil {
		t.Fatalf("Append(small) after quota rejection: %v", err)
	}
	if entry.Seq != 1 {
		t.Fatalf("small entry sequence = %d, want 1", entry.Seq)
	}
	if writeCalls != 1 {
		t.Fatalf("write calls after small append = %d, want 1", writeCalls)
	}
	usedBytes, maxBytes, err = log.Usage()
	if err != nil || usedBytes <= 0 || usedBytes > maxBytes {
		t.Fatalf("Usage after small append = %d/%d, %v", usedBytes, maxBytes, err)
	}
	if _, err := log.Append(large); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("second Append(large) error = %v, want ErrQuotaExceeded", err)
	}
	replayed, err := log.ReadReference(reference)
	if err != nil {
		t.Fatalf("ReadReference after clean quota rejection: %v", err)
	}
	if !reflect.DeepEqual(replayed, entry) {
		t.Fatalf("ReadReference after quota rejection = %#v, want %#v", replayed, entry)
	}
}

func TestQuotaAllowsInspectionWhenExistingLogIsAtOrAboveLimit(t *testing.T) {
	dir := filepath.Join(testutil.PrivateTempDir(t), "audit")
	seed, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := seed.Append(testEvent("seed-event", "durable")); err != nil {
		t.Fatal(err)
	}
	path := seed.Path()
	if err := seed.Close(); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}

	for _, limit := range []int64{info.Size(), info.Size() - 1} {
		log, err := OpenWithQuota(dir, limit)
		if err != nil {
			t.Fatalf("OpenWithQuota(%d): %v", limit, err)
		}
		if _, err := log.Append(testEvent("rejected-event", "new")); !errors.Is(err, ErrQuotaExceeded) {
			_ = log.Close()
			t.Fatalf("Append with limit %d error = %v, want ErrQuotaExceeded", limit, err)
		}
		entries, err := log.ReadAll()
		if err != nil {
			_ = log.Close()
			t.Fatalf("ReadAll with limit %d: %v", limit, err)
		}
		if len(entries) != 1 || entries[0].EventID != "seed-event" {
			_ = log.Close()
			t.Fatalf("entries with limit %d = %#v", limit, entries)
		}
		if err := log.Verify(); err != nil {
			_ = log.Close()
			t.Fatalf("Verify with limit %d: %v", limit, err)
		}
		if err := log.Close(); err != nil {
			t.Fatal(err)
		}
	}

	entries, err := readEntries(dir)
	if err != nil {
		t.Fatalf("Scan after quota exhaustion: %v", err)
	}
	if len(entries) != 1 || entries[0].EventID != "seed-event" {
		t.Fatalf("standalone entries = %#v", entries)
	}
}

func TestOpenWithQuotaRejectsNonPositiveLimitBeforeCreatingStorage(t *testing.T) {
	dir := filepath.Join(testutil.PrivateTempDir(t), "audit")
	for _, limit := range []int64{0, -1} {
		if log, err := OpenWithQuota(dir, limit); err == nil {
			_ = log.Close()
			t.Fatalf("OpenWithQuota(%d) succeeded", limit)
		}
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("audit directory after invalid quotas: %v", err)
	}
}

func assertOpenStateError(t *testing.T, log *Log, want error) {
	t.Helper()
	store, err := log.OpenState()
	if store != nil {
		_ = store.Close()
		t.Fatalf("OpenState() returned a store, want nil and %v", want)
	}
	if !errors.Is(err, want) {
		t.Fatalf("OpenState() error = %v, want %v", err, want)
	}
}

func TestClosedLogRejectsOperations(t *testing.T) {
	log, err := Open(filepath.Join(testutil.PrivateTempDir(t), "audit"))
	if err != nil {
		t.Fatal(err)
	}
	_, reference, err := log.AppendWithReference(testEvent("event-before-close", "text"))
	if err != nil {
		t.Fatal(err)
	}
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	assertOpenStateError(t, log, ErrClosed)
	if _, err := log.Append(testEvent("event-1", "text")); !errors.Is(err, ErrClosed) {
		t.Fatalf("Append() error = %v, want ErrClosed", err)
	}
	if _, err := log.ReadAll(); !errors.Is(err, ErrClosed) {
		t.Fatalf("ReadAll() error = %v, want ErrClosed", err)
	}
	if err := log.Scan(func(Entry) error { return nil }); !errors.Is(err, ErrClosed) {
		t.Fatalf("Scan() error = %v, want ErrClosed", err)
	}
	if err := log.ScanWithReferences(func(Entry, EntryReference) error { return nil }); !errors.Is(err, ErrClosed) {
		t.Fatalf("ScanWithReferences() error = %v, want ErrClosed", err)
	}
	if _, err := log.ReadReference(reference); !errors.Is(err, ErrClosed) {
		t.Fatalf("ReadReference() error = %v, want ErrClosed", err)
	}
	if _, _, err := log.Usage(); !errors.Is(err, ErrClosed) {
		t.Fatalf("Usage() error = %v, want ErrClosed", err)
	}
}

func TestReadReferenceRejectsPoisonedHandle(t *testing.T) {
	injected := errors.New("injected sync failure")
	poisonSync := false
	ops := defaultAuditIO()
	ops.syncFile = func(file *os.File) error {
		if poisonSync {
			return injected
		}
		return file.Sync()
	}
	log, err := openWithIO(filepath.Join(testutil.PrivateTempDir(t), "audit"), ops)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })

	_, reference, err := log.AppendWithReference(testEvent("durable", "durable reply"))
	if err != nil {
		t.Fatal(err)
	}
	poisonSync = true
	if _, err := log.Append(testEvent("uncertain", "uncertain append")); !errors.Is(err, injected) {
		t.Fatalf("poisoning Append error = %v, want injected failure", err)
	}
	if _, err := log.ReadReference(reference); !errors.Is(err, ErrUncertainDurability) {
		t.Fatalf("ReadReference on poisoned handle error = %v, want ErrUncertainDurability", err)
	}
}

func TestWriteOrSyncUncertaintyPoisonsHandleUntilVerifiedReopen(t *testing.T) {
	injected := errors.New("injected durability failure")
	tests := []struct {
		name   string
		mutate func(*auditIO)
	}{
		{
			name: "write reports failure after complete write",
			mutate: func(ops *auditIO) {
				ops.writeFile = func(file *os.File, data []byte) error {
					if _, err := file.Write(data); err != nil {
						return err
					}
					return injected
				}
			},
		},
		{
			name: "sync fails after complete write",
			mutate: func(ops *auditIO) {
				syncCalls := 0
				ops.syncFile = func(file *os.File) error {
					syncCalls++
					if syncCalls == 2 {
						return injected
					}
					return file.Sync()
				}
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			dir := filepath.Join(testutil.PrivateTempDir(t), "audit")
			ops := defaultAuditIO()
			test.mutate(&ops)
			log, err := openWithIO(dir, ops)
			if err != nil {
				t.Fatal(err)
			}

			reply := testEvent("reply-event", "fully written reply")
			reply.Type = "reply"
			if _, err := log.Append(reply); err == nil || !errors.Is(err, injected) {
				t.Fatalf("Append() error = %v, want injected failure", err)
			}
			raw, err := os.ReadFile(log.Path())
			if err != nil {
				t.Fatal(err)
			}
			if !strings.HasSuffix(string(raw), "\n") || strings.Contains(string(raw), "fully written reply") || !strings.Contains(string(raw), "payload_ciphertext") {
				t.Fatalf("injected failure did not follow a complete write: %q", raw)
			}

			assertUncertain := func(name string, err error) {
				t.Helper()
				if !errors.Is(err, ErrUncertainDurability) {
					t.Fatalf("%s error = %v, want ErrUncertainDurability", name, err)
				}
			}
			_, err = log.ReadAll()
			assertUncertain("ReadAll", err)
			visited := false
			err = log.Scan(func(Entry) error {
				visited = true
				return nil
			})
			assertUncertain("Scan", err)
			if visited {
				t.Fatal("Scan visited page-cache data after uncertain durability")
			}
			assertUncertain("Verify", log.Verify())
			assertOpenStateError(t, log, ErrUncertainDurability)
			_, err = log.AliasesPath(log.Path())
			assertUncertain("AliasesPath", err)
			directory, _, err := openAuditDirectory(dir, false)
			if err != nil {
				t.Fatal(err)
			}
			_, err = log.AliasesEntry(directory, FileName)
			assertUncertain("AliasesEntry", err)
			if err := directory.Close(); err != nil {
				t.Fatal(err)
			}
			_, err = log.Append(testEvent("retry-on-poisoned-handle", "retry"))
			assertUncertain("Append retry", err)
			if _, err := readEntries(dir); !errors.Is(err, ErrLocked) {
				t.Fatalf("Scan during uncertain live writer = %v, want ErrLocked", err)
			}

			if err := log.Close(); err != nil {
				t.Fatal(err)
			}
			freeEntries, err := readEntries(dir)
			if err != nil {
				t.Fatalf("recovery Scan after close: %v", err)
			}
			if len(freeEntries) != 1 || freeEntries[0].Text != reply.Text {
				t.Fatalf("recovery Scan entries = %#v", freeEntries)
			}
			reopened, err := Open(dir)
			if err != nil {
				t.Fatalf("verified reopen: %v", err)
			}
			defer reopened.Close()
			entries, err := reopened.ReadAll()
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != 1 || entries[0].Text != reply.Text || entries[0].Type != "reply" {
				t.Fatalf("reopened entries = %#v, want fully written reply", entries)
			}
			retry, err := reopened.Append(testEvent("next-event", "retry after verified reopen"))
			if err != nil {
				t.Fatal(err)
			}
			if retry.Seq != 2 {
				t.Fatalf("retry sequence = %d, want 2", retry.Seq)
			}
		})
	}
}

func TestOpenAlwaysSyncsExistingDirectoryBeforeServing(t *testing.T) {
	dir := filepath.Join(testutil.PrivateTempDir(t), "audit")
	seed, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := seed.Append(testEvent("seed", "committed")); err != nil {
		t.Fatal(err)
	}
	if err := seed.Close(); err != nil {
		t.Fatal(err)
	}

	injected := errors.New("injected directory sync failure")
	ops := defaultAuditIO()
	syncCalls := 0
	ops.syncDirectory = func(*os.File) error {
		syncCalls++
		return injected
	}
	if log, err := openWithIO(dir, ops); err == nil {
		_ = log.Close()
		t.Fatal("Open served an existing directory after its sync failed")
	} else if !errors.Is(err, injected) {
		t.Fatalf("Open error = %v, want injected sync failure", err)
	}
	if syncCalls != 1 {
		t.Fatalf("directory sync calls = %d, want 1 for existing storage", syncCalls)
	}

	recovered, err := Open(dir)
	if err != nil {
		t.Fatalf("Open after directory-sync recovery: %v", err)
	}
	defer recovered.Close()
	entries, err := recovered.ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Text != "committed" {
		t.Fatalf("recovered entries = %#v", entries)
	}
}

func testEvent(eventID, text string) Event {
	return Event{
		EventID:        eventID,
		ExchangeID:     "exchange-1",
		RequestID:      "request-1",
		ConversationID: "conversation-1",
		Type:           "message",
		Status:         "ok",
		Text:           text,
	}
}

func TestOpenRequiresAES256AuditKeyEvenForEmptyLog(t *testing.T) {
	for _, size := range []int{16, 24, 32} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			dir := filepath.Join(testutil.PrivateTempDir(t), "audit")
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, FileName), nil, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, keyFileName), make([]byte, size), 0600); err != nil {
				t.Fatal(err)
			}
			log, err := Open(dir)
			if log != nil {
				defer log.Close()
			}
			if (err == nil) != (size == 32) {
				t.Fatalf("open with %d-byte key returned %v", size, err)
			}
		})
	}
}

func TestOpenStateRemainsBoundToLockedAuditDirectory(t *testing.T) {
	dir := filepath.Join(testutil.PrivateTempDir(t), "state")
	log, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	moved := dir + ".moved"
	if err := os.Rename(dir, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	store, err := log.OpenState()
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := store.Create("probe", []byte("bound")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "probe")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("replacement directory changed: %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(moved, "probe")); err != nil || string(got) != "bound" {
		t.Fatalf("locked directory value=%q, err=%v", got, err)
	}
}

func TestReadReferenceAtScannerByteLimit(t *testing.T) {
	dir := filepath.Join(testutil.PrivateTempDir(t), "audit")
	log, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	entry, err := log.Append(Event{EventID: "e", ExchangeID: "x", RequestID: "r", ConversationID: "c", Type: "fixture"})
	if err != nil {
		t.Fatal(err)
	}
	// Both timestamps are canonical. Changing the timestamp length by three
	// lets us reach the exact cap with two-byte JSON escapes in the base64.
	var line []byte
	for _, stamp := range []string{"2026-01-02T03:04:05Z", "2026-01-02T03:04:05.01Z"} {
		entry.Timestamp = stamp
		entry.EntryHash, err = calculateEntryHash(entry)
		if err != nil {
			t.Fatal(err)
		}
		stored, err := encryptEntry(log.cipher, entry)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(stored)
		if err != nil {
			t.Fatal(err)
		}
		gap := maxLineSize - len(raw) - 1
		if gap%2 != 0 {
			continue
		}
		// The storage decoder accepts line breaks in historical base64.
		stored.PayloadNonce += strings.Repeat("\n", gap/2)
		raw, err = json.Marshal(stored)
		if err != nil {
			t.Fatal(err)
		}
		line = append(raw, '\n')
		break
	}
	if len(line) != maxLineSize {
		t.Fatalf("fixture is %d bytes", len(line))
	}
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, FileName), line, 0600); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenExistingWithQuota(dir, DefaultMaxBytes)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	var ref EntryReference
	if err := reopened.ScanWithReferences(func(_ Entry, r EntryReference) error { ref = r; return nil }); err != nil {
		t.Fatal(err)
	}
	got, err := reopened.ReadReference(ref)
	if err != nil || got.EntryHash != entry.EntryHash {
		t.Fatalf("could not read verified reference: %v", err)
	}
}

func TestConcurrentInitCannotCreateJournalBeforeDirectoryLock(t *testing.T) {
	dir := filepath.Join(testutil.PrivateTempDir(t), "audit")
	parent, _, err := openAuditDirectory(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Close()
	if err := lockFile(parent); err != nil {
		t.Fatal(err)
	}
	if other, err := OpenForEndpointInit(dir, DefaultMaxBytes, "identity.key"); !errors.Is(err, ErrLocked) {
		if other != nil {
			_ = other.Close()
		}
		t.Fatalf("concurrent init: %v", err)
	}
	for _, name := range []string{FileName, keyFileName} {
		if _, err := os.Stat(filepath.Join(dir, name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("premature %s: %v", name, err)
		}
	}
}

func readEntries(dir string) ([]Entry, error) {
	var entries []Entry
	err := Scan(dir, func(entry Entry) error {
		entries = append(entries, entry)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return entries, nil
}

func openWithIO(dir string, ioOps auditIO) (*Log, error) {
	return openWithQuotaAndIO(dir, DefaultMaxBytes, ioOps, true, "")
}
