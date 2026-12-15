package securestore

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/openclaw/turnwire/internal/testutil"
)

func TestFailedPublicationLeavesFinalNameAvailable(t *testing.T) {
	s, err := Open(filepath.Join(testutil.PrivateTempDir(t), "state"), true, "test")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	payload := []byte("complete value")
	err = s.write("record", payload, func(_ *os.File, temporary, final string) error {
		data, err := s.Read(temporary)
		if err != nil || !bytes.Equal(data, payload) {
			t.Fatalf("staged value %q, %v", data, err)
		}
		if _, err := s.Read(final); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("premature final value: %v", err)
		}
		return errors.New("injected publication failure")
	})
	if err == nil {
		t.Fatal("expected failure")
	}
	if err := s.Create("record", payload); err != nil {
		t.Fatal(err)
	}
}

func TestCompetingImmutableCreatesHaveOneWinner(t *testing.T) {
	s, err := Open(filepath.Join(testutil.PrivateTempDir(t), "state"), true, "test")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	type result struct {
		data []byte
		err  error
	}
	done := make(chan result, 8)
	start := make(chan struct{})
	for i := range 8 {
		go func() {
			data := bytes.Repeat([]byte{byte(i)}, 65536)
			<-start
			done <- result{data, s.Create("record", data)}
		}()
	}
	close(start)
	var winner []byte
	for range 8 {
		r := <-done
		if r.err == nil {
			if winner != nil {
				t.Fatal("multiple successful creators")
			}
			winner = r.data
		} else if !errors.Is(r.err, os.ErrExist) {
			t.Fatal(r.err)
		}
	}
	actual, err := s.Read("record")
	if err != nil || winner == nil || !bytes.Equal(actual, winner) {
		t.Fatalf("published value differs from winner: %v", err)
	}
}

func TestExistingCreateReestablishesDirectoryDurability(t *testing.T) {
	dir := filepath.Join(testutil.PrivateTempDir(t), "state")
	open := func() *Store {
		s, err := Open(dir, true, "test")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Close() })
		return s
	}
	writer, retry := open(), open()
	fault := errors.New("directory sync failed")
	fail := func(*os.File) error { return fault }
	writer.syncDirectory = fail
	value := []byte("approved")
	if err := writer.Create("record", value); !errors.Is(err, fault) || !errors.Is(err, ErrPublishedNotSynced) {
		t.Fatalf("first create: %v", err)
	}
	retry.syncDirectory = fail
	if err := retry.Create("record", value); !errors.Is(err, fault) || errors.Is(err, os.ErrExist) || errors.Is(err, ErrPublishedNotSynced) {
		t.Fatalf("uncertain replay: %v", err)
	}
	retry.syncDirectory = (*os.File).Sync
	if err := retry.Create("record", value); !errors.Is(err, os.ErrExist) {
		t.Fatalf("durable replay: %v", err)
	}
	if data, err := retry.Read("record"); err != nil || !bytes.Equal(data, value) {
		t.Fatalf("stored value %q, %v", data, err)
	}
}

func TestStreamPublicationRequiresCompleteProducer(t *testing.T) {
	dir := testutil.PrivateTempDir(t)
	parent, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Close()
	path := filepath.Join(dir, "export.jsonl")
	fault := errors.New("interrupted export")
	write := func(w io.Writer) error {
		if _, err := io.WriteString(w, "entry\n"); err != nil {
			return err
		}
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("visible during production: %v", err)
		}
		return fault
	}
	if err := CreateStreamAt(parent, "export.jsonl", write); !errors.Is(err, fault) {
		t.Fatalf("producer error: %v", err)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatalf("failed export left files: %v, %v", entries, err)
	}
	complete := func(w io.Writer) error { _, err := io.WriteString(w, "entry\ncheckpoint\n"); return err }
	if err := CreateStreamAt(parent, "export.jsonl", complete); err != nil {
		t.Fatal(err)
	}
	if err := CreateStreamAt(parent, "export.jsonl", func(io.Writer) error {
		t.Fatal("producer ran despite an existing output")
		return nil
	}); !errors.Is(err, os.ErrExist) {
		t.Fatalf("replaced published export: %v", err)
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "entry\ncheckpoint\n" {
		t.Fatalf("published %q, %v", data, err)
	}
}

func TestStreamProducerCannotReplaceConcurrentOutput(t *testing.T) {
	dir := testutil.PrivateTempDir(t)
	parent, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Close()
	path := filepath.Join(dir, "export")
	err = CreateStreamAt(parent, "export", func(w io.Writer) error {
		if err := os.WriteFile(path, []byte("winner"), 0600); err != nil {
			return err
		}
		_, err := io.WriteString(w, "loser")
		return err
	})
	if !errors.Is(err, os.ErrExist) {
		t.Fatalf("collision error: %v", err)
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != "winner" {
		t.Fatalf("winner=%q, %v", got, err)
	}
}

func TestOpenChildRepairsInterruptedPublicationInHeldDirectory(t *testing.T) {
	root := testutil.PrivateTempDir(t)
	path := filepath.Join(root, "state")
	s, err := Open(path, true, "state")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	moved := filepath.Join(root, "moved")
	if err := os.Rename(path, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := s.OpenChild("approvals", false); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing child: %v", err)
	}
	syncFailure := errors.New("injected parent sync failure")
	var order []string
	s.syncDirectory = func(dir *os.File) error {
		if dir == s.directory {
			order = append(order, "parent")
			if len(order) == 2 {
				return syncFailure
			}
		} else {
			order = append(order, "child")
		}
		return dir.Sync()
	}
	if _, err := s.OpenChild("approvals", true); !errors.Is(err, syncFailure) {
		t.Fatalf("first creation: %v", err)
	}
	child, err := s.OpenChild("approvals", true)
	if err != nil {
		t.Fatal(err)
	}
	defer child.Close()
	if got := strings.Join(order, ","); got != "child,parent,child,parent" {
		t.Fatalf("unexpected sync order: %s", got)
	}
	if _, err := os.Stat(filepath.Join(moved, "approvals")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(path, "approvals")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("replacement child: %v", err)
	}
}
