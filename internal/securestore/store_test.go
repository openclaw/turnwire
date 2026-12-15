package securestore

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestFailedPublicationLeavesFinalNameAvailable(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "state"), true, "test")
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
	s, err := Open(filepath.Join(t.TempDir(), "state"), true, "test")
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
	dir := filepath.Join(t.TempDir(), "state")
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
	if err := writer.Create("record", value); !errors.Is(err, fault) {
		t.Fatalf("first create: %v", err)
	}
	retry.syncDirectory = fail
	if err := retry.Create("record", value); !errors.Is(err, fault) || errors.Is(err, os.ErrExist) {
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
