package mcpserver

import (
	"errors"
	"io"
	"strings"
	"testing"
	"time"
)

func busyTestStream(t *testing.T, input string, out io.WriteCloser) *requestLimitedStream {
	t.Helper()
	s := newStaticLimitedStream(input, out, 1)
	s.startBusyWriter(out.Close, func() {})
	t.Cleanup(func() {
		_ = s.Close()
		select {
		case <-s.busy.done:
		case <-time.After(time.Second):
			t.Error("busy writer did not stop")
		}
	})
	return s
}

func TestBusyQueueDeliversControlBeforeDrainingOutput(t *testing.T) {
	const large = int64(1<<53 + 1)
	input := callFrame(t, 1, "active") + callFrame(t, large, "ping") + callFrame(t, 3, "ping") + notificationFrame(t, "notifications/cancelled")
	output := newGatedWriteCloser()
	s := busyTestStream(t, input, output)
	mustReadOneMessage(t, s)
	done := make(chan error, 1)
	go func() {
		frame, err := readStreamFrame(s)
		if err == nil && !strings.Contains(string(frame), "notifications/cancelled") {
			err = errors.New("missing cancellation")
		}
		done <- err
	}()
	for i, id := range []any{large, 3} {
		observation := receiveWrite(t, output.visible)
		assertBusyOutput(t, observation.frame, mustID(t, id))
		if i == 0 {
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(time.Second):
				t.Fatal("control frame blocked on busy write")
			}
		}
		close(observation.release)
	}
	if _, err := s.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("drain: %v", err)
	}
}

func TestBusyQueueBoundsBlockedResponses(t *testing.T) {
	for _, tc := range []struct {
		name  string
		ids   []int
		limit int
		want  error
	}{
		{"count", []int{1, 2, 3, 4, 5}, testMaxOutputBytes, errBusyQueueFull},
		{"bytes", []int{1, 2}, 100, errBusyQueueFull},
		{"duplicate", []int{1, 2, 2}, testMaxOutputBytes, errDuplicateInFlightRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := callFrame(t, 0, "active")
			for _, id := range tc.ids {
				input += callFrame(t, id, "ping")
			}
			output := newGatedWriteCloser()
			s := busyTestStream(t, input, output)
			s.maxOutputBytes = tc.limit
			mustReadOneMessage(t, s)
			if _, err := readOneMessage(s); !errors.Is(err, tc.want) {
				t.Fatalf("error = %v, want %v", err, tc.want)
			}
		})
	}
}

type shortBusyOutput struct{ lockedWriteCloser }

func (*shortBusyOutput) Write(p []byte) (int, error) { return len(p) - 1, nil }

func TestBusyQueuePropagatesShortWrite(t *testing.T) {
	input := callFrame(t, 0, "active") + callFrame(t, 1, "ping")
	s := busyTestStream(t, input, &shortBusyOutput{})
	first := new(firstError)
	s.reportError = first.Record
	mustReadOneMessage(t, s)
	_, _ = readOneMessage(s)
	<-s.busy.done
	if !errors.Is(first.Err(), io.ErrShortWrite) {
		t.Fatalf("first error = %v", first.Err())
	}
}
