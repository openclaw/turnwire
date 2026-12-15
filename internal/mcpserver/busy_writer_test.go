package mcpserver

import (
	"context"
	"errors"
	"fmt"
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

func (*shortBusyOutput) Write(p []byte) (int, error) { return max(0, len(p)-1), nil }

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

type interruptibleShortWriter struct{}

func (interruptibleShortWriter) InterruptWrite() error       { return nil }
func (interruptibleShortWriter) Write(p []byte) (int, error) { return max(0, len(p)-1), nil }

func TestShortWriterCounts(t *testing.T) {
	for _, writer := range []io.Writer{&shortBusyOutput{}, interruptibleShortWriter{}} {
		for _, tc := range []struct {
			input []byte
			want  int
		}{{nil, 0}, {[]byte{}, 0}, {[]byte("a"), 0}, {[]byte("abc"), 2}} {
			n, err := writer.Write(tc.input)
			if n != tc.want || err != nil {
				t.Errorf("%T.Write(%q) = (%d, %v), want (%d, nil)", writer, tc.input, n, err, tc.want)
			}
		}
	}
}

func TestFailedBusyReplyCancelsSessionWithOpenInput(t *testing.T) {
	channel := &cancellationChannel{started: make(chan struct{}, 6), finished: make(chan struct{}, 6)}
	input, peer := io.Pipe()
	defer input.Close()
	defer peer.Close()
	done := make(chan error, 1)
	openState := testBudgetState(t)
	go func() {
		// Some borrowed inputs cannot be interrupted by closing the transport.
		defer input.Close() // Unblock the test writer if setup fails before the first read.
		done <- Run(context.Background(), channel, "test", struct{ io.Reader }{input}, interruptibleShortWriter{}, openState, 1024, 1, 60)
	}()
	for id := 1; id <= 7; id++ {
		_, err := fmt.Fprintf(peer, `{"id":%d,"jsonrpc":"2.0","method":"tools/call","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}},"name":"send_message","arguments":{"destination":"peer","request_id":"held","text":"Hello"}}}`+"\n", id)
		if err != nil {
			t.Fatal(err)
		}
		if id <= 6 {
			select {
			case <-channel.started:
			case <-time.After(time.Second):
				t.Fatal("handler did not start")
			}
		}
	}
	select {
	case err := <-done:
		if !errors.Is(err, io.ErrShortWrite) {
			t.Fatalf("transport error = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Run still waiting for the peer to close stdin")
	}
	if len(channel.finished) != 6 {
		t.Fatalf("%d of six handlers canceled", len(channel.finished))
	}
}
