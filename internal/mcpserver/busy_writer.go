package mcpserver

import (
	"errors"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"io"
)

var errBusyQueueFull = errors.New("MCP busy response queue exhausted")

type busyFrame struct {
	id   jsonrpc.ID
	data []byte
}

// Only a dedicated output pipe can interrupt an in-progress write on teardown.
// Borrowed writers retain synchronous backpressure on the read path.
type busyWriter struct {
	interrupt func() error
	frames    chan busyFrame
	done      chan struct{}
	// Protected by the stream mutex. Count and bytes include the active write.
	count, bytes int
	reserved     map[jsonrpc.ID]bool
	closed       bool
}

func (s *requestLimitedStream) startBusyWriter(interrupt func() error, onEOF func()) {
	b := &busyWriter{
		interrupt: interrupt, frames: make(chan busyFrame, transportControlHeadroom),
		done: make(chan struct{}), reserved: make(map[jsonrpc.ID]bool),
	}
	s.busy, s.onEOF = b, onEOF
	go func() {
		defer close(b.done)
		for item := range b.frames {
			_, err := s.writeUntrackedFrame(item.id, item.data)
			if err != nil {
				s.recordError(err)
				_ = s.Close()
				return
			}
			s.mu.Lock()
			b.count--
			b.bytes -= len(item.data)
			s.mu.Unlock()
		}
	}()
}

func (s *requestLimitedStream) writeBusy(id jsonrpc.ID, data []byte) error {
	b := s.busy
	if b == nil {
		_, err := s.writeUntrackedFrame(id, data)
		return err
	}
	if len(data) > s.maxOutputBytes {
		return errOutputTooLarge
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if b.closed || s.stopped {
		return io.ErrClosedPipe
	}
	if b.count >= cap(b.frames) || len(data) > s.maxOutputBytes-b.bytes {
		return errBusyQueueFull
	}
	b.count++
	b.bytes += len(data)
	b.reserved[id] = true
	b.frames <- busyFrame{id, data}
	return nil
}

func (s *requestLimitedStream) finishBusy() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.busy.closed {
		s.busy.closed = true
		close(s.busy.frames)
	}
}
