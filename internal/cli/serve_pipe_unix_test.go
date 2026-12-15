//go:build darwin || linux

package cli

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestCancelFullProcessOutputPipe(t *testing.T) {
	fds := make([]int, 2)
	if err := unix.Pipe(fds); err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fds[0])
	pipe := os.NewFile(uintptr(fds[1]), "stdout")
	defer pipe.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	out, release, err := interruptiblePipeOutput(ctx, pipe)
	if err != nil {
		t.Fatal(err)
	}
	released := false
	defer func() {
		if !released {
			_ = release()
		}
	}()
	// Fill even the last partial pipe buffer. Keep the reader open without
	// draining it until the canceled response has returned.
	for _, size := range []int{4096, 1} {
		data := make([]byte, size)
		for {
			_, err := unix.Write(fds[1], data)
			if errors.Is(err, unix.EAGAIN) {
				break
			}
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	done := make(chan error, 1)
	go func() { _, err := out.Write([]byte("response\n")); done <- err }()
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("write after cancellation: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("output remained blocked after cancellation")
	}
	if err := release(); err != nil {
		t.Fatal(err)
	}
	released = true
	flags, err := unix.FcntlInt(uintptr(fds[1]), unix.F_GETFL, 0)
	if err != nil || flags&unix.O_NONBLOCK != 0 {
		t.Fatalf("original output flags=%d, err=%v", flags, err)
	}
}
