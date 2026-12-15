//go:build darwin || linux

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// prepareServeOutput owns a deadline on the dedicated process stdout pipe.
// Ordinary EOF can drain outstanding replies. Cancellation interrupts a write
// even when the peer holds the read end open without consuming it.
func prepareServeOutput(ctx context.Context, writer io.Writer) (io.Writer, func() error, error) {
	if writer != os.Stdout {
		return writer, nil, nil
	}
	info, err := os.Stdout.Stat()
	if err != nil {
		return nil, nil, err
	}
	if info.Mode()&os.ModeNamedPipe == 0 {
		return writer, nil, nil
	}
	return interruptiblePipeOutput(ctx, os.Stdout)
}

type servePipe struct{ *os.File }

func (p servePipe) InterruptWrite() error { return p.SetWriteDeadline(time.Now()) }

func interruptiblePipeOutput(ctx context.Context, pipe *os.File) (io.Writer, func() error, error) {
	raw, err := pipe.SyscallConn()
	if err != nil {
		return nil, nil, err
	}
	var fd, flags int
	var setupErr error
	if err := raw.Control(func(original uintptr) {
		flags, setupErr = unix.FcntlInt(original, unix.F_GETFL, 0)
		if setupErr == nil {
			fd, setupErr = unix.FcntlInt(original, unix.F_DUPFD_CLOEXEC, 0)
		}
	}); err != nil {
		return nil, nil, err
	}
	if setupErr != nil {
		return nil, nil, setupErr
	}
	// An inherited blocking pipe must be nonblocking before os.NewFile
	// registers the duplicate with the runtime poller. O_NONBLOCK is shared
	// with the original descriptor and must be restored before returning.
	blocking := flags&unix.O_NONBLOCK == 0
	if blocking {
		if err := unix.SetNonblock(fd, true); err != nil {
			_ = unix.Close(fd)
			return nil, nil, err
		}
	}
	file := os.NewFile(uintptr(fd), pipe.Name())
	release := func() error {
		// Close wakes any remaining transport write while the descriptor
		// is still nonblocking. Restore flags using the borrowed handle.
		closeErr := file.Close()
		if !blocking {
			return closeErr
		}
		var restoreErr error
		controlErr := raw.Control(func(original uintptr) {
			restoreErr = unix.SetNonblock(int(original), false)
		})
		return errors.Join(closeErr, controlErr, restoreErr)
	}
	if err := file.SetWriteDeadline(time.Time{}); err != nil {
		return nil, nil, errors.Join(fmt.Errorf("prepare stdout pipe deadline: %w", err), release())
	}
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		_ = file.SetWriteDeadline(time.Now())
		close(done)
	})
	return servePipe{file}, func() error {
		if !stop() {
			<-done
		}
		return release()
	}, nil
}
