//go:build !darwin && !linux

package cli

import (
	"context"
	"io"
)

func prepareServeOutput(_ context.Context, writer io.Writer) (io.Writer, func() error, error) {
	return writer, nil, nil
}
