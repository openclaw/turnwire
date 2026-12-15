//go:build !linux && (!darwin || !cgo)

package attestation

import (
	"errors"
	"os"
)

func openRunningImage() (*os.File, error) {
	return nil, errors.New("running executable measurement is unavailable on this platform")
}
