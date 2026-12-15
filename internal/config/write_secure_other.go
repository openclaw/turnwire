//go:build !darwin && !linux

package config

import "errors"

var errUnsupportedWrite = errors.New("secure config writes are unsupported on this platform")

func Update(_ string, _ func(*Config) error) error { return errUnsupportedWrite }

func writeConfigSecure(_ string, _ []byte, _ bool, _ DestinationGuard) error {
	return errUnsupportedWrite
}
