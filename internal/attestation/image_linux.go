package attestation

import "os"

// Opening the proc entry itself keeps the running inode even after unlink.
func openRunningImage() (*os.File, error) {
	return os.Open("/proc/self/exe")
}
