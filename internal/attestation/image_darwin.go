//go:build darwin && cgo

package attestation

/*
#include <mach-o/dyld.h>
#include <libproc.h>
#include <stdint.h>
#include <sys/stat.h>
#include <unistd.h>

static int is_running_image(int fd) {
	struct proc_regionwithpathinfo region;
	struct stat candidate;
	const void *header = _dyld_get_image_header(0);
	if (header == NULL || fstat(fd, &candidate) != 0 || !S_ISREG(candidate.st_mode)) return 0;
	int n = proc_pidinfo(getpid(), PROC_PIDREGIONPATHINFO, (uint64_t)(uintptr_t)header,
		&region, sizeof(region));
	return n == sizeof(region) &&
		region.prp_vip.vip_vi.vi_stat.vst_dev == (uint32_t)candidate.st_dev &&
		region.prp_vip.vip_vi.vi_stat.vst_ino == candidate.st_ino;
}
*/
import "C"

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

func openRunningImage() (*os.File, error) {
	path, err := os.Executable()
	if err != nil {
		return nil, err
	}
	// A replacement FIFO must not block before descriptor validation.
	image, err := os.OpenFile(path, os.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	if C.is_running_image(C.int(image.Fd())) == 0 {
		_ = image.Close()
		return nil, errors.New("executable no longer identifies the running image")
	}
	return image, nil
}
