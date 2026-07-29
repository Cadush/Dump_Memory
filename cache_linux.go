//go:build linux && !arm

package main

import (
	"os"
	"syscall"
)

// POSIX_FADV_DONTNEED — release the page-cache pages backing a range.
const posixFadvDontNeed = 4

// fadviseDontNeed asks the kernel to drop the page cache for
// [offset, offset+length) of f; length 0 means "to end of file".
//
// This matters twice in a forensic acquisition:
//
// Writing the dump pushes gigabytes through the page cache, and the kernel
// makes room by evicting pages — potentially the very memory being captured.
// Releasing each chunk once it reaches disk keeps the tool's own footprint
// from destroying evidence.
//
// Reading a file back immediately after writing it would otherwise be served
// from that same cache, so a verification pass would compare memory against
// memory and confirm nothing. Dropping the cache first forces a real read.
//
// Only clean pages are dropped, so callers must sync before calling.
func fadviseDontNeed(f *os.File, offset, length int64) error {
	_, _, errno := syscall.Syscall6(syscall.SYS_FADVISE64,
		f.Fd(), uintptr(offset), uintptr(length), posixFadvDontNeed, 0, 0)
	if errno != 0 {
		return errno
	}
	return nil
}
