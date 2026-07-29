//go:build linux && arm

package main

import (
	"errors"
	"os"
)

// 32-bit ARM exposes arm_fadvise64_64 with a different argument layout instead
// of fadvise64. Rather than special-case it, the capability is reported as
// unsupported so callers degrade loudly: acquisition still works, but the
// report says the page cache could not be released and that verification
// therefore may read back through it.
func fadviseDontNeed(f *os.File, offset, length int64) error {
	return errors.ErrUnsupported
}
