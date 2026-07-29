package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Segment is one captured range, indexed by its position inside the dump so
// the sparse address space can be reconstructed by an analysis tool.
type Segment struct {
	Start      uint64 `json:"start"`
	End        uint64 `json:"end"`
	Size       uint64 `json:"size"`
	Perms      string `json:"perms,omitempty"`
	Path       string `json:"path,omitempty"`
	PhysStart  uint64 `json:"phys_start,omitempty"`
	HasPhys    bool   `json:"-"`
	DumpOffset int64  `json:"dump_offset"`
	DumpSize   int64  `json:"dump_size"`
	Skipped    bool   `json:"skipped,omitempty"`
	Error      string `json:"error,omitempty"`
}

// ProcessInfo captures who the target was, for the report.
type ProcessInfo struct {
	PID     int    `json:"pid"`
	PPID    int    `json:"ppid"`
	Comm    string `json:"comm"`
	Exe     string `json:"exe,omitempty"`
	Cmdline string `json:"cmdline,omitempty"`
	State   string `json:"state,omitempty"`
	UID     string `json:"uid,omitempty"`
	Started string `json:"start_time,omitempty"`
}

// parseMapsFile reads /proc/<pid>/maps into the regions worth acquiring.
func parseMapsFile(pid int, includeFileBacked bool) ([]Segment, error) {
	f, err := os.Open(fmt.Sprintf("/proc/%d/maps", pid))
	if err != nil {
		return nil, fmt.Errorf("read maps: %w", err)
	}
	defer f.Close()

	segs, err := parseMaps(f, includeFileBacked)
	if err != nil {
		return nil, fmt.Errorf("pid %d: %w", pid, err)
	}
	return segs, nil
}

func parseMaps(r io.Reader, includeFileBacked bool) ([]Segment, error) {
	var segs []Segment
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)

	for sc.Scan() {
		// 7f8c1a000000-7f8c1a021000 r--p 00000000 08:01 1234 /usr/lib/libc.so.6
		fields := strings.Fields(sc.Text())
		if len(fields) < 5 {
			continue
		}
		bounds := strings.SplitN(fields[0], "-", 2)
		if len(bounds) != 2 {
			continue
		}
		start, err1 := strconv.ParseUint(bounds[0], 16, 64)
		end, err2 := strconv.ParseUint(bounds[1], 16, 64)
		if err1 != nil || err2 != nil || end <= start {
			continue
		}

		seg := Segment{Start: start, End: end, Size: end - start, Perms: fields[1]}
		if len(fields) >= 6 {
			seg.Path = strings.Join(fields[5:], " ")
		}

		switch {
		case !strings.Contains(seg.Perms, "r"):
			seg.Skipped, seg.Error = true, "not readable"
		case seg.Path == "[vvar]" || seg.Path == "[vvar_vclock]":
			// Kernel-populated page; reading it faults the acquisition.
			seg.Skipped, seg.Error = true, "kernel special mapping"
		case seg.Path == "[vsyscall]" || start > math.MaxInt64:
			// pread offsets are int64; the vsyscall page sits above that.
			seg.Skipped, seg.Error = true, "address above int64 pread range"
		case !includeFileBacked && strings.HasPrefix(seg.Path, "/") && !strings.Contains(seg.Perms, "w"):
			seg.Skipped, seg.Error = true, "file-backed read-only (excluded)"
		}
		segs = append(segs, seg)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("scan maps: %w", err)
	}
	if len(segs) == 0 {
		return nil, fmt.Errorf("no mapped regions found")
	}
	return segs, nil
}

func readProcessInfo(pid int) (ProcessInfo, error) {
	info := ProcessInfo{PID: pid}
	statRaw, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return info, fmt.Errorf("pid %d not found: %w", pid, err)
	}
	// comm is parenthesised and may contain spaces, so split after the last ')'.
	if i := strings.LastIndexByte(string(statRaw), ')'); i > 0 {
		info.Comm = strings.TrimPrefix(string(statRaw[:i]), fmt.Sprintf("%d (", pid))
		rest := strings.Fields(string(statRaw[i+1:]))
		if len(rest) > 0 {
			info.State = rest[0]
		}
		if len(rest) > 1 {
			info.PPID, _ = strconv.Atoi(rest[1])
		}
	}
	if exe, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid)); err == nil {
		info.Exe = exe
	}
	if raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid)); err == nil {
		info.Cmdline = strings.TrimSpace(strings.ReplaceAll(string(raw), "\x00", " "))
	}
	if st, err := os.Stat(fmt.Sprintf("/proc/%d", pid)); err == nil {
		info.Started = st.ModTime().UTC().Format(time.RFC3339)
		if sys, ok := st.Sys().(*syscall.Stat_t); ok {
			info.UID = strconv.FormatUint(uint64(sys.Uid), 10)
		}
	}
	return info, nil
}

// procState returns the single-letter state from /proc/<pid>/stat.
func procState(pid int) string {
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return ""
	}
	if i := strings.LastIndexByte(string(raw), ')'); i > 0 {
		if f := strings.Fields(string(raw[i+1:])); len(f) > 0 {
			return f[0]
		}
	}
	return ""
}

// freezeProcess SIGSTOPs the target so its address space does not shift while
// being read. Without this the dump is a smear of inconsistent points in time.
// Returns a resume func that is always safe to call.
func freezeProcess(pid int) (func(), error) {
	if err := syscall.Kill(pid, syscall.SIGSTOP); err != nil {
		return func() {}, fmt.Errorf("SIGSTOP pid %d: %w", pid, err)
	}
	resume := func() {
		if err := syscall.Kill(pid, syscall.SIGCONT); err != nil {
			logger.Printf("WARN: failed to resume pid %d: %v (process may be left stopped)", pid, err)
		} else {
			logger.Printf("Resumed pid %d", pid)
		}
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if s := procState(pid); s == "T" || s == "t" {
			logger.Printf("Froze pid %d (SIGSTOP)", pid)
			return resume, nil
		}
		time.Sleep(10 * time.Millisecond)
	}
	logger.Printf("WARN: pid %d did not reach stopped state within 2s; dump may be inconsistent", pid)
	return resume, nil
}

// dumpProcess acquires the address space of pid through /proc/<pid>/mem,
// seeking to each region listed in /proc/<pid>/maps.
//
// Sequential reads of /proc/<pid>/mem cannot work: it is a sparse 64-bit
// virtual address space and offset 0 is unmapped, so a plain `dd` returns EIO
// without capturing anything. pread per mapped region is the only correct
// approach.
func dumpProcess(ctx context.Context, cfg *Config, sink *Sink) (*Acquisition, error) {
	acq := &Acquisition{Method: "proc-pid-mem", Target: fmt.Sprintf("pid %d", cfg.PID)}

	info, err := readProcessInfo(cfg.PID)
	if err != nil {
		return acq, err
	}
	acq.Process = &info
	logger.Printf("Target: pid=%d comm=%q exe=%s", info.PID, info.Comm, info.Exe)

	// Freeze before reading the map, not after. A running process can mmap or
	// munmap between the two, which would leave the region list describing an
	// address space that no longer exists by the time it is read.
	if cfg.Freeze {
		resume, err := freezeProcess(cfg.PID)
		if err != nil {
			logger.Printf("WARN: %v", err)
		}
		defer resume()
	} else {
		acq.Warnings = append(acq.Warnings, "process not frozen; dump is not a consistent point-in-time snapshot")
	}

	segs, err := parseMapsFile(cfg.PID, cfg.IncludeFileBacked)
	if err != nil {
		return acq, err
	}
	logger.Printf("Parsed %d regions from /proc/%d/maps", len(segs), cfg.PID)

	memFile, err := os.Open(fmt.Sprintf("/proc/%d/mem", cfg.PID))
	if err != nil {
		return acq, fmt.Errorf("open /proc/%d/mem: %w (need root or CAP_SYS_PTRACE)", cfg.PID, err)
	}
	defer memFile.Close()

	buf := make([]byte, copyBufSize)
	var captured, failed int

	for i := range segs {
		if err := ctx.Err(); err != nil {
			acq.Warnings = append(acq.Warnings, "acquisition interrupted by signal")
			break
		}
		seg := &segs[i]
		if seg.Skipped {
			continue
		}

		seg.DumpOffset = sink.Offset()
		var wrote int64
		for off := seg.Start; off < seg.End; {
			n := uint64(len(buf))
			if r := seg.End - off; r < n {
				n = r
			}
			read, rerr := memFile.ReadAt(buf[:n], int64(off))
			if read > 0 {
				if _, werr := sink.Write(buf[:read]); werr != nil {
					return acq, fmt.Errorf("write dump: %w", werr)
				}
				wrote += int64(read)
			}
			if rerr != nil {
				// Region was unmapped mid-acquisition, or is guarded. Record
				// it and move on rather than aborting the whole dump.
				seg.Error = rerr.Error()
				break
			}
			off += uint64(read)
		}
		seg.DumpSize = wrote

		if wrote == 0 {
			seg.Skipped = true
			failed++
		} else {
			captured++
		}
	}

	acq.Segments = segs
	acq.SegmentsCaptured = captured
	acq.SegmentsSkipped = len(segs) - captured
	logger.Printf("Captured %d/%d regions (%d unreadable)", captured, len(segs), failed)

	if captured == 0 {
		return acq, fmt.Errorf("no readable regions captured from pid %d", cfg.PID)
	}
	return acq, nil
}

// dumpProcessGcore is the fallback path: gdb writes an ELF core file, which we
// then stream through the sink so hashing and compression stay identical.
func dumpProcessGcore(ctx context.Context, cfg *Config, sink *Sink) (*Acquisition, error) {
	acq := &Acquisition{Method: "gcore", Target: fmt.Sprintf("pid %d", cfg.PID)}

	if _, err := exec.LookPath("gcore"); err != nil {
		return acq, fmt.Errorf("gcore not available (install gdb): %w", err)
	}
	if info, err := readProcessInfo(cfg.PID); err == nil {
		acq.Process = &info
	}

	tmpDir, err := os.MkdirTemp(cfg.OutDir, ".gcore-")
	if err != nil {
		return acq, fmt.Errorf("temp dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	corePath := fmt.Sprintf("%s/core.%d", tmpDir, cfg.PID)
	logger.Printf("Running gcore -o %s/core %d", tmpDir, cfg.PID)
	cmd := exec.CommandContext(ctx, "gcore", "-o", tmpDir+"/core", strconv.Itoa(cfg.PID))
	if out, err := cmd.CombinedOutput(); err != nil {
		return acq, fmt.Errorf("gcore failed: %w: %s", err, strings.TrimSpace(string(out)))
	}
	if _, err := os.Stat(corePath); err != nil {
		return acq, fmt.Errorf("gcore produced no core file at %s", corePath)
	}

	n, err := streamFileIntoSink(ctx, corePath, sink)
	if err != nil {
		return acq, err
	}
	acq.SegmentsCaptured = 1
	acq.Segments = []Segment{{Path: "ELF core (gcore)", DumpOffset: 0, DumpSize: n, Size: uint64(n)}}
	acq.Warnings = append(acq.Warnings, "gcore output is an ELF core file, not a flat memory image")
	return acq, nil
}

// streamFileIntoSink pipes an externally produced dump through the hashing and
// compression pipeline so every acquisition method yields the same custody
// record shape.
func streamFileIntoSink(ctx context.Context, src string, sink *Sink) (int64, error) {
	f, err := os.Open(src)
	if err != nil {
		return 0, fmt.Errorf("open %s: %w", src, err)
	}
	defer f.Close()

	buf := make([]byte, copyBufSize)
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		n, rerr := f.Read(buf)
		if n > 0 {
			if _, werr := sink.Write(buf[:n]); werr != nil {
				return total, werr
			}
			total += int64(n)
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				break
			}
			return total, fmt.Errorf("read %s: %w", src, rerr)
		}
	}
	return total, nil
}
