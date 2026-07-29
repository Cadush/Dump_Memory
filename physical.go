package main

import (
	"bufio"
	"context"
	"debug/elf"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strconv"
	"strings"
)

// iomemRange is a "System RAM" entry from /proc/iomem.
type iomemRange struct {
	Start uint64
	End   uint64 // inclusive
	Label string
}

// readSystemRAMFile parses the physical RAM ranges the kernel reports.
// Anything outside these is MMIO and must not be read from /dev/mem — on some
// platforms touching device memory can hang the machine.
func readSystemRAMFile() ([]iomemRange, error) {
	f, err := os.Open("/proc/iomem")
	if err != nil {
		return nil, fmt.Errorf("open /proc/iomem: %w", err)
	}
	defer f.Close()
	return readSystemRAM(f)
}

func readSystemRAM(r io.Reader) ([]iomemRange, error) {
	var ranges []iomemRange
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := sc.Text()
		label := strings.TrimSpace(line)
		if i := strings.Index(line, ":"); i >= 0 {
			label = strings.TrimSpace(line[i+1:])
			line = line[:i]
		}
		if label != "System RAM" {
			continue
		}
		bounds := strings.SplitN(strings.TrimSpace(line), "-", 2)
		if len(bounds) != 2 {
			continue
		}
		start, err1 := strconv.ParseUint(strings.TrimSpace(bounds[0]), 16, 64)
		end, err2 := strconv.ParseUint(strings.TrimSpace(bounds[1]), 16, 64)
		if err1 != nil || err2 != nil || end <= start {
			continue
		}
		ranges = append(ranges, iomemRange{Start: start, End: end, Label: label})
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(ranges) == 0 {
		return nil, fmt.Errorf("no System RAM ranges in /proc/iomem (kptr_restrict, or not running as root)")
	}
	return ranges, nil
}

// dumpPhysical dispatches to the requested physical acquisition method,
// falling back through the list when set to auto.
func dumpPhysical(ctx context.Context, cfg *Config, sink *Sink) (*Acquisition, error) {
	methods := []string{cfg.PhysicalMethod}
	if cfg.PhysicalMethod == "auto" {
		methods = []string{"lime", "avml", "kcore", "devmem"}
	}

	var lastErr error
	for _, m := range methods {
		if sink.Offset() > 0 {
			break
		}
		var (
			acq *Acquisition
			err error
		)
		switch m {
		case "lime":
			if cfg.LimeModule == "" {
				if cfg.PhysicalMethod == "auto" {
					continue
				}
				err = fmt.Errorf("--lime-module is required for method lime")
			} else {
				acq, err = dumpLiME(ctx, cfg, sink)
			}
		case "avml":
			path := cfg.AvmlPath
			if path == "" {
				if p, lerr := exec.LookPath("avml"); lerr == nil {
					path = p
				} else if cfg.PhysicalMethod == "auto" {
					continue
				} else {
					err = fmt.Errorf("avml binary not found in PATH")
				}
			}
			if err == nil {
				acq, err = dumpAVML(ctx, cfg, sink, path)
			}
		case "kcore":
			acq, err = dumpKcore(ctx, cfg, sink)
		case "devmem":
			acq, err = dumpDevMem(ctx, cfg, sink)
		default:
			return nil, fmt.Errorf("unknown physical method %q", m)
		}

		if err == nil {
			return acq, nil
		}
		logger.Printf("Method %s failed: %v", m, err)
		lastErr = err
		if acq != nil && len(acq.Warnings) > 0 {
			for _, w := range acq.Warnings {
				logger.Printf("  %s", w)
			}
		}
	}
	return nil, fmt.Errorf("all physical acquisition methods failed; last error: %w", lastErr)
}

// kcoreRegion labels a kernel virtual range and ranks how much evidentiary
// value it carries. Priority decides acquisition order, which matters when
// --max-bytes cuts the dump short: the direct map holds the actual contents of
// physical RAM, while the module region is a 1 GiB window that is mostly
// unallocated and would otherwise consume the whole budget for zeroes.
type kcoreRegion struct {
	Kind     string
	Priority int
}

// ramMatcher identifies direct-map segments by correlating kcore PT_LOAD sizes
// with the physical System RAM ranges from /proc/iomem.
//
// This replaces guessing from virtual addresses. It works on any architecture,
// and it recovers something the address heuristic never could: the physical
// address each segment corresponds to, which is what makes a kcore image
// convertible to a flat physical layout instead of strings-only material.
type ramMatcher struct {
	bySize map[uint64][]iomemRange
}

func newRAMMatcher(ranges []iomemRange) *ramMatcher {
	m := &ramMatcher{bySize: make(map[uint64][]iomemRange, len(ranges))}
	for _, r := range ranges {
		size := r.End - r.Start + 1
		m.bySize[size] = append(m.bySize[size], r)
	}
	return m
}

// match consumes and returns the physical range whose size equals size.
// Each range is handed out once, so two equally sized regions cannot both
// claim the same physical address.
func (m *ramMatcher) match(size uint64) (uint64, bool) {
	q := m.bySize[size]
	if len(q) == 0 {
		return 0, false
	}
	m.bySize[size] = q[1:]
	return q[0].Start, true
}

// classifyKcore maps a kernel virtual address to its region on x86_64. The
// bases are randomised by KASLR, so these are the full ranges KASLR draws
// from, not the compile-time defaults.
//
// Used only as a fallback: correlation against /proc/iomem is preferred
// because it is architecture-independent and yields physical addresses.
func classifyKcore(vaddr uint64) kcoreRegion {
	switch {
	case vaddr >= 0xffffffffc0000000:
		return kcoreRegion{"modules", 2}
	case vaddr >= 0xffffffff80000000:
		return kcoreRegion{"kernel-text", 1}
	case vaddr >= 0xffff888000000000 && vaddr < 0xffffc88000000000:
		return kcoreRegion{"direct-map", 0} // physical RAM
	case vaddr >= 0xffffc90000000000 && vaddr < 0xffffe90000000000:
		return kcoreRegion{"vmalloc", 4}
	case vaddr >= 0xffffea0000000000:
		return kcoreRegion{"vmemmap", 3}
	default:
		return kcoreRegion{"other", 5}
	}
}

// kseg is one kcore PT_LOAD segment, identified and ranked.
type kseg struct {
	prog    *elf.Prog
	kind    string
	prio    int
	phys    uint64
	hasPhys bool
}

// planKcoreSegments identifies every loadable kcore segment and orders them by
// evidentiary value, so a run truncated by --max-bytes still captures RAM
// rather than empty module space. Returns a warning when neither correlation
// nor address heuristics could classify anything.
func planKcoreSegments(ef *elf.File, matcher *ramMatcher) ([]kseg, string) {
	segs := make([]kseg, 0, len(ef.Progs))
	var correlated int

	for _, p := range ef.Progs {
		if p.Type != elf.PT_LOAD || p.Filesz == 0 {
			continue
		}
		k := kseg{prog: p}
		switch phys, ok := matcher.match(p.Filesz); {
		case ok:
			// Size matches a System RAM range: this is the direct map of it.
			k.kind, k.prio, k.phys, k.hasPhys = "direct-map", 0, phys, true
			correlated++
		case runtime.GOARCH == "amd64":
			r := classifyKcore(p.Vaddr)
			k.kind, k.prio = r.Kind, r.Priority
		default:
			k.kind, k.prio = "unclassified", 3
		}
		segs = append(segs, k)
	}

	sort.SliceStable(segs, func(i, j int) bool { return segs[i].prio < segs[j].prio })

	if correlated == 0 && runtime.GOARCH != "amd64" {
		return segs, fmt.Sprintf(
			"could not classify kcore segments on %s: no size matched /proc/iomem and address heuristics are x86-64 only; acquisition order is arbitrary",
			runtime.GOARCH)
	}
	return segs, ""
}

// dumpKcore acquires physical memory through /proc/kcore, the kernel's ELF
// view of memory. Preferred over /dev/mem because CONFIG_STRICT_DEVMEM (on by
// default in every mainstream distro) limits /dev/mem to the first megabyte.
func dumpKcore(ctx context.Context, cfg *Config, sink *Sink) (*Acquisition, error) {
	acq := &Acquisition{Method: "proc-kcore", Target: "/proc/kcore"}

	f, err := os.Open("/proc/kcore")
	if err != nil {
		return acq, fmt.Errorf("open /proc/kcore: %w (need root; CONFIG_PROC_KCORE must be enabled)", err)
	}
	defer f.Close()

	ef, err := elf.NewFile(f)
	if err != nil {
		return acq, fmt.Errorf("parse kcore ELF: %w", err)
	}

	// kcore exposes the whole kernel virtual layout, including vmalloc regions
	// that are terabytes wide and mostly unbacked. Anything larger than
	// installed RAM is one of those and would produce a dump that never ends.
	memTotal := cfg.MemTotalBytes
	if memTotal == 0 {
		memTotal = 64 << 30
	}
	limit := uint64(memTotal) + uint64(memTotal/2)

	// Identify each segment, preferring correlation with the physical RAM map
	// over virtual-address heuristics.
	ram, ramErr := readSystemRAMFile()
	matcher := newRAMMatcher(ram)
	if ramErr != nil {
		logger.Printf("WARN: %v; falling back to address-based classification", ramErr)
	}

	segsInfo, warn := planKcoreSegments(ef, matcher)
	if warn != "" {
		acq.Warnings = append(acq.Warnings, warn)
	}
	// phys = vaddr - base for the direct map; recording the base lets an
	// analyst convert the whole image to a flat physical layout.
	for _, k := range segsInfo {
		if k.hasPhys {
			acq.PageOffsetBase = k.prog.Vaddr - k.phys
			break
		}
	}

	buf := make([]byte, copyBufSize)
	var captured int

	for _, k := range segsInfo {
		if err := ctx.Err(); err != nil {
			acq.Warnings = append(acq.Warnings, "acquisition interrupted by signal")
			break
		}

		prog := k.prog
		seg := Segment{
			Start: prog.Vaddr, End: prog.Vaddr + prog.Filesz,
			Size: prog.Filesz, Path: k.kind,
		}
		if k.hasPhys {
			seg.PhysStart = k.phys
			seg.HasPhys = true
		}
		if prog.Filesz > limit {
			seg.Skipped = true
			seg.Error = fmt.Sprintf("segment larger than installed RAM (%d bytes); sparse kernel region", prog.Filesz)
			acq.Segments = append(acq.Segments, seg)
			continue
		}
		if cfg.MaxBytes > 0 && sink.Offset() >= cfg.MaxBytes {
			seg.Skipped, seg.Error = true, "max-bytes limit reached"
			acq.Segments = append(acq.Segments, seg)
			continue
		}

		seg.DumpOffset = sink.Offset()
		var wrote int64
		for off := uint64(0); off < prog.Filesz; {
			n := uint64(len(buf))
			if r := prog.Filesz - off; r < n {
				n = r
			}
			if cfg.MaxBytes > 0 {
				if room := cfg.MaxBytes - sink.Offset(); room <= 0 {
					break
				} else if uint64(room) < n {
					n = uint64(room)
				}
			}
			read, rerr := f.ReadAt(buf[:n], int64(prog.Off+off))
			if read > 0 {
				if _, werr := sink.Write(buf[:read]); werr != nil {
					return acq, fmt.Errorf("write dump: %w", werr)
				}
				wrote += int64(read)
			}
			if rerr != nil {
				seg.Error = rerr.Error()
				break
			}
			off += uint64(read)
		}
		seg.DumpSize = wrote
		if wrote > 0 {
			captured++
		} else {
			seg.Skipped = true
		}
		acq.Segments = append(acq.Segments, seg)
	}

	acq.SegmentsCaptured = captured
	acq.SegmentsSkipped = len(acq.Segments) - captured
	if captured == 0 {
		return acq, fmt.Errorf("no readable PT_LOAD segments in /proc/kcore")
	}

	var ramTotal, ramCaptured uint64
	for _, s := range acq.Segments {
		if s.Path == "direct-map" {
			ramTotal += s.Size
			ramCaptured += uint64(s.DumpSize)
		}
	}
	if ramCaptured < ramTotal {
		acq.Warnings = append(acq.Warnings, fmt.Sprintf(
			"captured %s of %s of physical RAM (direct map); raise or drop --max-bytes for a complete image",
			humanBytes(int64(ramCaptured)), humanBytes(int64(ramTotal))))
	}
	acq.Warnings = append(acq.Warnings,
		"kcore output is a kernel virtual-address image; use the segment index to map it, or prefer LiME/AVML for a Volatility-ready raw image")
	logger.Printf("kcore: captured %d segments, %d bytes", captured, sink.Offset())
	return acq, nil
}

// dumpDevMem reads the System RAM ranges from /proc/iomem through /dev/mem.
// With padding enabled the output is address-aligned flat physical memory,
// which is the layout Volatility and Rekall expect from a raw image.
func dumpDevMem(ctx context.Context, cfg *Config, sink *Sink) (*Acquisition, error) {
	acq := &Acquisition{Method: "dev-mem", Target: "/dev/mem"}

	ranges, err := readSystemRAMFile()
	if err != nil {
		return acq, err
	}
	f, err := os.Open("/dev/mem")
	if err != nil {
		return acq, fmt.Errorf("open /dev/mem: %w", err)
	}
	defer f.Close()

	buf := make([]byte, copyBufSize)
	var captured int
	var capturedBytes int64
	var cursor uint64    // next physical address the dump is aligned to
	var pendingPad int64 // padding owed, written only once real data follows

	// Padding is emitted lazily. On a kernel with CONFIG_STRICT_DEVMEM every
	// read past 1 MiB fails, and padding eagerly would spend minutes writing
	// tens of gigabytes of zeroes for a dump that is about to be rejected.
	flushPad := func() error {
		if pendingPad == 0 {
			return nil
		}
		n := pendingPad
		pendingPad = 0
		return sink.WriteZeros(n)
	}

	for _, r := range ranges {
		if err := ctx.Err(); err != nil {
			acq.Warnings = append(acq.Warnings, "acquisition interrupted by signal")
			break
		}
		size := r.End - r.Start + 1
		seg := Segment{Start: r.Start, End: r.End + 1, Size: size, Path: r.Label}

		if cfg.MaxBytes > 0 && sink.Offset() >= cfg.MaxBytes {
			seg.Skipped, seg.Error = true, "max-bytes limit reached"
			acq.Segments = append(acq.Segments, seg)
			continue
		}
		// Owed padding for the MMIO hole preceding this range, so that
		// file offset == physical address once something is actually written.
		if cfg.Pad && r.Start > cursor {
			pendingPad += int64(r.Start - cursor)
		}

		var wrote int64
		for off := uint64(0); off < size; {
			n := uint64(len(buf))
			if rem := size - off; rem < n {
				n = rem
			}
			if cfg.MaxBytes > 0 {
				if room := cfg.MaxBytes - sink.Offset(); room <= 0 {
					break
				} else if uint64(room) < n {
					n = uint64(room)
				}
			}
			read, rerr := f.ReadAt(buf[:n], int64(r.Start+off))
			if read > 0 {
				if werr := flushPad(); werr != nil {
					return acq, fmt.Errorf("pad hole: %w", werr)
				}
				if wrote == 0 {
					seg.DumpOffset = sink.Offset()
				}
				if _, werr := sink.Write(buf[:read]); werr != nil {
					return acq, fmt.Errorf("write dump: %w", werr)
				}
				wrote += int64(read)
			}
			if rerr != nil {
				// CONFIG_STRICT_DEVMEM blocks everything past the first MiB.
				seg.Error = rerr.Error()
				break
			}
			off += uint64(read)
		}

		// Whatever part of this range could not be read still occupies address
		// space, so it is owed as padding to keep later ranges aligned.
		if cfg.Pad {
			pendingPad += int64(size) - wrote
		}

		seg.DumpSize = wrote
		capturedBytes += wrote
		cursor = r.End + 1
		if wrote > 0 {
			captured++
		} else {
			seg.Skipped = true
		}
		acq.Segments = append(acq.Segments, seg)
	}

	acq.SegmentsCaptured = captured
	acq.SegmentsSkipped = len(acq.Segments) - captured
	acq.Padded = cfg.Pad

	if captured == 0 {
		return acq, fmt.Errorf("/dev/mem unreadable (CONFIG_STRICT_DEVMEM); use LiME or AVML")
	}
	if warn, err := assessDevMemCompleteness(cfg, capturedBytes); err != nil {
		return acq, err
	} else if warn != "" {
		acq.Warnings = append(acq.Warnings, warn)
	}

	logger.Printf("dev-mem: captured %d ranges, %s", captured, humanBytes(capturedBytes))
	return acq, nil
}

// assessDevMemCompleteness decides whether a partial /dev/mem read is a
// warning or a failure.
//
// Capturing the first megabyte and nothing else is the classic
// CONFIG_STRICT_DEVMEM signature. That image is worthless for analysis, so it
// is reported as a failure rather than as a successful partial dump: a report
// reading SUCCESS over an unusable image is worse than no report at all.
func assessDevMemCompleteness(cfg *Config, capturedBytes int64) (string, error) {
	if cfg.MemTotalBytes <= 0 {
		return "", nil
	}
	if capturedBytes < cfg.MemTotalBytes/2 && cfg.MaxBytes == 0 {
		return "", fmt.Errorf(
			"only %s of %s RAM readable through /dev/mem (CONFIG_STRICT_DEVMEM); use --physical-method lime or avml for a complete image",
			humanBytes(capturedBytes), humanBytes(cfg.MemTotalBytes))
	}
	if capturedBytes < cfg.MemTotalBytes {
		return fmt.Sprintf("captured %s of %s RAM; the image is incomplete",
			humanBytes(capturedBytes), humanBytes(cfg.MemTotalBytes)), nil
	}
	return "", nil
}

// dumpLiME loads the LiME kernel module, which is the only method that yields
// a genuinely complete and atomic physical image on a live Linux host.
func dumpLiME(ctx context.Context, cfg *Config, sink *Sink) (*Acquisition, error) {
	acq := &Acquisition{Method: "lime", Target: cfg.LimeModule}

	if _, err := os.Stat(cfg.LimeModule); err != nil {
		return acq, fmt.Errorf("lime module not found at %s: %w", cfg.LimeModule, err)
	}
	tmpDir, err := os.MkdirTemp(cfg.OutDir, ".lime-")
	if err != nil {
		return acq, fmt.Errorf("temp dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)
	tmpOut := tmpDir + "/lime.raw"

	format := cfg.LimeFormat
	logger.Printf("insmod %s path=%s format=%s", cfg.LimeModule, tmpOut, format)
	cmd := exec.CommandContext(ctx, "insmod", cfg.LimeModule,
		"path="+tmpOut, "format="+format, "dio=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		return acq, fmt.Errorf("insmod lime: %w: %s", err, strings.TrimSpace(string(out)))
	}
	// LiME writes synchronously during insmod; unload as soon as it returns.
	defer func() {
		if out, err := exec.Command("rmmod", "lime").CombinedOutput(); err != nil {
			logger.Printf("WARN: rmmod lime failed: %v: %s", err, strings.TrimSpace(string(out)))
		} else {
			logger.Println("Unloaded lime module")
		}
	}()

	st, err := os.Stat(tmpOut)
	if err != nil || st.Size() == 0 {
		return acq, fmt.Errorf("lime produced no output at %s", tmpOut)
	}
	logger.Printf("LiME wrote %s, streaming into pipeline", humanBytes(st.Size()))

	n, err := streamFileIntoSink(ctx, tmpOut, sink)
	if err != nil {
		return acq, err
	}
	acq.SegmentsCaptured = 1
	acq.Segments = []Segment{{Path: "lime:" + format, Size: uint64(n), DumpSize: n}}
	acq.Format = format
	return acq, nil
}

// dumpAVML runs Microsoft's AVML, a static userspace acquirer that needs no
// kernel module and picks the best available source itself.
func dumpAVML(ctx context.Context, cfg *Config, sink *Sink, bin string) (*Acquisition, error) {
	acq := &Acquisition{Method: "avml", Target: bin}

	tmpDir, err := os.MkdirTemp(cfg.OutDir, ".avml-")
	if err != nil {
		return acq, fmt.Errorf("temp dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)
	tmpOut := tmpDir + "/avml.lime"

	logger.Printf("Running %s %s", bin, tmpOut)
	if out, err := exec.CommandContext(ctx, bin, tmpOut).CombinedOutput(); err != nil {
		return acq, fmt.Errorf("avml: %w: %s", err, strings.TrimSpace(string(out)))
	}
	st, err := os.Stat(tmpOut)
	if err != nil || st.Size() == 0 {
		return acq, fmt.Errorf("avml produced no output")
	}
	logger.Printf("AVML wrote %s, streaming into pipeline", humanBytes(st.Size()))

	n, err := streamFileIntoSink(ctx, tmpOut, sink)
	if err != nil {
		return acq, err
	}
	acq.SegmentsCaptured = 1
	acq.Segments = []Segment{{Path: "avml:lime", Size: uint64(n), DumpSize: n}}
	acq.Format = "lime"
	return acq, nil
}
