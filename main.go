package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
)

const (
	toolName = "memacq"
	version  = "2.0.0"
)

var logger *log.Logger

// Config holds every runtime knob, resolved from flags before acquisition
// begins so nothing is re-read mid-dump.
type Config struct {
	Mode              string
	PID               int
	OutDir            string
	Prefix            string
	DumpPath          string
	Compress          bool
	GzipLevel         int
	GzipWorkers       int
	Verify            bool
	JSONOut           bool
	MaxBytes          int64
	Pad               bool
	Freeze            bool
	IncludeFileBacked bool
	AllowGcore        bool
	PhysicalMethod    string
	LimeModule        string
	LimeFormat        string
	AvmlPath          string
	CaseID            string
	Operator          string
	Notes             string
	UploadURL         string
	UploadMethod      string
	UploadField       string
	UploadHeaders     headerList
	UploadTimeout     int
	UploadRaw         bool
	UploadRetries     int
	UploadBackoff     int
	UploadResume      bool

	StartedAt     time.Time
	MemTotalBytes int64
	uploadDigest  string
}

func usage() {
	fmt.Fprintf(os.Stderr, `%s %s — Linux memory acquisition for forensic analysis

USAGE
  %s [flags]                      physical memory acquisition
  %s --pid <PID> [flags]          single process address space

ACQUISITION
  --mode string        auto | physical | process (default "auto")
  --pid int            target PID; implies --mode process
  --physical-method    auto | lime | avml | kcore | devmem (default "auto")
  --lime-module path   path to lime.ko (most complete physical acquisition)
  --lime-format        lime | raw | padded (default "lime")
  --avml path          path to the avml binary (default: search $PATH)
  --pad                zero-fill MMIO holes so offset == physical address (default true)
  --max-bytes int      stop after N bytes (0 = unlimited)
  --freeze             SIGSTOP the target during a process dump (default true)
  --include-file-backed  include read-only file mappings (default true)
  --gcore              fall back to gcore/gdb if /proc/pid/mem fails (default true)

OUTPUT
  --out-dir path       output directory (default "./evidence")
  --prefix string      artifact base name (default: auto from host/pid/timestamp)
  --compress           gzip the dump while acquiring (default true)
  --gzip-level int     1 fastest .. 9 smallest (default 6)
  --gzip-workers int   parallel compressors (default: CPU count; 1 = best ratio)
  --verify             re-read the written file and confirm its digest
  --json               print the JSON report to stdout

CASE
  --case-id string     case identifier recorded in the report
  --operator string    examiner name recorded in the report
  --notes string       free-form note recorded in the report

UPLOAD (optional)
  --upload-url url     destination; presigned S3/GCS/Azure URLs work as-is
  --upload-method      PUT | POST (default "PUT")
  --upload-field name  multipart field name for POST (default "file")
  --upload-header h    repeatable, "Key: Value"
  --upload-timeout n   seconds (default 3600)
  --upload-retries n   attempts before giving up (default 4)
  --upload-backoff n   seconds before the 2nd attempt, doubling (default 5)
  --upload-resume      probe the server and resume a partial PUT (default true)
  --upload-raw         upload the dump too, not just the report (default true)

EXAMPLES
  sudo %s --lime-module ./lime.ko --case-id INC-2026-014 --operator "Carlos Eduardo"
  sudo %s --pid 4242 --case-id INC-2026-014 --no-compress
  sudo %s --physical-method kcore --max-bytes 1073741824 --json

NOTES
  Physical acquisition requires root. LiME or AVML give a complete image;
  /dev/mem is truncated to 1 MiB by CONFIG_STRICT_DEVMEM on stock kernels.
`, toolName, version, toolName, toolName, toolName, toolName, toolName)
}

func parseFlags() *Config {
	cfg := &Config{StartedAt: time.Now()}
	fs := flag.NewFlagSet(toolName, flag.ExitOnError)
	fs.Usage = usage

	fs.StringVar(&cfg.Mode, "mode", "auto", "")
	fs.IntVar(&cfg.PID, "pid", 0, "")
	fs.StringVar(&cfg.PhysicalMethod, "physical-method", "auto", "")
	fs.StringVar(&cfg.LimeModule, "lime-module", "", "")
	fs.StringVar(&cfg.LimeFormat, "lime-format", "lime", "")
	fs.StringVar(&cfg.AvmlPath, "avml", "", "")
	fs.BoolVar(&cfg.Pad, "pad", true, "")
	fs.Int64Var(&cfg.MaxBytes, "max-bytes", 0, "")
	fs.BoolVar(&cfg.Freeze, "freeze", true, "")
	fs.BoolVar(&cfg.IncludeFileBacked, "include-file-backed", true, "")
	fs.BoolVar(&cfg.AllowGcore, "gcore", true, "")

	fs.StringVar(&cfg.OutDir, "out-dir", "evidence", "")
	fs.StringVar(&cfg.Prefix, "prefix", "", "")
	fs.BoolVar(&cfg.Compress, "compress", true, "")
	fs.IntVar(&cfg.GzipLevel, "gzip-level", 6, "")
	fs.IntVar(&cfg.GzipWorkers, "gzip-workers", runtime.NumCPU(), "")
	fs.BoolVar(&cfg.Verify, "verify", false, "")
	fs.BoolVar(&cfg.JSONOut, "json", false, "")

	fs.StringVar(&cfg.CaseID, "case-id", "", "")
	fs.StringVar(&cfg.Operator, "operator", "", "")
	fs.StringVar(&cfg.Notes, "notes", "", "")

	fs.StringVar(&cfg.UploadURL, "upload-url", "", "")
	fs.StringVar(&cfg.UploadMethod, "upload-method", "PUT", "")
	fs.StringVar(&cfg.UploadField, "upload-field", "file", "")
	fs.Var(&cfg.UploadHeaders, "upload-header", "")
	fs.IntVar(&cfg.UploadTimeout, "upload-timeout", 3600, "")
	fs.BoolVar(&cfg.UploadRaw, "upload-raw", true, "")
	fs.IntVar(&cfg.UploadRetries, "upload-retries", 4, "")
	fs.IntVar(&cfg.UploadBackoff, "upload-backoff", 5, "")
	fs.BoolVar(&cfg.UploadResume, "upload-resume", true, "")

	// Convenience negations, so `--no-compress` reads naturally in a runbook.
	noCompress := fs.Bool("no-compress", false, "")
	noPad := fs.Bool("no-pad", false, "")
	noFreeze := fs.Bool("no-freeze", false, "")

	_ = fs.Parse(os.Args[1:])

	if *noCompress {
		cfg.Compress = false
	}
	if *noPad {
		cfg.Pad = false
	}
	if *noFreeze {
		cfg.Freeze = false
	}
	return cfg
}

// validate resolves the mode and output paths, and rejects combinations that
// would fail late, after a multi-gigabyte read has already run.
func (cfg *Config) validate() error {
	if cfg.Mode == "auto" {
		if cfg.PID > 0 {
			cfg.Mode = "process"
		} else {
			cfg.Mode = "physical"
		}
	}
	switch cfg.Mode {
	case "process":
		if cfg.PID <= 0 {
			return fmt.Errorf("--mode process requires --pid")
		}
		if cfg.PID == os.Getpid() {
			return fmt.Errorf("refusing to dump own process (pid %d)", cfg.PID)
		}
	case "physical":
	default:
		return fmt.Errorf("unknown mode %q (want auto, physical or process)", cfg.Mode)
	}

	switch strings.ToLower(cfg.PhysicalMethod) {
	case "auto", "lime", "avml", "kcore", "devmem":
		cfg.PhysicalMethod = strings.ToLower(cfg.PhysicalMethod)
	default:
		return fmt.Errorf("unknown --physical-method %q", cfg.PhysicalMethod)
	}
	if cfg.GzipLevel < 1 || cfg.GzipLevel > 9 {
		return fmt.Errorf("--gzip-level must be 1..9")
	}
	if cfg.GzipWorkers < 1 {
		return fmt.Errorf("--gzip-workers must be >= 1")
	}
	if cfg.UploadRetries < 1 {
		return fmt.Errorf("--upload-retries must be >= 1")
	}
	if m := strings.ToUpper(cfg.UploadMethod); m != "PUT" && m != "POST" {
		return fmt.Errorf("--upload-method must be PUT or POST")
	}
	if cfg.UploadURL != "" && !strings.HasPrefix(cfg.UploadURL, "http://") &&
		!strings.HasPrefix(cfg.UploadURL, "https://") {
		return fmt.Errorf("--upload-url must be http:// or https://")
	}

	if err := os.MkdirAll(cfg.OutDir, 0o700); err != nil {
		return fmt.Errorf("create out-dir: %w", err)
	}
	abs, err := filepath.Abs(cfg.OutDir)
	if err == nil {
		cfg.OutDir = abs
	}

	if cfg.Prefix == "" {
		host := readTrimmed("/proc/sys/kernel/hostname")
		if host == "" {
			host = "host"
		}
		ts := cfg.StartedAt.UTC().Format("20060102T150405Z")
		if cfg.Mode == "process" {
			cfg.Prefix = fmt.Sprintf("%s-pid%d-%s", host, cfg.PID, ts)
		} else {
			cfg.Prefix = fmt.Sprintf("%s-physmem-%s", host, ts)
		}
	}
	cfg.DumpPath = filepath.Join(cfg.OutDir, cfg.Prefix+".raw")
	return nil
}

func (cfg *Config) path(suffix string) string {
	return filepath.Join(cfg.OutDir, cfg.Prefix+suffix)
}

func setupLogger(cfg *Config) (io.Closer, error) {
	f, err := os.OpenFile(cfg.path(".log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open log file: %w", err)
	}
	logger = log.New(io.MultiWriter(os.Stderr, f), "", log.Ldate|log.Ltime|log.Lmicroseconds|log.LUTC)
	return f, nil
}

// checkPrivileges reports whether the run can plausibly succeed. Physical
// acquisition always needs root; a process dump needs root unless the target
// belongs to the caller.
func checkPrivileges(cfg *Config) error {
	if os.Geteuid() == 0 {
		return nil
	}
	if cfg.Mode == "physical" {
		return fmt.Errorf("physical acquisition requires root (current euid %d)", os.Geteuid())
	}
	st, err := os.Stat(fmt.Sprintf("/proc/%d", cfg.PID))
	if err != nil {
		return fmt.Errorf("pid %d not found: %w", cfg.PID, err)
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); ok && int(sys.Uid) != os.Getuid() {
		return fmt.Errorf("pid %d belongs to uid %d; need root or CAP_SYS_PTRACE", cfg.PID, sys.Uid)
	}
	if scope := readTrimmed("/proc/sys/kernel/yama/ptrace_scope"); scope != "0" && scope != "" {
		logger.Printf("WARN: yama ptrace_scope=%s may block reading /proc/%d/mem", scope, cfg.PID)
	}
	return nil
}

// acquire runs the selected method into a fresh sink, retrying through the
// gcore fallback if the primary process path captured nothing.
func acquire(ctx context.Context, cfg *Config) (*Acquisition, SinkResult, error) {
	sink, err := NewSink(cfg.DumpPath, cfg.Compress, cfg.GzipLevel, cfg.GzipWorkers)
	if err != nil {
		return nil, SinkResult{}, err
	}

	var acq *Acquisition
	if cfg.Mode == "process" {
		acq, err = dumpProcess(ctx, cfg, sink)
		if err != nil && cfg.AllowGcore && ctx.Err() == nil {
			logger.Printf("Primary method failed (%v); falling back to gcore", err)
			sink.Abort()
			if sink, err = NewSink(cfg.DumpPath, cfg.Compress, cfg.GzipLevel, cfg.GzipWorkers); err != nil {
				return acq, SinkResult{}, err
			}
			acq, err = dumpProcessGcore(ctx, cfg, sink)
		}
	} else {
		acq, err = dumpPhysical(ctx, cfg, sink)
	}

	if err != nil {
		sink.Abort()
		return acq, SinkResult{}, err
	}

	res, cerr := sink.Close()
	if cerr != nil {
		return acq, SinkResult{}, cerr
	}
	if res.RawBytes == 0 {
		os.Remove(res.Path)
		return acq, res, fmt.Errorf("acquisition produced an empty dump")
	}
	return acq, res, nil
}

func main() {
	cfg := parseFlags()
	if err := cfg.validate(); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n\n", err)
		usage()
		os.Exit(2)
	}

	logCloser, err := setupLogger(cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	defer logCloser.Close()

	logger.Printf("=== %s %s starting (mode=%s) ===", toolName, version, cfg.Mode)

	meta := collectMetadata(cfg)
	cfg.MemTotalBytes = meta.MemTotalBytes
	logger.Printf("Host %s | %s | kernel %s | %s RAM",
		meta.Hostname, meta.OSName, meta.KernelRelease, meta.MemTotalHuman)

	report := &Report{
		Schema:   "memacq.report/v2",
		Mode:     cfg.Mode,
		Metadata: meta,
	}

	if err := checkPrivileges(cfg); err != nil {
		finish(cfg, report, fmt.Errorf("privilege check: %w", err))
		return
	}

	// Ctrl-C unwinds cleanly: the copy loops observe the cancelled context,
	// the target process is resumed, and a partial report is still written.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	acq, artifact, err := acquire(ctx, cfg)
	report.Acquisition = acq
	report.Artifact = artifact
	if err != nil {
		finish(cfg, report, err)
		return
	}
	logger.Printf("Dump complete: %s raw -> %s stored", humanBytes(artifact.RawBytes), humanBytes(artifact.StoredBytes))
	// A near-empty image usually means the acquisition read unallocated or
	// blocked memory. Surfacing it here beats discovering it during analysis.
	report.Warnings = append(report.Warnings, assessArtifact(artifact)...)
	logger.Printf("SHA-256 (raw)   : %s", artifact.SHA256Raw)
	if artifact.Compressed {
		logger.Printf("SHA-256 (stored): %s", artifact.SHA256Stored)
	}

	if cfg.Verify {
		logger.Println("Verifying written file (re-reads the whole dump)...")
		digest, size, fromDisk, verr := hashFile(artifact.Path)
		switch {
		case verr != nil:
			report.Warnings = append(report.Warnings, "verification failed to read the dump: "+verr.Error())
		case digest != artifact.SHA256Stored || size != artifact.StoredBytes:
			finish(cfg, report, fmt.Errorf("VERIFICATION FAILED: on-disk digest %s != %s", digest, artifact.SHA256Stored))
			return
		case !fromDisk:
			// Without a page-cache drop the re-read may have been served from
			// memory, which proves nothing about the bytes on disk.
			report.Warnings = append(report.Warnings,
				"verification could not bypass the page cache; the digest may have been re-read from memory rather than from disk")
			logger.Println("Verification matched, but the page cache could not be dropped first")
		default:
			logger.Println("Verification OK: re-read from disk matches the acquisition digest")
		}
	}

	writeSidecars(cfg, report)

	if cfg.UploadURL != "" && cfg.UploadRaw {
		cfg.uploadDigest = artifact.SHA256Stored
		report.Upload = uploadArtifact(ctx, cfg, artifact.Path, meta)
	}

	report.Success = true
	finish(cfg, report, nil)
}

// assessArtifact turns the content profile gathered during acquisition into
// plain statements about whether the image is worth analysing.
//
// The digests and the file size say nothing about that. These three do, and an
// analyst should learn it from the report rather than after a day of analysis.
func assessArtifact(a SinkResult) []string {
	var warnings []string
	add := func(format string, args ...any) {
		w := fmt.Sprintf(format, args...)
		warnings = append(warnings, w)
		logger.Printf("WARN: %s", w)
	}

	if a.CacheError != "" {
		add("could not release the page cache while writing (%s); the acquisition may have evicted memory it was capturing", a.CacheError)
	}
	if a.ZeroPercent > 90 {
		add("dump is %.1f%% zero bytes; it likely captured unallocated or unreadable memory rather than live RAM", a.ZeroPercent)
	}
	// A uniform non-zero fill is free-page poisoning, not captured data. Worth
	// stating so the low yield is not mistaken for a truncated acquisition.
	if a.FillByte != 0 && a.FillPercent > 50 {
		add("%.1f%% of the image is the repeated byte 0x%02x (free-page poison); only ~%.0f%% holds live data",
			a.FillPercent, a.FillByte, 100-a.FillPercent-a.ZeroPercent)
	}
	return warnings
}

// writeSidecars emits the segment index, metadata and per-file digests that
// accompany the dump in the evidence set.
func writeSidecars(cfg *Config, report *Report) {
	add := func(path, kind string) {
		digest, size, _, err := hashFile(path)
		if err != nil {
			logger.Printf("WARN: hash %s: %v", path, err)
			return
		}
		if err := writeSidecarHash(path, digest); err != nil {
			logger.Printf("WARN: write %s.sha256: %v", path, err)
		}
		report.Artifacts = append(report.Artifacts, Artifact{
			Path: path, Kind: kind, Bytes: size, SHA256: digest,
		})
	}

	if report.Acquisition != nil && len(report.Acquisition.Segments) > 0 {
		p := cfg.path(".segments.json")
		if err := writeSegmentIndex(p, report.Acquisition); err != nil {
			logger.Printf("WARN: write segment index: %v", err)
		} else {
			add(p, "segments")
		}
	}

	p := cfg.path(".metadata.json")
	if err := writeJSON(p, report.Metadata); err != nil {
		logger.Printf("WARN: write metadata: %v", err)
	} else {
		add(p, "metadata")
	}

	// The dump digest is already known from the acquisition pipeline, so the
	// sidecar is written without re-reading the file.
	if report.Artifact.Path != "" {
		if err := writeSidecarHash(report.Artifact.Path, report.Artifact.SHA256Stored); err != nil {
			logger.Printf("WARN: write dump .sha256: %v", err)
		}
		report.Artifacts = append([]Artifact{{
			Path:   report.Artifact.Path,
			Kind:   "dump",
			Bytes:  report.Artifact.StoredBytes,
			SHA256: report.Artifact.SHA256Stored,
		}}, report.Artifacts...)
	}
}

// finish stamps timings, writes both report formats and exits with a status
// that reflects the outcome.
func finish(cfg *Config, report *Report, runErr error) {
	end := time.Now()
	report.Metadata.FinishedUTC = end.UTC().Format(time.RFC3339)
	report.Metadata.DurationSecs = fmt.Sprintf("%.2f", end.Sub(cfg.StartedAt).Seconds())
	if runErr != nil {
		report.Success = false
		report.Error = runErr.Error()
		logger.Printf("ERROR: %v", runErr)
	}

	if err := writeJSON(cfg.path(".report.json"), report); err != nil {
		logger.Printf("WARN: write JSON report: %v", err)
	}
	text := renderReport(report)
	if err := os.WriteFile(cfg.path(".report.txt"), []byte(text), 0o644); err != nil {
		logger.Printf("WARN: write text report: %v", err)
	}

	if cfg.JSONOut {
		b, _ := os.ReadFile(cfg.path(".report.json"))
		os.Stdout.Write(b)
	} else {
		fmt.Print("\n" + text)
	}

	logger.Printf("=== %s finished in %ss (success=%t) ===", toolName, report.Metadata.DurationSecs, report.Success)
	if !report.Success {
		os.Exit(1)
	}
}
