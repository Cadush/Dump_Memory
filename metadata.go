package main

import (
	"bufio"
	"os"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"time"
)

// Metadata is the environment snapshot recorded alongside the dump. Read from
// /proc rather than uname(2) to avoid the [65]int8/[65]byte portability split
// across architectures.
type Metadata struct {
	Tool          string `json:"tool"`
	ToolVersion   string `json:"tool_version"`
	ToolPath      string `json:"tool_path,omitempty"`
	ToolSHA256    string `json:"tool_sha256,omitempty"`
	ToolBuild     string `json:"tool_build,omitempty"`
	CaseID        string `json:"case_id,omitempty"`
	Operator      string `json:"operator,omitempty"`
	Notes         string `json:"notes,omitempty"`
	Hostname      string `json:"hostname"`
	OSName        string `json:"os_name,omitempty"`
	KernelType    string `json:"kernel_type"`
	KernelRelease string `json:"kernel_release"`
	KernelVersion string `json:"kernel_version"`
	Architecture  string `json:"architecture"`
	CPUCount      int    `json:"cpu_count"`
	MemTotalBytes int64  `json:"mem_total_bytes"`
	MemTotalHuman string `json:"mem_total_human"`
	BootTimeUTC   string `json:"boot_time_utc,omitempty"`
	UptimeSeconds int64  `json:"uptime_seconds,omitempty"`
	PtraceScope   string `json:"ptrace_scope,omitempty"`
	KcorePresent  bool   `json:"kcore_present"`
	DevMemPresent bool   `json:"dev_mem_present"`
	EUID          int    `json:"euid"`
	Invocation    string `json:"invocation"`
	StartedUTC    string `json:"started_utc"`
	FinishedUTC   string `json:"finished_utc,omitempty"`
	DurationSecs  string `json:"duration_seconds,omitempty"`
}

func readTrimmed(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// collectMetadata snapshots the acquisition environment. Everything here is
// read before the dump starts, so the report reflects the machine state at
// acquisition time.
func collectMetadata(cfg *Config) *Metadata {
	m := &Metadata{
		Tool:          toolName,
		ToolVersion:   version,
		CaseID:        cfg.CaseID,
		Operator:      cfg.Operator,
		Notes:         cfg.Notes,
		Hostname:      readTrimmed("/proc/sys/kernel/hostname"),
		KernelType:    readTrimmed("/proc/sys/kernel/ostype"),
		KernelRelease: readTrimmed("/proc/sys/kernel/osrelease"),
		KernelVersion: readTrimmed("/proc/sys/kernel/version"),
		Architecture:  runtime.GOARCH,
		CPUCount:      runtime.NumCPU(),
		PtraceScope:   readTrimmed("/proc/sys/kernel/yama/ptrace_scope"),
		EUID:          os.Geteuid(),
		Invocation:    strings.Join(os.Args, " "),
		StartedUTC:    cfg.StartedAt.UTC().Format(time.RFC3339),
	}
	if m.Hostname == "" {
		m.Hostname, _ = os.Hostname()
	}
	if _, err := os.Stat("/proc/kcore"); err == nil {
		m.KcorePresent = true
	}
	if _, err := os.Stat("/dev/mem"); err == nil {
		m.DevMemPresent = true
	}
	m.ToolPath, m.ToolSHA256, m.ToolBuild = selfProvenance()
	m.OSName = readOSRelease()
	m.MemTotalBytes = readMemTotal()
	m.MemTotalHuman = humanBytes(m.MemTotalBytes)

	if up := readTrimmed("/proc/uptime"); up != "" {
		if f := strings.Fields(up); len(f) > 0 {
			if secs, err := strconv.ParseFloat(f[0], 64); err == nil {
				m.UptimeSeconds = int64(secs)
				m.BootTimeUTC = cfg.StartedAt.Add(-time.Duration(secs) * time.Second).
					UTC().Format(time.RFC3339)
			}
		}
	}
	return m
}

// selfProvenance identifies the binary that produced the evidence: its path,
// its own SHA-256 and the toolchain and VCS state it was built from.
//
// "which build produced this image" is a question a report has to answer on
// its own. Recording the invocation is not enough — two binaries with the same
// name can behave differently.
func selfProvenance() (path, digest, build string) {
	exe, err := os.Executable()
	if err != nil {
		return "", "", ""
	}
	path = exe
	if d, _, _, err := hashFile(exe); err == nil {
		digest = d
	}

	info, ok := debug.ReadBuildInfo()
	if !ok {
		return path, digest, ""
	}
	parts := []string{info.GoVersion}
	for _, s := range info.Settings {
		switch s.Key {
		case "GOARCH", "vcs.revision", "vcs.time", "vcs.modified":
			parts = append(parts, s.Key+"="+s.Value)
		}
	}
	return path, digest, strings.Join(parts, " ")
}

// readOSRelease returns PRETTY_NAME from /etc/os-release.
func readOSRelease() string {
	f, err := os.Open("/etc/os-release")
	if err != nil {
		return ""
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), "PRETTY_NAME="); ok {
			return strings.Trim(v, `"`)
		}
	}
	return ""
}

// readMemTotal returns installed RAM in bytes from /proc/meminfo. Used to
// bound sparse kcore segments and to sanity-check dump completeness.
func readMemTotal() int64 {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return 0
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), "MemTotal:"); ok {
			fields := strings.Fields(v)
			if len(fields) >= 1 {
				kb, err := strconv.ParseInt(fields[0], 10, 64)
				if err == nil {
					return kb * 1024
				}
			}
		}
	}
	return 0
}

func humanBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return strconv.FormatInt(n, 10) + " B"
	}
	div, exp := int64(unit), 0
	for v := n / unit; v >= unit && exp < 5; v /= unit {
		div *= unit
		exp++
	}
	return strconv.FormatFloat(float64(n)/float64(div), 'f', 2, 64) +
		" " + []string{"KiB", "MiB", "GiB", "TiB", "PiB", "EiB"}[exp]
}
