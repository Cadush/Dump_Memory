package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"
)

// Acquisition describes what one acquisition method actually captured.
type Acquisition struct {
	Method           string       `json:"method"`
	Target           string       `json:"target"`
	Format           string       `json:"format,omitempty"`
	Padded           bool         `json:"padded,omitempty"`
	PageOffsetBase   uint64       `json:"page_offset_base,omitempty"`
	SegmentsCaptured int          `json:"segments_captured"`
	SegmentsSkipped  int          `json:"segments_skipped"`
	Segments         []Segment    `json:"-"` // written to the sidecar index
	Process          *ProcessInfo `json:"process,omitempty"`
	Warnings         []string     `json:"warnings,omitempty"`
}

// Upload records the outcome of the optional evidence transfer.
type Upload struct {
	Attempted    bool   `json:"attempted"`
	URL          string `json:"url,omitempty"`
	Method       string `json:"method,omitempty"`
	StatusCode   int    `json:"status_code,omitempty"`
	BytesSent    int64  `json:"bytes_sent,omitempty"`
	Attempts     int    `json:"attempts,omitempty"`
	ResumeOffset int64  `json:"resume_offset,omitempty"`
	Duration     string `json:"duration,omitempty"`
	Error        string `json:"error,omitempty"`
	Success      bool   `json:"success"`
}

// Report is the full chain-of-custody document for one acquisition run.
type Report struct {
	Schema      string       `json:"schema"`
	Success     bool         `json:"success"`
	Mode        string       `json:"mode"`
	Metadata    *Metadata    `json:"metadata"`
	Acquisition *Acquisition `json:"acquisition"`
	Artifact    SinkResult   `json:"artifact"`
	Artifacts   []Artifact   `json:"artifacts"`
	Upload      *Upload      `json:"upload,omitempty"`
	Warnings    []string     `json:"warnings,omitempty"`
	Error       string       `json:"error,omitempty"`
}

// Artifact is one output file plus its digest, for the evidence manifest.
type Artifact struct {
	Path   string `json:"path"`
	Kind   string `json:"kind"`
	Bytes  int64  `json:"bytes"`
	SHA256 string `json:"sha256"`
}

// writeSegmentIndex records where each captured region landed in the dump.
// Without it, a segmented (non-padded) image cannot be mapped back to
// addresses during analysis.
func writeSegmentIndex(path string, acq *Acquisition) error {
	doc := map[string]any{
		"method":              acq.Method,
		"target":              acq.Target,
		"padded":              acq.Padded,
		"page_offset_base":    fmt.Sprintf("0x%x", acq.PageOffsetBase),
		"offsets_relative_to": "uncompressed dump",
		"segments":            acq.Segments,
	}
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644)
}

func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644)
}

// renderReport produces the human-readable summary that gets attached to a
// case file.
func renderReport(r *Report) string {
	var b strings.Builder
	line := strings.Repeat("=", 72)

	fmt.Fprintf(&b, "%s\nMEMORY ACQUISITION REPORT\n%s\n\n", line, line)

	status := "FAILED"
	if r.Success {
		status = "SUCCESS"
	}
	fmt.Fprintf(&b, "Status        : %s\n", status)
	fmt.Fprintf(&b, "Mode          : %s\n", r.Mode)
	if r.Error != "" {
		fmt.Fprintf(&b, "Error         : %s\n", r.Error)
	}

	m := r.Metadata
	fmt.Fprintf(&b, "\n-- Case ------------------------------------------------------------\n")
	fmt.Fprintf(&b, "Case ID       : %s\n", orDash(m.CaseID))
	fmt.Fprintf(&b, "Operator      : %s\n", orDash(m.Operator))
	if m.Notes != "" {
		fmt.Fprintf(&b, "Notes         : %s\n", m.Notes)
	}
	fmt.Fprintf(&b, "Started (UTC) : %s\n", m.StartedUTC)
	fmt.Fprintf(&b, "Finished (UTC): %s\n", orDash(m.FinishedUTC))
	fmt.Fprintf(&b, "Duration      : %s s\n", orDash(m.DurationSecs))
	fmt.Fprintf(&b, "Tool          : %s %s\n", m.Tool, m.ToolVersion)
	if m.ToolSHA256 != "" {
		fmt.Fprintf(&b, "Tool SHA-256  : %s\n", m.ToolSHA256)
	}
	if m.ToolBuild != "" {
		fmt.Fprintf(&b, "Tool build    : %s\n", m.ToolBuild)
	}
	fmt.Fprintf(&b, "Invocation    : %s\n", m.Invocation)

	fmt.Fprintf(&b, "\n-- System ----------------------------------------------------------\n")
	fmt.Fprintf(&b, "Hostname      : %s\n", m.Hostname)
	fmt.Fprintf(&b, "Distribution  : %s\n", orDash(m.OSName))
	fmt.Fprintf(&b, "Kernel        : %s %s (%s)\n", m.KernelType, m.KernelRelease, m.Architecture)
	fmt.Fprintf(&b, "Build         : %s\n", m.KernelVersion)
	fmt.Fprintf(&b, "CPUs / RAM    : %d / %s\n", m.CPUCount, m.MemTotalHuman)
	fmt.Fprintf(&b, "Boot time     : %s (up %s)\n", orDash(m.BootTimeUTC), humanDuration(m.UptimeSeconds))
	fmt.Fprintf(&b, "EUID          : %d\n", m.EUID)
	fmt.Fprintf(&b, "ptrace_scope  : %s\n", orDash(m.PtraceScope))

	if a := r.Acquisition; a != nil {
		fmt.Fprintf(&b, "\n-- Acquisition -----------------------------------------------------\n")
		fmt.Fprintf(&b, "Method        : %s\n", a.Method)
		fmt.Fprintf(&b, "Source        : %s\n", a.Target)
		if a.Format != "" {
			fmt.Fprintf(&b, "Format        : %s\n", a.Format)
		}
		fmt.Fprintf(&b, "Segments      : %d captured, %d skipped\n", a.SegmentsCaptured, a.SegmentsSkipped)
		if a.Padded {
			fmt.Fprintf(&b, "Layout        : padded (file offset == physical address)\n")
		}
		if p := a.Process; p != nil {
			fmt.Fprintf(&b, "\nTarget process:\n")
			fmt.Fprintf(&b, "  PID / PPID  : %d / %d\n", p.PID, p.PPID)
			fmt.Fprintf(&b, "  Command     : %s\n", p.Comm)
			fmt.Fprintf(&b, "  Executable  : %s\n", orDash(p.Exe))
			fmt.Fprintf(&b, "  Cmdline     : %s\n", orDash(p.Cmdline))
			fmt.Fprintf(&b, "  UID / State : %s / %s\n", orDash(p.UID), orDash(p.State))
		}
	}

	art := r.Artifact
	fmt.Fprintf(&b, "\n-- Evidence --------------------------------------------------------\n")
	fmt.Fprintf(&b, "Dump file     : %s\n", art.Path)
	fmt.Fprintf(&b, "Raw size      : %s (%d bytes)\n", humanBytes(art.RawBytes), art.RawBytes)
	if art.Compressed {
		fmt.Fprintf(&b, "Stored size   : %s (%d bytes, %s)\n",
			humanBytes(art.StoredBytes), art.StoredBytes, art.CompressRatio)
	}
	fmt.Fprintf(&b, "Zero bytes    : %.1f%% (%s)\n", art.ZeroPercent, humanBytes(art.ZeroBytes))
	if art.FillByte != 0 && art.FillPercent > 10 {
		fmt.Fprintf(&b, "Fill pattern  : 0x%02x in %.1f%% of sampled bytes (free-page poison)\n",
			art.FillByte, art.FillPercent)
	}
	fmt.Fprintf(&b, "SHA-256 (raw) : %s\n", art.SHA256Raw)
	if art.Compressed {
		fmt.Fprintf(&b, "SHA-256 (gz)  : %s\n", art.SHA256Stored)
	}

	if len(r.Artifacts) > 0 {
		fmt.Fprintf(&b, "\nManifest:\n")
		for _, a := range r.Artifacts {
			fmt.Fprintf(&b, "  %-12s %s\n", a.Kind, a.Path)
			fmt.Fprintf(&b, "  %-12s %s  (%s)\n", "", a.SHA256, humanBytes(a.Bytes))
		}
	}

	if u := r.Upload; u != nil && u.Attempted {
		fmt.Fprintf(&b, "\n-- Upload ----------------------------------------------------------\n")
		fmt.Fprintf(&b, "Destination   : %s\n", u.URL)
		fmt.Fprintf(&b, "Method        : %s\n", u.Method)
		if u.Attempts > 1 {
			fmt.Fprintf(&b, "Attempts      : %d\n", u.Attempts)
		}
		if u.ResumeOffset > 0 {
			fmt.Fprintf(&b, "Resumed at    : %s\n", humanBytes(u.ResumeOffset))
		}
		if u.Success {
			fmt.Fprintf(&b, "Result        : OK (HTTP %d, %s in %s)\n",
				u.StatusCode, humanBytes(u.BytesSent), u.Duration)
		} else {
			fmt.Fprintf(&b, "Result        : FAILED — %s\n", u.Error)
		}
	}

	warnings := append([]string{}, r.Warnings...)
	if r.Acquisition != nil {
		warnings = append(warnings, r.Acquisition.Warnings...)
	}
	if len(warnings) > 0 {
		fmt.Fprintf(&b, "\n-- Warnings --------------------------------------------------------\n")
		for _, w := range warnings {
			fmt.Fprintf(&b, "  ! %s\n", w)
		}
	}

	fmt.Fprintf(&b, "\n%s\nVerify with:  sha256sum -c %s.sha256\n%s\n", line, art.Path, line)
	return b.String()
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func humanDuration(secs int64) string {
	if secs <= 0 {
		return "-"
	}
	d := time.Duration(secs) * time.Second
	days := int64(d.Hours()) / 24
	if days > 0 {
		return fmt.Sprintf("%dd %dh %dm", days, int64(d.Hours())%24, int64(d.Minutes())%60)
	}
	return fmt.Sprintf("%dh %dm %ds", int64(d.Hours()), int64(d.Minutes())%60, secs%60)
}
