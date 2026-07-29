package main

import (
	"context"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// headerList collects repeatable -upload-header flags.
type headerList []string

func (h *headerList) String() string { return strings.Join(*h, ", ") }
func (h *headerList) Set(v string) error {
	if !strings.Contains(v, ":") {
		return fmt.Errorf("header must be in 'Key: Value' form, got %q", v)
	}
	*h = append(*h, v)
	return nil
}

// progressReader logs transfer progress without buffering the body, so a
// multi-gigabyte dump streams instead of being loaded into memory.
type progressReader struct {
	r        io.Reader
	total    int64
	sent     int64
	lastLog  time.Time
	interval time.Duration
}

func (p *progressReader) Read(b []byte) (int, error) {
	n, err := p.r.Read(b)
	p.sent += int64(n)
	if time.Since(p.lastLog) > p.interval {
		p.lastLog = time.Now()
		pct := ""
		if p.total > 0 {
			pct = fmt.Sprintf(" (%.1f%%)", float64(p.sent)*100/float64(p.total))
		}
		logger.Printf("Upload progress: %s/%s%s", humanBytes(p.sent), humanBytes(p.total), pct)
	}
	return n, err
}

// uploadArtifact transfers the dump to the evidence server, retrying with
// exponential backoff.
//
// A multi-gigabyte transfer over a field connection will be interrupted; the
// question is only whether the tool gives up. Between attempts it probes the
// destination, and if the server reports partial content already stored, the
// next attempt resumes from that offset instead of resending everything.
func uploadArtifact(ctx context.Context, cfg *Config, artifact string, meta *Metadata) *Upload {
	up := &Upload{Attempted: true, URL: redactURL(cfg.UploadURL), Method: strings.ToUpper(cfg.UploadMethod)}
	start := time.Now()

	st, err := os.Stat(artifact)
	if err != nil {
		up.Error = fmt.Sprintf("stat artifact: %v", err)
		return up
	}
	size := st.Size()

	backoff := time.Duration(cfg.UploadBackoff) * time.Second
	for attempt := 1; attempt <= cfg.UploadRetries; attempt++ {
		if attempt > 1 {
			// Ask what the server already has before resending it.
			var offset int64
			if cfg.UploadResume && up.Method == "PUT" {
				if n, ok := remoteSize(ctx, cfg); ok && n > 0 && n < size {
					offset = n
					logger.Printf("Server holds %s of %s; resuming", humanBytes(n), humanBytes(size))
				} else if ok && n == size {
					logger.Printf("Server already holds all %s; upload complete", humanBytes(size))
					up.Success, up.StatusCode, up.BytesSent = true, 200, size
					up.Attempts, up.Duration = attempt-1, time.Since(start).Round(time.Millisecond).String()
					return up
				}
			}
			logger.Printf("Upload attempt %d/%d in %s", attempt, cfg.UploadRetries, backoff)
			select {
			case <-ctx.Done():
				up.Error = "cancelled"
				up.Attempts = attempt - 1
				return up
			case <-time.After(backoff):
			}
			backoff *= 2
			up.ResumeOffset = offset
		}

		up.Attempts = attempt
		sent, code, uerr := uploadOnce(ctx, cfg, artifact, meta, size, up.ResumeOffset)
		up.StatusCode, up.BytesSent = code, sent
		if uerr == nil {
			up.Success = true
			up.Error = ""
			up.Duration = time.Since(start).Round(time.Millisecond).String()
			logger.Printf("Upload OK: HTTP %d, %s in %s (attempt %d)", code, humanBytes(sent), up.Duration, attempt)
			return up
		}

		up.Error = uerr.Error()
		logger.Printf("Upload attempt %d failed: %v", attempt, uerr)
		// 4xx other than 408/429 means the request itself is wrong; retrying
		// an unauthorised or malformed upload just wastes the window.
		if code >= 400 && code < 500 && code != 408 && code != 429 {
			logger.Printf("HTTP %d is not retryable; giving up", code)
			break
		}
	}

	up.Duration = time.Since(start).Round(time.Millisecond).String()
	return up
}

// remoteSize probes how many bytes the destination already holds.
func remoteSize(ctx context.Context, cfg *Config) (int64, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, cfg.UploadURL, nil)
	if err != nil {
		return 0, false
	}
	applyHeaders(req, cfg, nil)
	client := &http.Client{Timeout: 60 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return 0, false
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return 0, false
	}
	return resp.ContentLength, resp.ContentLength >= 0
}

func applyHeaders(req *http.Request, cfg *Config, meta *Metadata) {
	req.Header.Set("User-Agent", toolName+"/"+version)
	if cfg.uploadDigest != "" {
		// Digest travels with the payload so the receiver can verify it.
		req.Header.Set("X-Content-SHA256", cfg.uploadDigest)
	}
	if meta != nil && meta.CaseID != "" {
		req.Header.Set("X-Case-ID", meta.CaseID)
	}
	for _, h := range cfg.UploadHeaders {
		k, v, _ := strings.Cut(h, ":")
		req.Header.Set(strings.TrimSpace(k), strings.TrimSpace(v))
	}
}

// uploadOnce performs a single transfer attempt, starting at offset.
//
// PUT sends the raw bytes, which is what S3/GCS/Azure presigned URLs expect.
// POST sends multipart/form-data with the case metadata as sibling fields.
func uploadOnce(ctx context.Context, cfg *Config, artifact string, meta *Metadata, size, offset int64) (int64, int, error) {
	method := strings.ToUpper(cfg.UploadMethod)

	f, err := os.Open(artifact)
	if err != nil {
		return 0, 0, fmt.Errorf("open artifact: %w", err)
	}
	defer f.Close()

	if offset > 0 {
		if _, err := f.Seek(offset, io.SeekStart); err != nil {
			return 0, 0, fmt.Errorf("seek to resume offset: %w", err)
		}
	}
	remaining := size - offset

	body := &progressReader{r: f, total: remaining, lastLog: time.Now(), interval: 10 * time.Second}
	var (
		req         *http.Request
		contentType           = "application/octet-stream"
		reqBody     io.Reader = body
		length                = remaining
	)

	if method == "POST" {
		// Stream the multipart envelope through a pipe rather than building it
		// in memory; Content-Length is unknown, so it goes out chunked.
		pr, pw := io.Pipe()
		mw := multipart.NewWriter(pw)
		contentType = mw.FormDataContentType()
		length = -1

		go func() {
			var werr error
			defer func() { pw.CloseWithError(werr) }()

			fields := map[string]string{
				"case_id":  meta.CaseID,
				"operator": meta.Operator,
				"hostname": meta.Hostname,
				"tool":     meta.Tool + " " + meta.ToolVersion,
				"acquired": meta.StartedUTC,
			}
			for k, v := range fields {
				if v == "" {
					continue
				}
				if werr = mw.WriteField(k, v); werr != nil {
					return
				}
			}
			var part io.Writer
			if part, werr = mw.CreateFormFile(cfg.UploadField, filepath.Base(artifact)); werr != nil {
				return
			}
			if _, werr = io.CopyBuffer(part, body, make([]byte, copyBufSize)); werr != nil {
				return
			}
			werr = mw.Close()
		}()
		reqBody = pr
	}

	req, err = http.NewRequestWithContext(ctx, method, cfg.UploadURL, reqBody)
	if err != nil {
		return 0, 0, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Content-Type", contentType)
	applyHeaders(req, cfg, meta)
	if length >= 0 {
		req.ContentLength = length
	}
	if offset > 0 {
		// Tell the server where this chunk belongs in the whole object.
		req.Header.Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", offset, size-1, size))
	}

	logger.Printf("Uploading %s (%s) via %s", filepath.Base(artifact), humanBytes(remaining), method)
	client := &http.Client{Timeout: time.Duration(cfg.UploadTimeout) * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return body.sent, 0, err
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return offset + body.sent, resp.StatusCode, nil
	}
	return body.sent, resp.StatusCode,
		fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
}

// redactURL strips query parameters so presigned-URL credentials never reach
// the log file or the report.
func redactURL(raw string) string {
	if i := strings.IndexByte(raw, '?'); i >= 0 {
		return raw[:i] + "?<redacted>"
	}
	return raw
}
