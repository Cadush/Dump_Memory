package main

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
)

const copyBufSize = 4 << 20 // 4 MiB

var zeroBlock = make([]byte, copyBufSize)

// countingWriter tracks how many bytes passed through it.
type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

// fileWriter is the tail of the pipeline: it writes to disk, counts what it
// wrote, and periodically hands the page cache back.
//
// Releasing the cache lives here, at the point of the actual file write,
// rather than in Sink.Write. With the parallel compressor those two run on
// different goroutines, and keeping every access to the file and its counter
// on the single goroutine that performs the writes makes the whole thing
// race-free by construction instead of by locking.
type fileWriter struct {
	f           *os.File
	written     int64
	lastDropped int64
	cacheErr    error
}

func (c *fileWriter) Write(p []byte) (int, error) {
	n, err := c.f.Write(p)
	c.written += int64(n)
	if err == nil && c.written-c.lastDropped >= dropInterval {
		c.release()
	}
	return n, err
}

// release flushes what has been written and drops it from the page cache.
//
// Without this the dump climbs through the page cache as it is written, and
// the kernel reclaims memory to make room — evicting pages of the very image
// being acquired. The cost is one fsync per dropInterval; the benefit is that
// acquiring 12 GB no longer perturbs 12 GB of the evidence.
func (c *fileWriter) release() {
	if c.cacheErr != nil {
		return // unsupported here; reported once
	}
	if err := c.f.Sync(); err != nil {
		c.cacheErr = err
		return
	}
	if err := fadviseDontNeed(c.f, 0, c.written); err != nil {
		c.cacheErr = err
		return
	}
	c.lastDropped = c.written
}

// SinkResult is the chain-of-custody record for one acquired artifact.
type SinkResult struct {
	Path          string  `json:"path"`
	Compressed    bool    `json:"compressed"`
	RawBytes      int64   `json:"raw_bytes"`
	StoredBytes   int64   `json:"stored_bytes"`
	ZeroBytes     int64   `json:"zero_bytes"`
	ZeroPercent   float64 `json:"zero_percent"`
	FillByte      int     `json:"fill_byte"`
	FillPercent   float64 `json:"fill_percent"`
	SHA256Raw     string  `json:"sha256_raw"`
	SHA256Stored  string  `json:"sha256_stored"`
	CompressRatio string  `json:"compression_ratio,omitempty"`
	CacheError    string  `json:"page_cache_error,omitempty"`
}

// compressor is either the stdlib gzip.Writer or the parallel one; both emit a
// stream that any gzip reader accepts.
type compressor interface {
	io.Writer
	Close() error
}

// Sink is the single-pass acquisition pipeline:
//
//	memory -> sha256(raw) -> [gzip] -> sha256(stored) -> disk
//
// Both digests are computed while the dump streams past, so a multi-gigabyte
// image is never read a second time just to hash it. SHA256Raw is the
// evidentiary hash of the memory image itself and stays constant whether or
// not compression is enabled; SHA256Stored covers the file actually on disk,
// which is what a `sha256sum -c` on the .gz will report.
type Sink struct {
	path       string
	file       *os.File
	gz         compressor
	rawHash    hash.Hash
	storedHash hash.Hash
	rawCount   *countingWriter
	out        *fileWriter
	zeroBytes  int64
	hist       [256]int64 // strided sample, for fill-pattern detection
	sampled    int64
	w          io.Writer
	closed     bool
}

// dropInterval is how much written data accumulates before the sink flushes it
// and releases the page cache. Small enough to keep the tool's footprint flat,
// large enough that the extra fsyncs stay in the noise.
const dropInterval = 64 << 20

// sampleStride is the sampling interval for the byte histogram. Free pages are
// filled with a uniform pattern in runs far longer than this, so a 1-in-64
// sample identifies the fill byte accurately at 1/64th of the cost.
const sampleStride = 64

// NewSink opens path and assembles the write pipeline. level is the gzip
// compression level and is ignored when compress is false. workers > 1 selects
// the parallel compressor; 1 keeps the single-threaded stdlib writer, which
// compresses marginally better.
func NewSink(path string, compress bool, level, workers int) (*Sink, error) {
	if compress {
		path += ".gz"
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, fmt.Errorf("create dump file: %w", err)
	}

	s := &Sink{
		path:       path,
		file:       f,
		rawHash:    sha256.New(),
		storedHash: sha256.New(),
	}

	// Built from the disk backwards to the caller. Everything from here down
	// to the file runs on whichever goroutine performs the write.
	s.out = &fileWriter{f: f}
	var w io.Writer = io.MultiWriter(s.out, s.storedHash)

	if compress {
		if workers > 1 {
			s.gz = newParallelGzip(w, level, workers, copyBufSize)
		} else {
			gz, err := gzip.NewWriterLevel(w, level)
			if err != nil {
				f.Close()
				os.Remove(path)
				return nil, fmt.Errorf("init gzip: %w", err)
			}
			s.gz = gz
		}
		w = s.gz
	}

	w = io.MultiWriter(w, s.rawHash)
	s.rawCount = &countingWriter{w: w}
	s.w = s.rawCount
	return s, nil
}

// Write feeds the pipeline while profiling the content as it streams past.
//
// A dump dominated by one byte value did not capture live data: all-zero means
// unallocated or blocked memory, and a uniform non-zero fill is free-page
// poisoning. Either way the analyst should learn it from the report rather than
// from a suspiciously high compression ratio. bytes.Count is SIMD-accelerated
// and the histogram is strided, so both ride along under the I/O cost.
func (s *Sink) Write(p []byte) (int, error) {
	n, err := s.w.Write(p)
	if n > 0 {
		s.zeroBytes += int64(bytes.Count(p[:n], []byte{0}))
		for i := 0; i < n; i += sampleStride {
			s.hist[p[i]]++
			s.sampled++
		}
	}
	return n, err
}

// Offset is the current position in the *uncompressed* image. Segment index
// entries reference this, so the index stays valid after decompression.
func (s *Sink) Offset() int64 { return s.rawCount.n }

// WriteZeros pads n bytes, used to keep physical dumps address-aligned across
// MMIO holes. Padding costs almost nothing on disk once gzip is in the path.
func (s *Sink) WriteZeros(n int64) error {
	for n > 0 {
		chunk := int64(len(zeroBlock))
		if n < chunk {
			chunk = n
		}
		if _, err := s.Write(zeroBlock[:chunk]); err != nil {
			return err
		}
		n -= chunk
	}
	return nil
}

// Close flushes the pipeline and returns the custody record. Safe to call
// twice; the second call returns the same result.
func (s *Sink) Close() (SinkResult, error) {
	if !s.closed {
		s.closed = true
		if s.gz != nil {
			if err := s.gz.Close(); err != nil {
				s.file.Close()
				return SinkResult{}, fmt.Errorf("flush gzip: %w", err)
			}
		}
		if err := s.file.Sync(); err != nil {
			s.file.Close()
			return SinkResult{}, fmt.Errorf("sync dump: %w", err)
		}
		// Release the whole image from the page cache before closing, so the
		// verification pass that follows cannot be served from it.
		if err := fadviseDontNeed(s.file, 0, s.out.written); err != nil && s.out.cacheErr == nil {
			s.out.cacheErr = err
		}
		if err := s.file.Close(); err != nil {
			return SinkResult{}, fmt.Errorf("close dump: %w", err)
		}
	}

	res := SinkResult{
		Path:         s.path,
		Compressed:   s.gz != nil,
		RawBytes:     s.rawCount.n,
		StoredBytes:  s.out.written,
		ZeroBytes:    s.zeroBytes,
		SHA256Raw:    hex.EncodeToString(s.rawHash.Sum(nil)),
		SHA256Stored: hex.EncodeToString(s.storedHash.Sum(nil)),
	}
	if res.RawBytes > 0 {
		res.ZeroPercent = float64(s.zeroBytes) * 100 / float64(res.RawBytes)
	}
	if s.out.cacheErr != nil {
		res.CacheError = s.out.cacheErr.Error()
	}
	if s.sampled > 0 {
		top := 0
		for v, c := range s.hist {
			if c > s.hist[top] {
				top = v
			}
		}
		res.FillByte = top
		res.FillPercent = float64(s.hist[top]) * 100 / float64(s.sampled)
	}
	if res.Compressed && res.StoredBytes > 0 {
		res.CompressRatio = fmt.Sprintf("%.2fx", float64(res.RawBytes)/float64(res.StoredBytes))
	}
	return res, nil
}

// Abort discards a partially written dump. Used when acquisition captured
// nothing at all, so a zero-byte artifact is not left behind as evidence.
func (s *Sink) Abort() {
	if !s.closed {
		s.closed = true
		if s.gz != nil {
			s.gz.Close()
		}
		s.file.Close()
	}
	os.Remove(s.path)
}

// hashFile computes SHA-256 over an existing file in one pass.
//
// The page cache is dropped first. A file hashed right after being written
// would otherwise be read straight back out of cache, so a verification pass
// would compare the kernel's copy against itself and confirm nothing about
// what actually reached the disk. cacheDropped reports whether that
// guarantee holds, so a caller can qualify its claim instead of overstating it.
func hashFile(path string) (digest string, size int64, cacheDropped bool, err error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, false, err
	}
	defer f.Close()

	cacheDropped = fadviseDontNeed(f, 0, 0) == nil

	h := sha256.New()
	size, err = io.CopyBuffer(h, f, make([]byte, copyBufSize))
	if err != nil {
		return "", 0, cacheDropped, err
	}
	return hex.EncodeToString(h.Sum(nil)), size, cacheDropped, nil
}

// writeSidecarHash emits a `sha256sum -c` compatible file next to the artifact.
// The digest is followed by two spaces and the bare filename, so the check runs
// from the evidence directory regardless of where it was written.
func writeSidecarHash(artifact, digest string) error {
	line := fmt.Sprintf("%s  %s\n", digest, filepath.Base(artifact))
	return os.WriteFile(artifact+".sha256", []byte(line), 0o644)
}
