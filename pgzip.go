package main

import (
	"bytes"
	"compress/gzip"
	"io"
	"sync"
)

// parallelGzip compresses across several goroutines and still emits a single
// valid gzip stream.
//
// It works by cutting the input into fixed blocks and compressing each into a
// complete, independent gzip *member*. The gzip format defines a file as a
// sequence of members, so concatenating them yields a stream that gunzip, zcat
// and Go's own gzip.Reader decompress transparently as one file.
//
// Why it matters here: single-threaded DEFLATE tops out around 50 MB/s, which
// makes compression — not the disk, not /proc — the bottleneck for a 12 GB
// acquisition. Memory changes while it is being read, so a slow acquisition is
// a less accurate one.
//
// The cost is a slightly worse ratio, since each member restarts with an empty
// dictionary. At a 4 MiB block size that penalty is well under one percent.
type parallelGzip struct {
	w         io.Writer
	level     int
	blockSize int

	work    chan *gzBlock
	ordered chan *gzBlock
	pending []byte

	wg         sync.WaitGroup
	writerDone chan struct{}

	mu  sync.Mutex
	err error
}

type gzBlock struct {
	in   []byte
	out  bytes.Buffer
	done chan struct{}
	err  error
}

// newParallelGzip starts workers goroutines feeding an ordered writer.
func newParallelGzip(w io.Writer, level, workers, blockSize int) *parallelGzip {
	if workers < 1 {
		workers = 1
	}
	p := &parallelGzip{
		w:          w,
		level:      level,
		blockSize:  blockSize,
		work:       make(chan *gzBlock, workers),
		ordered:    make(chan *gzBlock, workers*2),
		writerDone: make(chan struct{}),
	}

	for i := 0; i < workers; i++ {
		p.wg.Add(1)
		go func() {
			defer p.wg.Done()
			for b := range p.work {
				zw, err := gzip.NewWriterLevel(&b.out, p.level)
				if err == nil {
					if _, err = zw.Write(b.in); err == nil {
						err = zw.Close()
					}
				}
				b.err = err
				close(b.done)
			}
		}()
	}

	// Blocks are emitted strictly in submission order, so the output stream
	// matches the input regardless of which worker finishes first.
	go func() {
		defer close(p.writerDone)
		for b := range p.ordered {
			<-b.done
			if b.err != nil {
				p.setErr(b.err)
				continue
			}
			if _, err := p.w.Write(b.out.Bytes()); err != nil {
				p.setErr(err)
			}
		}
	}()

	return p
}

func (p *parallelGzip) setErr(err error) {
	p.mu.Lock()
	if p.err == nil {
		p.err = err
	}
	p.mu.Unlock()
}

func (p *parallelGzip) Err() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.err
}

func (p *parallelGzip) Write(data []byte) (int, error) {
	if err := p.Err(); err != nil {
		return 0, err
	}
	p.pending = append(p.pending, data...)
	for len(p.pending) >= p.blockSize {
		block := p.pending[:p.blockSize:p.blockSize]
		p.pending = append([]byte(nil), p.pending[p.blockSize:]...)
		p.dispatch(block)
	}
	return len(data), nil
}

func (p *parallelGzip) dispatch(block []byte) {
	b := &gzBlock{in: block, done: make(chan struct{})}
	// ordered first, then work: every block queued for output is guaranteed to
	// have been queued for compression, so the writer can never wait on a
	// block no worker will pick up.
	p.ordered <- b
	p.work <- b
}

// Close flushes the tail block and shuts the pipeline down in an order that
// lets every queued block drain: stop accepting work, let compressors finish,
// then let the writer emit what they produced.
func (p *parallelGzip) Close() error {
	// Always emit a final member, even for empty input, so the result is a
	// valid gzip file rather than a zero-byte one.
	p.dispatch(p.pending)
	p.pending = nil

	close(p.work)
	p.wg.Wait()
	close(p.ordered)
	<-p.writerDone
	return p.Err()
}
