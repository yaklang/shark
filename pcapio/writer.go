package pcapio

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"sync"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
)

// Writer records a classic nanosecond PCAP stream with one link type before
// analysis. Writes are serialized and errors are sticky.
type Writer struct {
	mu     sync.Mutex
	output io.Writer
	writer *pcapgo.Writer
	link   layers.LinkType
	err    error
}

// NewWriter returns a Writer writing to output.
func NewWriter(output io.Writer) *Writer {
	return &Writer{output: output}
}

func (r *Writer) initLocked(link layers.LinkType) error {
	if r.err != nil {
		return r.err
	}
	if r.writer == nil {
		r.writer, r.link = pcapgo.NewWriterNanos(r.output), link
		r.err = r.writer.WriteFileHeader(16<<20, link)
	} else if link != r.link {
		r.err = fmt.Errorf("capture writer: link type changed from %v to %v; record interfaces separately", r.link, link)
	}
	return r.err
}

// Init prepares the file header for link.
func (r *Writer) Init(link layers.LinkType) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.initLocked(link)
}

// Write records one packet with its capture metadata.
func (r *Writer) Write(raw []byte, ci gopacket.CaptureInfo, link layers.LinkType) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.initLocked(link); err != nil {
		return err
	}
	r.err = r.writer.WritePacket(ci, raw)
	return r.err
}

// Err reports the sticky writer error.
func (r *Writer) Err() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.err
}

// FlushCaptureOutput flushes the buffer and always closes file, joining errors.
func FlushCaptureOutput(buffer *bufio.Writer, file io.Closer) error {
	return errors.Join(buffer.Flush(), file.Close())
}

// CaptureWriter is an alias for Writer.
type CaptureWriter = Writer

// NewCaptureWriter returns a classic PCAP writer.
func NewCaptureWriter(output io.Writer) *Writer { return NewWriter(output) }
