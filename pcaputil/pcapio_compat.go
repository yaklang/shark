package pcaputil

import (
	"bufio"
	"io"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
	"github.com/yaklang/shark/pcapio"
)

// Public type aliases keep the historical pcaputil surface 100% compatible.
type (
	CaptureDomain      = pcapio.CaptureDomain
	PacketReference    = pcapio.PacketReference
	ByteSource         = pcapio.ByteSource
	PcapReaderOptions  = pcapio.PcapReaderOptions
	PcapOriginalLength = pcapio.PcapOriginalLength
	ClassicPcapReader  = pcapio.ClassicPcapReader
	CaptureReader      = pcapio.CaptureReader
	CaptureEvidence    = pcapio.CaptureEvidence
	captureEvidence    = pcapio.CaptureEvidence
	classicPcapReader  = pcapio.ClassicPcapReader
)

// Reader constructors forward to the pure-Go pcapio layer.
func NewBoundedPcapReader(input io.Reader) (*ClassicPcapReader, error) {
	return pcapio.NewBoundedPcapReader(input)
}

func NewBoundedPcapReaderWithOptions(input io.Reader, opts PcapReaderOptions) (*ClassicPcapReader, error) {
	return pcapio.NewBoundedPcapReaderWithOptions(input, opts)
}

func NewBoundedNgReader(input io.Reader, options pcapgo.NgReaderOptions) (*pcapgo.NgReader, error) {
	return pcapio.NewBoundedNgReader(input, options)
}

func NewCaptureReader(input io.Reader) (*CaptureReader, error) {
	return pcapio.NewCaptureReader(input)
}

func NewCaptureReaderWithOptions(input io.Reader, opts PcapReaderOptions) (*CaptureReader, error) {
	return pcapio.NewCaptureReaderWithOptions(input, opts)
}

// Evidence compatibility wrappers.
func evidenceFrom(ci gopacket.CaptureInfo) captureEvidence { return pcapio.EvidenceFrom(ci) }

func withEvidence(ci gopacket.CaptureInfo, e captureEvidence) gopacket.CaptureInfo {
	return pcapio.WithEvidence(ci, e)
}

func CapturePacketReference(ci gopacket.CaptureInfo) PacketReference {
	return pcapio.CapturePacketReference(ci)
}

// captureWriter adapts pcapio.Writer to pcaputil's internal writer contract.
type captureWriter struct {
	output io.Writer
	inner  *pcapio.Writer
}

func (r *captureWriter) writerHandle() *pcapio.Writer {
	if r.inner == nil {
		r.inner = pcapio.NewWriter(r.output)
	}
	return r.inner
}

func (r *captureWriter) init(link layers.LinkType) error {
	return r.writerHandle().Init(link)
}

func (r *captureWriter) write(raw []byte, ci gopacket.CaptureInfo, link layers.LinkType) error {
	return r.writerHandle().Write(raw, ci, link)
}

func (r *captureWriter) initialized() bool { return r.inner != nil }

const maxCaptureBlock = 16 << 20

func flushCaptureOutput(buffer *bufio.Writer, file io.Closer) error {
	return pcapio.FlushCaptureOutput(buffer, file)
}

func newBoundedNgInput(input io.Reader, ignoreSecrets ...bool) *pcapio.BoundedNgInput {
	ignore := len(ignoreSecrets) > 0 && ignoreSecrets[0]
	return pcapio.NewBoundedNgInput(input, ignore)
}
