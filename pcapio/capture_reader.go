package pcapio

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
)

// CaptureReader is the common bounded pcap/pcapng input. LinkType refers to
// the most recently returned record; mixed interfaces are never skipped.
// ReadPacketData returns owned bytes and preserves the section/interface domain.
type CaptureReader struct {
	first     []byte
	firstInfo gopacket.CaptureInfo
	pending   bool
	ng        *pcapgo.NgReader
	classic   *ClassicPcapReader
	section   uint32
	number    uint64
	link      layers.LinkType
}

func NewCaptureReader(input io.Reader) (*CaptureReader, error) {
	return NewCaptureReaderWithOptions(input, PcapReaderOptions{})
}

// NewCaptureReaderWithOptions applies explicit classic PCAP metadata policy.
// PCAPNG retains its existing strict block/record validation unchanged.
func NewCaptureReaderWithOptions(input io.Reader, opts PcapReaderOptions) (*CaptureReader, error) {
	b := bufio.NewReader(input)
	magic, err := b.Peek(4)
	if err != nil {
		return nil, err
	}
	r := &CaptureReader{}
	if binary.LittleEndian.Uint32(magic) == 0x0a0d0d0a {
		r.ng, err = newBoundedNgReader(b, pcapgo.NgReaderOptions{WantMixedLinkType: true, SectionEndCallback: func(_ []pcapgo.NgInterface, _ pcapgo.NgSectionInfo) { r.section++ }}, opts.IgnoreEmbeddedSecrets)
		if err == nil {
			r.first, r.firstInfo, err = r.ReadPacketData()
			if err == nil {
				r.pending = true
			} else if errors.Is(err, io.EOF) {
				err = nil
				if iface, e := r.ng.Interface(0); e == nil {
					r.link = iface.LinkType
				}
			}
		}
	} else {
		r.classic, err = NewBoundedPcapReaderWithOptions(b, opts)
		if err == nil {
			r.link = r.classic.link
		}
	}
	return r, err
}

func (r *CaptureReader) LinkType() layers.LinkType { return r.link }

// NG returns the underlying pcapng reader, or nil for classic pcap.
func (r *CaptureReader) NG() *pcapgo.NgReader { return r.ng }

// Section returns the current pcapng section counter.
func (r *CaptureReader) Section() uint32 { return r.section }

// Number returns the current record number.
func (r *CaptureReader) Number() uint64 { return r.number }

// ClassicReader returns the underlying classic PCAP reader, or nil for pcapng.
func (r *CaptureReader) ClassicReader() *ClassicPcapReader { return r.classic }
func (r *CaptureReader) Snaplen() uint32 {
	if r.classic != nil {
		return r.classic.Snaplen()
	}
	return maxCaptureBlock
}
func (r *CaptureReader) ReadPacketData() ([]byte, gopacket.CaptureInfo, error) {
	return r.readPacketData(true)
}

// ReadBorrowed returns bytes borrowed from the reader's buffer. The caller
// must copy any bytes that outlive the next read call.
func (r *CaptureReader) ReadBorrowed() ([]byte, gopacket.CaptureInfo, error) {
	return r.readPacketData(false)
}

func (r *CaptureReader) readPacketData(owned bool) ([]byte, gopacket.CaptureInfo, error) {
	if r.pending {
		b, ci := r.first, r.firstInfo
		r.first = nil
		r.pending = false
		return b, ci, nil
	}
	var b []byte
	var ci gopacket.CaptureInfo
	var err error
	if r.ng != nil {
		if owned {
			b, ci, err = r.ng.ReadPacketData()
		} else {
			b, ci, err = r.ng.ZeroCopyReadPacketData()
		}
		if err == nil {
			var iface pcapgo.NgInterface
			iface, err = r.ng.Interface(ci.InterfaceIndex)
			r.link = iface.LinkType
		}
	} else {
		if owned {
			b, ci, err = r.classic.ReadPacketData()
		} else {
			b, ci, err = r.classic.read()
		}
	}
	if err != nil {
		return nil, ci, err
	}
	r.number++
	if owned {
		ci = WithEvidence(ci, CaptureEvidence{Ref: PacketReference{Number: r.number, Domain: CaptureDomain{Section: r.section, Interface: ci.InterfaceIndex}}})
	}
	return b, ci, nil
}
