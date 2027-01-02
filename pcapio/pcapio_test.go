package pcapio

import (
	"bytes"
	"io"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
)

func testEthernetPacket(t *testing.T, payload []byte) []byte {
	t.Helper()
	eth := &layers.Ethernet{
		SrcMAC:       []byte{0, 1, 2, 3, 4, 5},
		DstMAC:       []byte{6, 7, 8, 9, 10, 11},
		EthernetType: layers.EthernetTypeDot1Q,
	}
	vlan := &layers.Dot1Q{VLANIdentifier: 42, Type: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: []byte{192, 0, 2, 1}, DstIP: []byte{198, 51, 100, 2}}
	udp := &layers.UDP{SrcPort: 5000, DstPort: 53}
	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, vlan, ip, udp, gopacket.Payload(payload)); err != nil {
		t.Fatal(err)
	}
	return append([]byte(nil), buf.Bytes()...)
}

func TestEvidenceAncillaryRoundTripAndDomain(t *testing.T) {
	raw := testEthernetPacket(t, []byte("hello"))
	ci := gopacket.CaptureInfo{Timestamp: time.Unix(100, 123), CaptureLength: len(raw), Length: len(raw), InterfaceIndex: 3}
	e := EvidenceFrom(ci)
	if e.Ref.Domain.Interface != 3 {
		t.Fatalf("default domain = %+v", e.Ref.Domain)
	}
	e.Ref.Number = 9
	e.TCPMissingTail = 4
	e.Refs = []PacketReference{{Number: 9, Domain: CaptureDomain{Section: 1, Interface: 3}}}
	ci = WithEvidence(ci, e)
	got := EvidenceFrom(ci)
	if got.Ref.Number != 9 || got.TCPMissingTail != 4 || len(got.Refs) != 1 {
		t.Fatalf("roundtrip = %+v", got)
	}
	if CapturePacketReference(ci).Number != 9 {
		t.Fatalf("reference mismatch")
	}
	domain := PacketDomain(raw, ci, layers.LinkTypeEthernet)
	if domain.Interface != 3 || domain.Encapsulation != "/vlan:42" {
		t.Fatalf("domain = %+v", domain)
	}
	pkt := gopacket.NewPacket(raw, layers.LinkTypeEthernet, gopacket.Default)
	pkt.Metadata().CaptureInfo = ci
	refs := CapturePacketReferences(pkt)
	if len(refs) != 1 || refs[0].Number != 9 {
		t.Fatalf("refs = %+v", refs)
	}
	ref := CapturePacketReference(ci)
	ci2 := WithEvidence(gopacket.CaptureInfo{}, CaptureEvidence{Ref: ref, Refs: []PacketReference{ref}})
	_ = ci2
}

func TestCaptureReaderClassicAndPcapngWriterRoundTrip(t *testing.T) {
	for _, ng := range []bool{false, true} {
		var data bytes.Buffer
		var writePacket func(gopacket.CaptureInfo, []byte) error
		if ng {
			w, err := pcapgo.NewNgWriter(&data, layers.LinkTypeEthernet)
			if err != nil {
				t.Fatal(err)
			}
			writePacket = func(ci gopacket.CaptureInfo, raw []byte) error {
				ci.InterfaceIndex = 0
				return w.WritePacket(ci, raw)
			}
			// Flush after writing packets through a custom writer path below.
			raw1 := testEthernetPacket(t, []byte("one"))
			raw2 := testEthernetPacket(t, []byte("two"))
			ci := gopacket.CaptureInfo{Timestamp: time.Unix(10, 20), CaptureLength: len(raw1), Length: len(raw1)}
			if err := writePacket(ci, raw1); err != nil {
				t.Fatal(err)
			}
			ci.Timestamp = time.Unix(10, 30)
			ci.CaptureLength, ci.Length = len(raw2), len(raw2)
			if err := writePacket(ci, raw2); err != nil {
				t.Fatal(err)
			}
			if err := w.Flush(); err != nil {
				t.Fatal(err)
			}
		} else {
			var out bytes.Buffer
			w := NewWriter(&out)
			raw1 := testEthernetPacket(t, []byte("one"))
			raw2 := testEthernetPacket(t, []byte("two"))
			ci := gopacket.CaptureInfo{Timestamp: time.Unix(10, 20), CaptureLength: len(raw1), Length: len(raw1)}
			if err := w.Write(raw1, ci, layers.LinkTypeEthernet); err != nil {
				t.Fatal(err)
			}
			ci.Timestamp = time.Unix(10, 30)
			ci.CaptureLength, ci.Length = len(raw2), len(raw2)
			if err := w.Write(raw2, ci, layers.LinkTypeEthernet); err != nil {
				t.Fatal(err)
			}
			r, err := NewBoundedPcapReader(bytes.NewReader(out.Bytes()))
			if err != nil {
				t.Fatal(err)
			}
			if r.LinkType() != layers.LinkTypeEthernet || r.Scale() != 1 || r.Snaplen() == 0 {
				t.Fatalf("reader metadata link=%v scale=%d snaplen=%d", r.LinkType(), r.Scale(), r.Snaplen())
			}
			read, ci, err := r.ReadPacketData()
			if err != nil || len(read) != len(raw1) || ci.CaptureLength != len(raw1) {
				t.Fatalf("first read err=%v len=%d", err, len(read))
			}
			if _, _, err := r.ReadPacketData(); err != nil {
				t.Fatal(err)
			}
			if _, _, err := r.ReadPacketData(); err != io.EOF {
				t.Fatalf("want EOF got %v", err)
			}
			data.Write(out.Bytes())
		}
		cr, err := NewCaptureReader(bytes.NewReader(data.Bytes()))
		if err != nil {
			t.Fatal(err)
		}
		if cr.LinkType() != layers.LinkTypeEthernet {
			t.Fatalf("ng=%v link=%v", ng, cr.LinkType())
		}
		first, ci, err := cr.ReadPacketData()
		if err != nil || len(first) == 0 || ci.CaptureLength != len(first) {
			t.Fatalf("ng=%v read err=%v len=%d", ng, err, len(first))
		}
		if CapturePacketReference(ci).Number != 1 {
			t.Fatalf("ng=%v number=%d", ng, CapturePacketReference(ci).Number)
		}
		borrowed, _, err := cr.ReadBorrowed()
		if err != nil || len(borrowed) != len(testEthernetPacket(t, []byte("two"))) {
			t.Fatalf("ng=%v borrowed err=%v len=%d", ng, err, len(borrowed))
		}
		if _, _, err := cr.ReadPacketData(); err != io.EOF {
			t.Fatalf("ng=%v want EOF got %v", ng, err)
		}
	}
}

func TestBoundedNgInputRejectsOversizedBlockBeforeAllocation(t *testing.T) {
	var b bytes.Buffer
	le := func(v uint32) {
		b.Write([]byte{byte(v), byte(v >> 8), byte(v >> 16), byte(v >> 24)})
	}
	le(0x0a0d0d0a)
	le(28)
	le(0x1a2b3c4d)
	b.Write([]byte{1, 0, 0, 0})
	le(0xffffffff)
	le(0xffffffff)
	le(28)
	le(6)
	le(32)
	le(0)
	le(0)
	le(0)
	le(1 << 25)
	le(1 << 25)
	le(32)
	guard := NewBoundedNgInput(&b, false)
	if _, err := io.ReadAll(guard); err == nil {
		t.Fatal("expected bounded guard error")
	}
	if guard.BlockCapacity() > 64 {
		t.Fatalf("invalid caplen grew buffer to %d", guard.BlockCapacity())
	}
}
