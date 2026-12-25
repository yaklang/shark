package pcaputil

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/yaklang/pcap"
)

// livePacketReader keeps reading across transient errors such as a brief link
// down, and reports an error once the device is gone or reads keep failing.
type livePacketReader struct {
	read  func() (gopacket.Packet, error)
	gone  func() bool
	retry time.Duration // pause after a failed read
	limit time.Duration // longest uninterrupted run of read errors
	poll  time.Duration // device check interval after a read error
}

type livePacket struct {
	packet gopacket.Packet
	err    error
	final  bool
}

func newLivePacketReader(source *gopacket.PacketSource, handler *PcapHandleWrapper) *livePacketReader {
	return &livePacketReader{
		read: func() (gopacket.Packet, error) {
			packet, err := source.NextPacket()
			return packet, handler.describeReadError(err)
		},
		gone:  handler.deviceGone,
		retry: 5 * time.Millisecond,
		limit: 10 * time.Second,
		poll:  time.Second,
	}
}

func (r *livePacketReader) run(ctx context.Context, handle func(gopacket.Packet)) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// A native read can block, so it must not hold up cancellation.
	packets := make(chan livePacket, 1000)
	go r.produce(ctx, packets)

	// libpcap may report a removed device only once, as a link down, and then
	// stay silent. Watch the device itself after the first read error.
	var lastErr error
	var poll <-chan time.Time
	for {
		select {
		case <-ctx.Done():
			return nil
		case p := <-packets:
			if p.final {
				return p.err
			}
			if p.err == nil {
				handle(p.packet)
				continue
			}
			lastErr = p.err
			if poll == nil {
				ticker := time.NewTicker(r.poll)
				defer ticker.Stop()
				poll = ticker.C
			}
		case <-poll:
			if len(packets) == 0 && r.gone() {
				return fmt.Errorf("capture device is gone: %w", lastErr)
			}
		}
	}
}

func (r *livePacketReader) produce(ctx context.Context, packets chan<- livePacket) {
	send := func(p livePacket) {
		select {
		case packets <- p:
		case <-ctx.Done():
		}
	}
	var failure error // first error of the current run
	var since, last time.Time
	for ctx.Err() == nil {
		packet, err := r.read()
		if err == nil {
			failure = nil
			send(livePacket{packet: packet})
			continue
		}
		if errors.Is(err, io.EOF) {
			send(livePacket{err: failure, final: true})
			return
		}
		if errors.Is(err, pcap.NextErrorTimeoutExpired) {
			failure = nil
			continue
		}
		now := time.Now()
		// A read that blocked before failing was an idle, working device.
		if failure == nil || now.Sub(last) > r.poll {
			failure, since = err, now
			send(livePacket{err: err})
		}
		last = now
		if now.Sub(since) >= r.limit {
			send(livePacket{err: err, final: true})
			return
		}
		time.Sleep(r.retry)
	}
}

// describeReadError adds the libpcap detail that the read status leaves out.
func (w *PcapHandleWrapper) describeReadError(err error) error {
	if !errors.Is(err, pcap.NextErrorReadError) {
		return err
	}
	w.mutex.RLock() // the native error buffer is freed by close
	defer w.mutex.RUnlock()
	if w.isClose {
		return err
	}
	return fmt.Errorf("read device %s: %w: %v", w.device, err, w.Error())
}

// deviceGone matches by index: a renamed device still captures, while a
// recreated device with the same name does not.
func (w *PcapHandleWrapper) deviceGone() bool {
	if w.ifIndex == 0 {
		return false
	}
	interfaces, err := net.Interfaces()
	if err != nil {
		return false
	}
	for _, i := range interfaces {
		if i.Index == w.ifIndex {
			return false
		}
	}
	return true
}
