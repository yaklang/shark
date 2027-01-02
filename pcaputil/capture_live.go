package pcaputil

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/gopacket/gopacket"
)

// liveErrorPolicy decides how long a live capture rides out read errors. Both
// live readers use it: livePacketReader and readLiveWorkerPackets.
type liveErrorPolicy struct {
	device func() liveDeviceState
	retry  time.Duration // pause after a failed read
	limit  time.Duration // longest uninterrupted run of read errors
	poll   time.Duration // device check interval after a read error
}

type liveDeviceState uint8

const (
	liveDeviceUp liveDeviceState = iota
	liveDeviceDown
	liveDeviceGone
)

func (w *PcapHandleWrapper) liveErrorPolicy() liveErrorPolicy {
	return liveErrorPolicy{device: w.deviceState, retry: 5 * time.Millisecond, limit: 10 * time.Second, poll: time.Second}
}

// readFailures is the current run of failed reads.
type readFailures struct {
	err   error // latest error of the run
	since time.Time
}

// add reports whether capture must end. Only native read errors can recover.
// The failed read ran from began to now.
func (f *readFailures) add(p *liveErrorPolicy, err error, began, now time.Time) bool {
	// Idle reads normally end in ErrCaptureTimeout. A driver without timeouts
	// blocks instead, so a read as long as the limit was an idle device. Time
	// between reads is not idle time.
	if f.err == nil || now.Sub(began) >= p.limit {
		f.since = now
	}
	f.err = err
	return !errors.Is(err, ErrCaptureRead) || now.Sub(f.since) >= p.limit
}

// deviceWatch checks the device after a read error. libpcap may report a removed
// device only once, as a link down, and then stay silent. The watch ends when
// the device is up again, because its next failure is then a new read error. A
// received packet does not end it: that packet can predate the failure.
type deviceWatch struct {
	err  error
	next time.Time
}

func (w *deviceWatch) add(p *liveErrorPolicy, err error, now time.Time) {
	if w.err == nil {
		w.next = now.Add(p.poll)
	}
	w.err = err
}

func (w *deviceWatch) check(p *liveErrorPolicy, now time.Time) error {
	if w.err == nil || now.Before(w.next) {
		return nil
	}
	w.next = now.Add(p.poll)
	switch p.device() {
	case liveDeviceGone:
		return fmt.Errorf("capture device is gone: %w", w.err)
	case liveDeviceUp:
		*w = deviceWatch{}
	}
	return nil
}

// livePacketReader keeps reading across transient errors such as a brief link
// down, and reports an error once the device is gone or reads keep failing.
type livePacketReader struct {
	liveErrorPolicy
	read func() (gopacket.Packet, error)
}

type livePacket struct {
	packet gopacket.Packet
	err    error
	final  bool
}

func newLivePacketReader(source *gopacket.PacketSource, handler *PcapHandleWrapper) *livePacketReader {
	return &livePacketReader{
		liveErrorPolicy: handler.liveErrorPolicy(),
		read: func() (gopacket.Packet, error) {
			packet, err := source.NextPacket()
			return packet, handler.describeReadError(err)
		},
	}
}

func (r *livePacketReader) run(ctx context.Context, handle func(gopacket.Packet)) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// A native read can block, so it must not hold up cancellation.
	packets := make(chan livePacket, 1000)
	go r.produce(ctx, packets)

	var watch deviceWatch
	timer := time.NewTimer(r.poll)
	timer.Stop()
	defer timer.Stop()
	var due <-chan time.Time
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
			watch.add(&r.liveErrorPolicy, p.err, time.Now())
			if due == nil {
				timer.Reset(r.poll)
				due = timer.C
			}
		case <-due:
			// Packets read before the device was lost come first.
			if len(packets) == 0 {
				if err := watch.check(&r.liveErrorPolicy, time.Now()); err != nil {
					return err
				}
			}
			if due = nil; watch.err != nil {
				timer.Reset(r.poll)
				due = timer.C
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
	var failures readFailures
	for ctx.Err() == nil {
		began := time.Now()
		packet, err := r.read()
		if err == nil {
			failures = readFailures{}
			send(livePacket{packet: packet})
			continue
		}
		if errors.Is(err, io.EOF) {
			send(livePacket{err: failures.err, final: true})
			return
		}
		if errors.Is(err, ErrCaptureTimeout) {
			failures = readFailures{}
			continue
		}
		final := failures.add(&r.liveErrorPolicy, err, began, time.Now())
		send(livePacket{err: err, final: final})
		if final {
			return
		}
		time.Sleep(r.retry)
	}
}

// describeReadError adds the libpcap detail that the read status leaves out.
func (w *PcapHandleWrapper) describeReadError(err error) error {
	if !errors.Is(err, ErrCaptureRead) {
		return err
	}
	w.mutex.RLock() // the native error buffer is freed by close
	defer w.mutex.RUnlock()
	if w.isClose {
		return err
	}
	if detail := nativeHandleError(w.handle); detail != nil && detail.Error() != "" {
		err = fmt.Errorf("%w: %v", err, detail)
	}
	if w.device == "" {
		return err
	}
	return fmt.Errorf("read device %s: %w", w.device, err)
}

// deviceState matches by index: a renamed device still captures, while a
// recreated device with the same name does not. A handle without an index has
// no device to watch.
func (w *PcapHandleWrapper) deviceState() liveDeviceState {
	if w.ifIndex == 0 {
		return liveDeviceUp
	}
	interfaces, err := net.Interfaces()
	if err != nil {
		return liveDeviceDown
	}
	for _, i := range interfaces {
		if i.Index == w.ifIndex {
			if i.Flags&net.FlagUp != 0 {
				return liveDeviceUp
			}
			return liveDeviceDown
		}
	}
	return liveDeviceGone
}
