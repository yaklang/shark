package pcaputil

import (
	"container/heap"
	"fmt"
	"math/rand"
	"sort"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func fragmentPacketAt(wire []byte, domain CaptureDomain, number uint64, stamp time.Time, truncate bool) gopacket.Packet {
	original := gopacket.NewPacket(wire, protocolPacketDecoder{decoder: layers.LinkTypeEthernet}, gopacket.Default)
	return fragmentClockPacket(original, domain, number, stamp, truncate)
}

// The heap must hold exactly the timed sets, each at its recorded index.
func requireFragmentDeadlines(t *testing.T, s *fragmentStore) {
	t.Helper()
	timed := 0
	for k, v := range s.sets {
		require.Equal(t, k, v.key)
		if v.last.IsZero() {
			require.Equal(t, -1, v.index)
			continue
		}
		timed++
		h := s.deadlines[k.domain]
		require.NotNil(t, h)
		require.Same(t, v, (*h)[v.index])
	}
	queued := 0
	for domain, h := range s.deadlines {
		require.NotZero(t, h.Len(), "empty domain heaps are dropped")
		for i, v := range *h {
			require.Equal(t, domain, v.key.domain)
			require.Equal(t, i, v.index)
			if i > 0 {
				require.False(t, v.last.Before((*h)[(i-1)/2].last), "heap order")
			}
		}
		queued += h.Len()
	}
	require.Equal(t, timed, queued)
}

func fragmentTimeouts(events []*ProtocolEvent) []*ProtocolEvent {
	var out []*ProtocolEvent
	for _, e := range events {
		if e.ExpertCode == "FragmentTimeout" {
			out = append(out, e)
		}
	}
	return out
}

func TestFragmentExpiryIgnoresArrivalOrderAndEmitsInKeyOrder(t *testing.T) {
	var events []*ProtocolEvent
	a := coreFragmentParser(&events, 1<<20, 16)
	t.Cleanup(func() { a.closeFragments(); require.Zero(t, a.buffered.Load()) })
	domain := CaptureDomain{Interface: 1}
	// Capture time steps backwards: heap order (by time) differs from both
	// arrival order and the key order expiry diagnostics are emitted in.
	for i, step := range []struct {
		id    uint16
		stamp time.Time
	}{{9, time.Unix(100, 0)}, {7, time.Unix(90, 0)}, {3, time.Unix(95, 0)}, {5, time.Unix(110, 0)}, {1, time.Time{}}} {
		_, consumed := a.networkPacket(fragmentPacketAt(ipv4FragmentDatagram(t, step.id)[0], domain, uint64(i+1), step.stamp, false))
		require.True(t, consumed)
		requireFragmentDeadlines(t, &a.fragments)
	}
	require.Empty(t, events)

	_, consumed := a.networkPacket(fragmentPacketAt(ipv4FragmentDatagram(t, 100)[0], domain, 10, time.Unix(126, 500), false))
	require.True(t, consumed)
	requireFragmentDeadlines(t, &a.fragments)
	timeouts := fragmentTimeouts(events)
	require.Len(t, timeouts, 2)
	require.Equal(t, []uint64{3, 2}, []uint64{timeouts[0].SourceBytes.PacketRefs[0].Number, timeouts[1].SourceBytes.PacketRefs[0].Number}, "ID 3 before ID 7")
	require.Equal(t, time.Unix(95, 0), timeouts[0].Timestamp)
	require.Equal(t, time.Unix(90, 0), timeouts[1].Timestamp)

	// Another domain's clock and a missing timestamp prove nothing.
	_, consumed = a.networkPacket(fragmentPacketAt(ipv4FragmentDatagram(t, 101)[0], CaptureDomain{Interface: 2}, 11, time.Unix(10000, 0), false))
	require.True(t, consumed)
	_, consumed = a.networkPacket(fragmentPacketAt(ipv4FragmentDatagram(t, 102)[0], domain, 12, time.Time{}, false))
	require.True(t, consumed)
	require.Len(t, fragmentTimeouts(events), 2)
	requireFragmentDeadlines(t, &a.fragments)

	_, consumed = a.networkPacket(fragmentPacketAt(ipv4FragmentDatagram(t, 103)[0], domain, 13, time.Unix(1000, 0), false))
	require.True(t, consumed)
	timeouts = fragmentTimeouts(events)[2:]
	require.Len(t, timeouts, 3, "IDs 5, 9 and 100 expire; unknown-time IDs 1 and 102 remain")
	require.Equal(t, []uint64{4, 1, 10}, []uint64{timeouts[0].SourceBytes.PacketRefs[0].Number, timeouts[1].SourceBytes.PacketRefs[0].Number, timeouts[2].SourceBytes.PacketRefs[0].Number})
	require.Len(t, a.fragments.sets, 4)
	requireFragmentDeadlines(t, &a.fragments)
}

func TestFragmentSessionBudgetReadmitsAfterExpiry(t *testing.T) {
	var events []*ProtocolEvent
	a := coreFragmentParser(&events, 1<<20, 4)
	t.Cleanup(func() { a.closeFragments(); require.Zero(t, a.buffered.Load()) })
	for i := 0; i < 4; i++ {
		_, consumed := a.networkPacket(fragmentPacketAt(ipv4FragmentDatagram(t, uint16(i))[0], CaptureDomain{}, uint64(i+1), time.Unix(int64(100+i), 0), false))
		require.True(t, consumed)
	}
	_, consumed := a.networkPacket(fragmentPacketAt(ipv4FragmentDatagram(t, 4)[0], CaptureDomain{}, 5, time.Unix(104, 0), false))
	require.True(t, consumed)
	require.Equal(t, "FragmentSessionBudget", events[len(events)-1].ExpertCode)
	require.Len(t, a.fragments.sets, 4)
	requireFragmentDeadlines(t, &a.fragments)

	// 131.5s expires the sets from 100s and 101s and frees room for ID 4.
	_, consumed = a.networkPacket(fragmentPacketAt(ipv4FragmentDatagram(t, 4)[0], CaptureDomain{}, 6, time.Unix(131, 5e8), false))
	require.True(t, consumed)
	require.Len(t, fragmentTimeouts(events), 2)
	require.Len(t, a.fragments.sets, 3)
	requireFragmentDeadlines(t, &a.fragments)
	parts := ipv4FragmentDatagram(t, 4)
	_, consumed = a.networkPacket(fragmentPacketAt(parts[1], CaptureDomain{}, 7, time.Unix(132, 0), false))
	require.True(t, consumed)
	q, consumed := a.networkPacket(fragmentPacketAt(parts[2], CaptureDomain{}, 8, time.Unix(132, 0), false))
	require.False(t, consumed)
	require.NotNil(t, q)
	require.Len(t, a.fragments.sets, 2)
	requireFragmentDeadlines(t, &a.fragments)
}

func TestFragmentOutOfOrderReassemblyReleasesDeadline(t *testing.T) {
	for _, order := range [][]int{{2, 1, 0}, {1, 2, 0}, {0, 2, 1}, {2, 0, 1}} {
		t.Run(fmt.Sprint(order), func(t *testing.T) {
			var events []*ProtocolEvent
			a := coreFragmentParser(&events, 1<<20, 16)
			t.Cleanup(func() { a.closeFragments(); require.Zero(t, a.buffered.Load()) })
			parts := ipv4FragmentDatagram(t, 42)
			var q gopacket.Packet
			for i, n := range order {
				var consumed bool
				q, consumed = a.networkPacket(fragmentPacketAt(parts[n], CaptureDomain{}, uint64(i+1), time.Unix(int64(200-i), 0), false))
				require.Equal(t, i < 2, consumed)
				requireFragmentDeadlines(t, &a.fragments)
			}
			require.NotNil(t, q)
			udp, ok := q.Layer(layers.LayerTypeUDP).(*layers.UDP)
			require.True(t, ok)
			require.Equal(t, layers.UDPPort(9999), udp.DstPort)
			require.Len(t, udp.Payload, 40)
			require.Empty(t, a.fragments.sets)
			require.Empty(t, a.fragments.deadlines)
			require.Empty(t, events)
		})
	}
}

// Differential check against the previous full scan: before each fragment,
// compute which sets that scan would have expired and require exactly those
// diagnostics, in key order, with no expired set left behind.
func TestFragmentExpiryMatchesFullScan(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	domains := []CaptureDomain{{Interface: 1}, {Interface: 2}, {Interface: 1, Encapsulation: "/vlan:7"}}
	expired, diagnosed := 0, 0
	for round := 0; round < 40; round++ {
		var events []*ProtocolEvent
		a := coreFragmentParser(&events, 1<<14, 1+rng.Intn(12))
		clock := []int64{1000, 1000, 1000}
		for i := 0; i < 400; i++ {
			d := rng.Intn(len(domains))
			clock[d] += int64(rng.Intn(12)) - 3 // mostly forward, sometimes backwards
			stamp := time.Unix(clock[d], int64(rng.Intn(1e9)))
			if rng.Intn(20) == 0 {
				stamp = time.Time{}
			}
			key := fragmentKey{domain: domains[d], src: "192.0.2.1", dst: "192.0.2.2", protocol: byte(layers.IPProtocolUDP)}
			var want []fragmentKey
			for k, v := range a.fragments.sets {
				if k.domain == key.domain && !stamp.IsZero() && !v.last.IsZero() && stamp.Sub(v.last) > 30*time.Second {
					want = append(want, k)
				}
			}
			sortFragmentKeys(want)
			var wantEvents []*ProtocolEvent
			for _, k := range want {
				v := a.fragments.sets[k]
				if len(v.parts) > 0 {
					wantEvents = append(wantEvents, &ProtocolEvent{Timestamp: v.last, SourceBytes: ByteSource{PacketRefs: append([]PacketReference(nil), v.parts[0].refs...)}})
				}
			}
			before := len(events)
			id := uint16(rng.Intn(24))
			part := ipv4FragmentDatagram(t, id)[rng.Intn(3)]
			a.networkPacket(fragmentPacketAt(part, key.domain, uint64(i+1), stamp, rng.Intn(25) == 0))

			got := fragmentTimeouts(events[before:])
			require.Len(t, got, len(wantEvents))
			expired, diagnosed = expired+len(want), diagnosed+len(got)
			for j := range got {
				require.Equal(t, wantEvents[j].Timestamp, got[j].Timestamp)
				require.Equal(t, wantEvents[j].SourceBytes.PacketRefs[0], got[j].SourceBytes.PacketRefs[0])
			}
			for _, k := range want {
				if v := a.fragments.sets[k]; v != nil {
					require.Equal(t, stamp, v.last, "only a fresh set may reuse an expired key")
				}
			}
			requireFragmentDeadlines(t, &a.fragments)
		}
		a.closeFragments()
		require.Zero(t, a.buffered.Load())
		require.Nil(t, a.fragments.deadlines)
	}
	t.Logf("%d expired sets, %d timeout diagnostics", expired, diagnosed)
	require.Greater(t, diagnosed, 100)
	require.Greater(t, expired, diagnosed, "tombstones expire silently")
}

func TestFragmentDeadlinesHeapRemove(t *testing.T) {
	// remove() of arbitrary positions keeps every index current.
	s := fragmentStore{sets: map[fragmentKey]*fragmentSet{}}
	var keys []fragmentKey
	for i := 0; i < 64; i++ {
		k := fragmentKey{id: uint32(i)}
		keys = append(keys, k)
		s.add(k, &fragmentSet{last: time.Unix(int64((i*37)%64+1), 0)})
	}
	rng := rand.New(rand.NewSource(2))
	rng.Shuffle(len(keys), func(i, j int) { keys[i], keys[j] = keys[j], keys[i] })
	for _, k := range keys[:40] {
		s.remove(k)
		requireFragmentDeadlines(t, &s)
	}
	h := *s.deadlines[CaptureDomain{}]
	var times []int64
	for h.Len() > 0 {
		times = append(times, heap.Pop(&h).(*fragmentSet).last.Unix())
	}
	require.True(t, sort.SliceIsSorted(times, func(i, j int) bool { return times[i] < times[j] }))
}
