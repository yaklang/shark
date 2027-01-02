package pcaputil

import (
	"math/rand"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func trans2Secondary(total, at int, chunk []byte) map[string]any {
	return map[string]any{"Total Parameter Count": uint16(total), "Parameter Displacement": uint16(at), "Parameters": chunk}
}

func TestSMB1Trans2AdjacentFragmentsShareOneSpan(t *testing.T) {
	const total = 64
	for name, position := range map[string]func(int) int{
		"ascending":  func(i int) int { return i },
		"descending": func(i int) int { return total - 1 - i },
	} {
		t.Run(name, func(t *testing.T) {
			b := smb1Trans2Start(nil, map[string]any{"Total Parameter Count": uint16(total)}, 1)
			for i := range total {
				at := position(i)
				status, err := b.admit(trans2Secondary(total, at, []byte{byte(at)}))
				require.NoError(t, err)
				require.Len(t, b.params, 1)
				if i == total-1 {
					require.Equal(t, "complete", status)
				}
			}
			for i, value := range b.paramsOut {
				require.Equal(t, byte(i), value)
			}
		})
	}
}

// Every status and the reassembled bytes follow from which bytes were observed.
func TestSMB1Trans2StatusMatchesObservedBytes(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	for range 2000 {
		total := 1 + r.Intn(24)
		seen, want := make([]bool, total), make([]byte, total)
		b := smb1Trans2Start(nil, map[string]any{"Total Parameter Count": uint16(total)}, total)
		published := false
		for range 24 {
			at := r.Intn(total)
			chunk := make([]byte, 1+r.Intn(min(total-at, 6)))
			conflict := false
			for i := range chunk {
				chunk[i] = byte(at + i)
				if r.Intn(40) == 0 {
					chunk[i] ^= 0x80
				}
				conflict = conflict || seen[at+i] && want[at+i] != chunk[i]
			}
			before := *b
			status, err := b.admit(trans2Secondary(total, at, chunk))
			require.NoError(t, err)
			if conflict {
				require.Equal(t, "overlap conflict", status)
				require.Equal(t, before, *b)
				continue
			}
			for i := range chunk {
				seen[at+i], want[at+i] = true, chunk[i]
			}
			prefix, last := 0, 0
			for prefix < total && seen[prefix] {
				prefix++
			}
			for i, ok := range seen {
				if ok {
					last = i + 1
				}
			}
			switch {
			case last > prefix:
				require.Equal(t, "hole", status)
			case prefix < total:
				require.Equal(t, "incomplete", status)
			case !published:
				require.Equal(t, "complete", status)
				published = true
			default:
				require.Equal(t, "retransmit", status)
			}
			if published {
				require.Equal(t, want, b.paramsOut)
			}
		}
	}
}

func TestSMB1Trans2FragmentsHonorCollectionBudget(t *testing.T) {
	budget := DefaultParserBudget()
	budget.MaxCollectionElements = 2
	session, err := NewProtocolSession(budget)
	require.NoError(t, err)
	defer session.Close("test")
	primary := smb1Words(uint16(12), uint16(0), uint16(16), uint16(64), byte(0), byte(0), uint16(0), uint32(0), uint16(0), uint16(0), uint16(0), uint16(0), uint16(0), byte(1), byte(0), uint16(5))
	smb1FeedOK(t, session, 0, smb1Command(0x32, 0x08, 0x8000, 2048, 1, 2048, 7, primary, []byte{0, 0, 0}))
	feed := func(at uint16) FeedResult {
		words := smb1Words(uint16(12), uint16(0), uint16(1), uint16(56), at, uint16(0), uint16(0), uint16(0), uint16(0xffff))
		return session.Feed(0, time.Unix(1, 0), smb1Command(0x33, 0x08, 0x8000, 2048, 1, 2048, 7, words, []byte{0, 0, 0, 1}))
	}
	for _, at := range []uint16{2, 6, 3, 5, 4} {
		r := feed(at)
		require.Nil(t, r.Err, "%v", r.Err)
		require.Equal(t, "hole", r.Events[0].Session["Reassembly Status"])
	}
	require.Nil(t, feed(8).Err)
	r := feed(10)
	require.NotNil(t, r.Err)
	require.Equal(t, ErrResourceExceeded, r.Err.Kind)
}
