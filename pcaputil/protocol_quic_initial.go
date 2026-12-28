package pcaputil

import (
	"bytes"
	"slices"
)

// abandonedBy reports a Version Negotiation that answers this connection's
// first client Initial and makes the client give up. RFC 9000 6.2: the client
// discards a VN that lists the attempted version, or that follows any other
// packet it processed.
func (q *binQUIC) abandonedBy(dir int, h quicHdr) bool {
	return q.native && h.vn && dir == 1 && len(q.originalDCID) > 0 && !q.closed && !q.serverObserved() &&
		bytes.Equal(h.dcid, q.initialSCID) && bytes.Equal(h.scid, q.originalDCID) &&
		!slices.Contains(h.versions, q.effectiveVersion())
}

// serverObserved reports a verified Retry or an authenticated server packet.
func (q *binQUIC) serverObserved() bool {
	return q.retrySeen || slices.ContainsFunc(q.spaces[1][:], func(s quicPNSpace) bool { return s.init })
}
