package pcaputil

import (
	"bytes"
	"slices"
)

// abandonedBy reports a Version Negotiation that answers this connection's
// first client Initial. RFC 9000 6.2: the client abandons the attempt, and
// discards a VN that lists the attempted version or follows a server Initial.
func (q *binQUIC) abandonedBy(dir int, h quicHdr) bool {
	return q.native && h.vn && dir == 1 && len(q.originalDCID) > 0 && !q.spaces[1][quicSpaceInitial].init &&
		bytes.Equal(h.dcid, q.initialSCID) && bytes.Equal(h.scid, q.originalDCID) &&
		!slices.Contains(h.versions, q.effectiveVersion())
}
