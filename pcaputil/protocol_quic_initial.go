package pcaputil

import (
	"bytes"
	"slices"
)

// projectOfferedALPN lists the ClientHello ALPN offer of TLS over TCP or
// QUIC. QUIC Initial protection is public, so the offer is visible without TLS
// secrets; the selected protocol travels in EncryptedExtensions and stays in
// "ALPN" only when keys exist. observeHello has already validated the vector
// and its element budget.
func projectOfferedALPN(info map[string]any, body []byte) {
	h, err := tlsHello(body, true)
	if err != nil {
		return
	}
	v := h.ext[16]
	if len(v) < 2 {
		return
	}
	offered := []string{}
	for p := 2; p < len(v); {
		n := int(v[p])
		p++
		if p+n > len(v) {
			return
		}
		offered = append(offered, string(v[p:p+n]))
		p += n
	}
	info["Offered ALPN"] = offered
}

// abandonedBy reports a Version Negotiation that answers this connection's
// first client Initial. RFC 9000 6.2: the client abandons the attempt, and
// discards a VN that lists the attempted version or follows a server Initial.
func (q *binQUIC) abandonedBy(dir int, h quicHdr) bool {
	return q.native && h.vn && dir == 1 && len(q.originalDCID) > 0 && !q.spaces[1][quicSpaceInitial].init &&
		bytes.Equal(h.dcid, q.initialSCID) && bytes.Equal(h.scid, q.originalDCID) &&
		!slices.Contains(h.versions, q.effectiveVersion())
}
