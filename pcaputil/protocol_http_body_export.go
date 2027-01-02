package pcaputil

import (
	"bytes"
	"encoding/binary"
)

// HTTP2DataFragment is one admitted HTTP/2 DATA frame's contribution to a
// request or response body. The caller owns Payload.
type HTTP2DataFragment struct {
	StreamID  uint64
	EndStream bool
	Payload   []byte
}

// HTTP2DataFragment returns the app-visible bytes and END_STREAM flag of one
// validated DATA frame. Padding is removed; HPACK and frame authentication are
// validated by the protocol session before this event is published. An event
// that retains only part of the frame, or whose frame the session did not
// accept, has no fragment.
func (e *ProtocolEvent) HTTP2DataFragment() (HTTP2DataFragment, bool) {
	if e == nil || e.Protocol != "http2" && e.Protocol != "grpc" || !e.admittedHTTP2Frame() || e.Raw[3] != 0 {
		return HTTP2DataFragment{}, false
	}
	payload := grpcDATAPayload(e.Raw)
	if payload == nil {
		return HTTP2DataFragment{}, false
	}
	return HTTP2DataFragment{
		StreamID:  uint64(binary.BigEndian.Uint32(e.Raw[5:9]) & 0x7fffffff),
		EndStream: e.Raw[4]&1 != 0,
		Payload:   bytes.Clone(payload),
	}, true
}

// completeHTTP2Frame reports whether raw is exactly one whole frame. Incomplete
// and limited events retain only a prefix of the frame on the wire.
func completeHTTP2Frame(raw []byte) bool {
	return len(raw) >= 9 && len(raw) == h2FrameLength(raw)
}

// admittedHTTP2Frame reports whether the event holds one whole frame that the
// HTTP/2 session accepted. A stream-scoped context or limit error (for example
// an unsupported gRPC encoding) concerns the content of an accepted frame:
// dropping it would leave a gap in the body, because later frames still count.
func (e *ProtocolEvent) admittedHTTP2Frame() bool {
	if !completeHTTP2Frame(e.Raw) {
		return false
	}
	switch e.Status {
	case "decoded", "deferred":
		return true
	case "context-required", "limited":
		return e.Session["Error Scope"] == "stream"
	}
	return false
}

// HTTP2HeaderFragment describes a validated request or response header block.
// CONTINUATION frames are folded into the completed HEADERS observation by the
// session parser and do not independently identify a body direction.
type HTTP2HeaderFragment struct {
	StreamID  uint64
	Kind      string
	EndStream bool
}

func (e *ProtocolEvent) HTTP2HeaderFragment() (HTTP2HeaderFragment, bool) {
	if e == nil || e.Protocol != "http2" && e.Protocol != "grpc" || len(e.Raw) < 9 || e.Raw[3] != 1 || e.Status == "malformed" || e.Session == nil {
		return HTTP2HeaderFragment{}, false
	}
	kind, _ := e.Session["Header Kind"].(string)
	if kind != "request" && kind != "response" {
		return HTTP2HeaderFragment{}, false
	}
	return HTTP2HeaderFragment{
		StreamID:  uint64(binary.BigEndian.Uint32(e.Raw[5:9]) & 0x7fffffff),
		Kind:      kind,
		EndStream: e.Raw[4]&1 != 0,
	}, true
}

func (e *ProtocolEvent) HTTP2StreamReset() (uint64, bool) {
	if e == nil || e.Protocol != "http2" && e.Protocol != "grpc" || !e.admittedHTTP2Frame() || e.Raw[3] != 3 {
		return 0, false
	}
	return uint64(binary.BigEndian.Uint32(e.Raw[5:9]) & 0x7fffffff), true
}
