package pcaputil

import (
	"errors"
	"maps"
	"sync"
	"time"

	"github.com/yaklang/shark/bin-parser/parser/stream_parser"
)

// ProtocolView is a synchronous, callback-scoped view of a message or
// diagnostic. Do not retain the view or use it from another goroutine.
// Copy any needed bytes before returning. Scalar values and the result of
// Fields may be kept. Use WithOnProtocolMessage for complete owned events,
// summaries, packet references, hashes and session history.
type ProtocolView struct{ e *ProtocolEvent }

func (v ProtocolView) ID() uint64            { return v.e.ID }
func (v ProtocolView) FlowID() uint64        { return v.e.FlowID }
func (v ProtocolView) TransactionID() uint64 { return v.e.TransactionID }
func (v ProtocolView) ResponseTo() uint64    { return v.e.ResponseTo }
func (v ProtocolView) Timestamp() time.Time  { return v.e.Timestamp }
func (v ProtocolView) Source() string        { return v.e.Source }
func (v ProtocolView) Destination() string   { return v.e.Destination }
func (v ProtocolView) Transport() string     { return v.e.Transport }
func (v ProtocolView) Direction() int        { return v.e.Direction }
func (v ProtocolView) Offset() uint64        { return v.e.Offset }
func (v ProtocolView) Length() int           { return v.e.Length }
func (v ProtocolView) Protocol() string      { return v.e.Protocol }
func (v ProtocolView) Status() string        { return v.e.Status }
func (v ProtocolView) Error() string         { return v.e.Error }
func (v ProtocolView) Domain() CaptureDomain { return v.e.Domain }

// Raw returns read-only borrowed bytes. A diagnostic can have a shorter
// preview than Length. The slice is valid only during the callback.
func (v ProtocolView) Raw() []byte {
	b := v.e.Raw
	return b[:len(b):len(b)]
}

// Fields materializes the current message's field tree. Successful calls
// on a single view return the same caller-owned map. This operation does
// not re-run state transitions or change Status or the replay statistics.
func (v ProtocolView) Fields() (map[string]any, error) {
	e := v.e
	if e == nil {
		return nil, errors.New("empty protocol view")
	}
	if e.Status != "decoded" && e.Status != "deferred" {
		if e.sessionError != nil {
			err := *e.sessionError
			return nil, &err
		}
		if e.Error != "" {
			return nil, errors.New(e.Error)
		}
		return nil, errors.New("no complete message for " + e.Status)
	}
	if e.Fields != nil {
		return e.Fields, nil
	}
	var fields map[string]any
	var err error
	switch {
	case e.viewFixedSTP:
		// These validated layouts have no variable-length collections.
		// Clone to keep derived range entries independent as in GetFields.
		var decoded map[string]any
		decoded, err = stream_parser.DecodeSTPWire(e.Raw, false, 1)
		fields = cloneSession(decoded)
	case e.viewTLS != nil:
		// The opaque record has scalar status values only. Leave room for
		// header fields instead of growing the small status map.
		fields = make(map[string]any, 12)
		maps.Copy(fields, e.Session)
		e.viewTLS.projectHeader(fields, e.Raw)
		e.viewTLS.resumption.project(fields)
	case e.nativeDNSObservation && e.semanticFields == nil:
		// Only the exact single-question fast path leaves this empty.
		fields, err = DecodeDNSMessage(e.Raw, 1)
	case e.nativeDNSObservation:
		// The datagram codec already owns every byte. Association retained
		// only scalar facts, so the visitor can keep this tree directly.
		fields = e.semanticFields
	case e.Structured != nil:
		fields = cloneSession(protocolFields(e.Structured))
	default:
		fields, err = e.GetFields()
	}
	if err != nil {
		return nil, err
	}
	e.Fields = fields
	return fields, nil
}

// WithOnProtocolView enables deferred decoding and serialized, borrowed
// callbacks. Session validation still runs where needed for later messages.
// The last message, view or bin-parser subscription wins. Passing nil
// removes the subscription.
func WithOnProtocolView(callback func(ProtocolView)) CaptureOption {
	if callback == nil {
		return WithOnProtocolMessage(nil)
	}
	return func(c *CaptureConfig) error {
		err := WithOnProtocolMessage(func(e *ProtocolEvent) {
			callback(ProtocolView{e: e})
		})(c)
		c.protocolView = true
		return err
	}
}

// Only recycle synchronous DNS datagrams and opaque TLS records after
// processing their children. Never pool an event handed to an owned API.
var viewEvents = sync.Pool{New: func() any { return new(ProtocolEvent) }}

func releaseViewEvent(e *ProtocolEvent) {
	*e = ProtocolEvent{}
	viewEvents.Put(e)
}
