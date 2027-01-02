package pcaputil

import (
	"bytes"
	"errors"
	"fmt"
	"sort"

	"github.com/yaklang/shark/bin-parser/parser/stream_parser"
	"github.com/yaklang/shark/internal/log"
)

// Logical TRANSACTION2 bytes. Each slice keeps the displacement from its own
// SMB. The concatenated buffer is observed context and has no single PDU range.
type smb1Trans2Buffer struct {
	totalP, totalD int
	maxSpans       int
	// Sorted, disjoint and non-adjacent. Clones share these spans, so add
	// replaces them instead of writing to them.
	params, data []smb1Trans2Span
	unicode      bool
	publications int
	paramsOut    []byte
	dataOut      []byte
}

type smb1Trans2Span struct {
	at int
	b  []byte
}

func smb1Trans2Start(header, body map[string]any, maxSpans int) *smb1Trans2Buffer {
	flags2, _ := header["Flags 2"].(uint16)
	buf := &smb1Trans2Buffer{
		totalP:   int(smb1MapUint16(body["Total Parameter Count"])),
		totalD:   int(smb1MapUint16(body["Total Data Count"])),
		unicode:  flags2&0x8000 != 0,
		maxSpans: maxSpans,
	}
	if raw, ok := body["Parameters"].([]byte); ok {
		_, _ = buf.add(true, 0, raw)
	}
	if raw, ok := body["Data"].([]byte); ok {
		_, _ = buf.add(false, 0, raw)
	}
	if buf.covered(true) && buf.covered(false) {
		buf.publications = 1
		buf.paramsOut = smb1Materialize(buf.params, buf.totalP)
		buf.dataOut = smb1Materialize(buf.data, buf.totalD)
	}
	return buf
}

func (b *smb1Trans2Buffer) clone() *smb1Trans2Buffer {
	if b == nil {
		return nil
	}
	out := *b
	return &out
}

func (b *smb1Trans2Buffer) retained() int64 {
	if b == nil {
		return 0
	}
	n := int64(len(b.paramsOut) + len(b.dataOut))
	for _, span := range append(append([]smb1Trans2Span{}, b.params...), b.data...) {
		n += int64(len(span.b) + 16)
	}
	return n
}

func (b *smb1Trans2Buffer) admit(body map[string]any) (string, error) {
	if err := b.reconcileTotals(body); err != nil {
		return "", err
	}
	param, _ := body["Parameters"].([]byte)
	data, _ := body["Data"].([]byte)
	// Apply both halves to a trial buffer. A conflicting parameter block must
	// not leave its data half committed when the record is reported as a
	// conflict.
	trial := b.clone()
	pStatus, err := trial.add(true, int(smb1MapUint16(body["Parameter Displacement"])), param)
	if err != nil {
		return "", err
	}
	dStatus, err := trial.add(false, int(smb1MapUint16(body["Data Displacement"])), data)
	if err != nil {
		return "", err
	}
	if pStatus == "overlap conflict" || dStatus == "overlap conflict" {
		log.Debugf("smb1: TRANSACTION2 secondary overlapped a different byte")
		return "overlap conflict", nil
	}
	*b = *trial
	if pStatus == "hole" || dStatus == "hole" {
		log.Debugf("smb1: TRANSACTION2 secondary left a hole in the logical buffer")
		return "hole", nil
	}
	if b.covered(true) && b.covered(false) {
		if b.publications == 0 {
			b.publications = 1
			b.paramsOut = smb1Materialize(b.params, b.totalP)
			b.dataOut = smb1Materialize(b.data, b.totalD)
			return "complete", nil
		}
		return "retransmit", nil
	}
	// A fully covered chunk is not a retransmit of the logical buffer when the
	// declared totals are still incomplete.
	return "incomplete", nil
}

// MS-CIFS 2.2.4.47.1: a secondary may restate a total that is less than or
// equal to the primary's. A larger total or a total reduced after publication
// is inconsistent with the observed transaction.
func (b *smb1Trans2Buffer) reconcileTotals(body map[string]any) error {
	for _, item := range []struct {
		key   string
		total *int
		spans []smb1Trans2Span
	}{
		{"Total Parameter Count", &b.totalP, b.params},
		{"Total Data Count", &b.totalD, b.data},
	} {
		raw, ok := body[item.key]
		if !ok {
			continue
		}
		next := int(smb1MapUint16(raw))
		if next > *item.total {
			return fmt.Errorf("CIFS TRANSACTION2: secondary %s exceeds the primary total", item.key)
		}
		if next == *item.total {
			continue
		}
		if b.publications != 0 {
			return fmt.Errorf("CIFS TRANSACTION2: secondary %s reduced after publication", item.key)
		}
		for _, span := range item.spans {
			if span.at+len(span.b) > next {
				return fmt.Errorf("CIFS TRANSACTION2: existing bytes exceed the reduced %s", item.key)
			}
		}
		*item.total = next
	}
	return nil
}

func (b *smb1Trans2Buffer) add(param bool, at int, chunk []byte) (string, error) {
	total := b.totalD
	spans := b.data
	if param {
		total = b.totalP
		spans = b.params
	}
	if len(chunk) == 0 {
		if b.covered(param) {
			return "retransmit", nil
		}
		if smb1SpanHole(spans, total) {
			return "hole", nil
		}
		return "incomplete", nil
	}
	if at < 0 || at > total || len(chunk) > total-at {
		return "", fmt.Errorf("CIFS TRANSACTION2: displacement is outside the total")
	}
	end := at + len(chunk)
	first := sort.Search(len(spans), func(i int) bool { return spans[i].at+len(spans[i].b) >= at })
	last := first
	for ; last < len(spans) && spans[last].at <= end; last++ {
		span := spans[last]
		lo, hi := max(at, span.at), min(end, span.at+len(span.b))
		if lo < hi && !bytes.Equal(span.b[lo-span.at:hi-span.at], chunk[lo-at:hi-at]) {
			return "overlap conflict", nil
		}
	}
	if smb1RangeCovered(spans[first:last], at, end) {
		if smb1SpanHole(spans, total) {
			return "hole", nil
		}
		return "retransmit", nil
	}
	if first == last && len(spans) >= b.maxSpans {
		return "", protocolError(ErrResourceExceeded, "CIFS TRANSACTION2: bounded fragment collection exceeded")
	}
	// Merge the chunk with every span it overlaps or touches.
	merged := smb1Trans2Span{at: at}
	if first < last {
		tail := spans[last-1]
		merged.at, end = min(at, spans[first].at), max(end, tail.at+len(tail.b))
	}
	merged.b = make([]byte, end-merged.at)
	copy(merged.b[at-merged.at:], chunk)
	for _, span := range spans[first:last] {
		copy(merged.b[span.at-merged.at:], span.b)
	}
	next := make([]smb1Trans2Span, 0, len(spans)-(last-first)+1)
	next = append(append(append(next, spans[:first]...), merged), spans[last:]...)
	if param {
		b.params = next
	} else {
		b.data = next
	}
	if smb1SpanHole(next, total) {
		return "hole", nil
	}
	if smb1RangeCovered(next, 0, total) {
		return "complete", nil
	}
	return "incomplete", nil
}

func (b *smb1Trans2Buffer) covered(param bool) bool {
	if param {
		return smb1RangeCovered(b.params, 0, b.totalP)
	}
	return smb1RangeCovered(b.data, 0, b.totalD)
}

func smb1SpanHole(spans []smb1Trans2Span, total int) bool {
	return total != 0 && len(spans) != 0 && (len(spans) > 1 || spans[0].at > 0)
}

// The spans are disjoint and non-adjacent, so only one of them can cover a range.
func smb1RangeCovered(spans []smb1Trans2Span, start, end int) bool {
	return start >= end || len(spans) == 1 && spans[0].at <= start && spans[0].at+len(spans[0].b) >= end
}

func smb1Materialize(spans []smb1Trans2Span, total int) []byte {
	out := make([]byte, total)
	for _, span := range spans {
		copy(out[span.at:], span.b)
	}
	return out
}

func smb1MapUint16(value any) uint16 {
	switch n := value.(type) {
	case uint16:
		return n
	case int:
		return uint16(n)
	default:
		return 0
	}
}

func (f *binFlow) admitSMB1Trans2Secondary(tx *smb1LegacyTxn, fields map[string]any) error {
	ledger := f.smb2.smb1Legacy
	pending, ok := ledger.pending[tx.key]
	if !ok || pending.trans2 == nil {
		fields["Association Status"] = "secondary request has no observed TRANSACTION2 primary"
		return nil
	}
	body, _ := fields["Body"].(map[string]any)
	status, err := pending.trans2.admit(body)
	if err != nil {
		var typed *ProtocolError
		if errors.As(err, &typed) {
			return err
		}
		return protocolError(ErrMalformedMessage, "%s", err)
	}
	fields["Association Status"] = "secondary slice of the observed TRANSACTION2 request"
	fields["Reassembly Status"] = status
	switch status {
	case "complete":
		fields["Reassembly Publication"] = "first complete observation"
		f.publishSMB1Trans2(fields, pending)
	case "retransmit":
		if pending.trans2.publications == 0 {
			fields["Reassembly Publication"] = "retransmit ignored; no complete observation yet"
			break
		}
		fields["Reassembly Publication"] = "retransmit; logical buffer unchanged"
		f.publishSMB1Trans2(fields, pending)
	case "overlap conflict", "hole", "incomplete":
		fields["Reassembly Publication"] = "no publication; logical buffer is not complete"
	}
	ledger.pending[tx.key] = pending
	return nil
}

func (f *binFlow) publishSMB1Trans2(fields map[string]any, pending smb1OperationPending) {
	buf := pending.trans2
	fields["Reassembled Parameters"] = bytes.Clone(buf.paramsOut)
	fields["Reassembled Data"] = bytes.Clone(buf.dataOut)
	fields["Reassembly Context"] = "concatenated from observed displacements; no single PDU range"
	if pending.setup == 5 && buf.covered(true) {
		if name, ok := stream_parser.DecodeCIFSQueryPathParameters(buf.paramsOut, buf.unicode); ok {
			fields["Reassembled File Name"] = name
		}
	}
}
