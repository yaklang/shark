package pcaputil

import (
	"bytes"
	"fmt"
	"math"
	"time"
)

// smbTransfers rebuilds the files of one SMB2 connection from the commands
// binSMB2 has validated and matched to their requests. A file needs an
// observed CREATE; READ responses and accepted WRITE requests place data by
// offset, and CLOSE delivers it. Named pipes are skipped. It belongs to the
// flow's binSMB2, so it needs no lock and only ever sees the flow's own clock.
type smbTransfers struct {
	x     *fileExtractor
	done  []smbMatched // responses matched in the current message
	opens map[smb2FileKey]*smbOpen
	trees map[smb2FileKey]smbTree // keyed without a FileId
	held  int64                   // WRITE payloads waiting for their response
	now   time.Time               // of the current message
	swept time.Time
}

type smbMatched struct {
	c  map[string]any
	io *smbFileIO
}

// smbFileIO keeps what a READ or WRITE response does not repeat.
type smbFileIO struct {
	offset uint64
	size   int
	data   []byte // nil when the payload did not fit MaxBufferedBytes
}

type smbTree struct {
	share string
	pipe  bool
}

type smbOpen struct {
	name, share string
	eof         int64
	extent      int64 // end of the last byte a WRITE asked to store
	stream      *fileStream
	last        time.Time
}

const (
	smbSharePipe      = 2
	smbBufferOverflow = 0x80000005 // a READ response which still carries data
)

func newSMBTransfers(x *fileExtractor) *smbTransfers {
	return &smbTransfers{x: x, opens: make(map[smb2FileKey]*smbOpen), trees: make(map[smb2FileKey]smbTree)}
}

// request keeps the offset of a READ or WRITE, and the payload of a WRITE,
// until the server answers. The event owning the payload is gone by then.
func (t *smbTransfers) request(c map[string]any, related bool) *smbFileIO {
	if t == nil {
		return nil
	}
	if name := c["Packet Name"]; name != "READ" && name != "WRITE" {
		return nil
	}
	sid, tid := smb2EffectiveIDs(c)
	id, _ := c["FileId"].(string)
	open := t.opens[smb2FileKey{sessionID: sid, treeID: tid, fileID: id}]
	if open == nil && !related {
		return nil // a pipe, or opened before the capture
	}
	if open != nil {
		open.last = t.now
	}
	body, _ := c["Body"].(map[string]any)
	data, _ := body["Data"].([]byte)
	io := &smbFileIO{size: len(data)}
	io.offset, _ = body["Offset"].(uint64)
	if len(data) == 0 {
		return io
	}
	if open != nil {
		open.expect(io)
	}
	if n := int64(len(data)); t.x.reserve(n) {
		t.held += n
		io.data = bytes.Clone(data)
	}
	return io
}

func (t *smbTransfers) matched(c map[string]any, io *smbFileIO) {
	if t == nil {
		return
	}
	switch c["Packet Name"] {
	case "TREE_CONNECT", "TREE_DISCONNECT", "LOGOFF", "CREATE", "CLOSE", "READ", "WRITE":
		t.done = append(t.done, smbMatched{c, io})
	}
}

func (t *smbTransfers) release(io *smbFileIO) {
	if t == nil || io == nil || io.data == nil {
		return
	}
	n := int64(len(io.data))
	io.data = nil
	t.held -= n
	t.x.free(n)
}

// observe applies the matched commands of e before e is delivered.
func (t *smbTransfers) observe(e *ProtocolEvent) {
	for _, m := range t.done {
		if e.accepted() {
			t.apply(e, m.c, m.io)
		}
		t.release(m.io)
	}
	clear(t.done)
	t.done = t.done[:0]
	idle := t.x.config.IdleTimeout
	if t.now.Sub(t.swept) <= idle/4 {
		return
	}
	t.swept = t.now
	deadline := t.now.Add(-idle)
	for key, o := range t.opens {
		if o.last.Before(deadline) {
			t.abandon(key, "idle timeout before CLOSE")
		}
	}
}

func (t *smbTransfers) apply(e *ProtocolEvent, c map[string]any, io *smbFileIO) {
	var key smb2FileKey
	key.sessionID, _ = c["Request Session ID"].(uint64)
	key.treeID, _ = c["Request Tree ID"].(uint32)
	key.fileID, _ = c["Request File ID"].(string)
	status, _ := c["Status"].(uint32)
	body, _ := c["Body"].(map[string]any)
	name := c["Packet Name"]
	switch name {
	case "READ", "WRITE":
		t.transfer(e, t.opens[key], c, io)
		return
	case "CLOSE":
		t.close(e, key, status, body)
		return
	}
	if status != 0 {
		return
	}
	switch name {
	case "TREE_CONNECT":
		key.treeID, _ = c["Tree ID"].(uint32)
		share, _ := c["Request Path"].(string)
		kind, _ := body["Share Type"].(byte)
		t.connect(key, smbTree{share: share, pipe: kind == smbSharePipe})
	case "TREE_DISCONNECT":
		t.drop("tree disconnected before CLOSE", func(k smb2FileKey) bool {
			return k.sessionID == key.sessionID && k.treeID == key.treeID
		})
	case "LOGOFF":
		t.drop("session logged off before CLOSE", func(k smb2FileKey) bool { return k.sessionID == key.sessionID })
	case "CREATE":
		tree := t.trees[key]
		key.fileID, _ = c["FileId"].(string)
		t.abandon(key, "opened again before CLOSE")
		if tree.pipe || !admit(&t.x.opens, t.x.config.MaxPendingFiles) {
			return
		}
		o := &smbOpen{share: tree.share, last: t.now}
		o.name, _ = c["Request File Name"].(string)
		o.eof, _ = body["End Of File"].(int64)
		t.opens[key] = o
	}
}

func (t *smbTransfers) connect(key smb2FileKey, tree smbTree) {
	key.fileID = ""
	if _, known := t.trees[key]; known || admit(&t.x.trees, t.x.config.MaxPendingFiles) {
		t.trees[key] = tree
	}
}

func (t *smbTransfers) transfer(e *ProtocolEvent, o *smbOpen, c map[string]any, io *smbFileIO) {
	if o == nil || io == nil {
		return
	}
	o.last = t.now
	body, _ := c["Body"].(map[string]any)
	status := c["Status"]
	if c["Packet Name"] == "READ" {
		data, _ := body["Data"].([]byte)
		if (status == uint32(0) || status == uint32(smbBufferOverflow)) && len(data) > 0 {
			t.stream(e, o, "download").writeFrom(io.offset, data)
		}
		return
	}
	o.expect(io) // a related WRITE learns its file only now
	count, _ := body["Count"].(uint32)
	if status != uint32(0) || count == 0 || io.size == 0 {
		return
	}
	s := t.stream(e, o, "upload")
	if io.data == nil {
		s.abandon(fmt.Sprintf("unanswered write at offset %d exceeds buffer", io.offset))
		return
	}
	s.writeFrom(io.offset, io.data[:min(uint64(count), uint64(io.size))])
}

func (t *smbTransfers) stream(e *ProtocolEvent, o *smbOpen, direction string) *fileStream {
	if o.stream != nil {
		return o.stream
	}
	f := t.x.newFile(e, "smb2")
	if direction == "upload" {
		// The response confirming the first WRITE travels the other way.
		f.Source, f.Destination = f.Destination, f.Source
	} else {
		// A reader sees the size CREATE reported; a writer sets it.
		f.DeclaredSize = o.eof
	}
	f.Direction, f.Filename, f.URI = direction, o.name, o.name
	if o.share != "" {
		f.URI = o.share + `\` + o.name
	}
	o.stream = t.x.newStream(f)
	return o.stream
}

func (t *smbTransfers) close(e *ProtocolEvent, key smb2FileKey, status uint32, body map[string]any) {
	o := t.take(key)
	if o == nil || o.stream == nil {
		return
	}
	f, why := o.stream.f, ""
	f.EventID, f.Timestamp = e.ID, e.Timestamp
	flags, _ := body["Flags"].(uint16)
	eof, _ := body["End of File"].(uint64)
	switch {
	case status != 0:
		why = fmt.Sprintf("CLOSE failed with status 0x%08x", status)
	case flags&1 != 0 && eof <= math.MaxInt64:
		f.DeclaredSize = int64(eof)
	}
	t.finish(o, why)
}

func (t *smbTransfers) take(key smb2FileKey) *smbOpen {
	o := t.opens[key]
	if o != nil {
		delete(t.opens, key)
		t.x.opens.Add(-1)
	}
	return o
}

func (t *smbTransfers) abandon(key smb2FileKey, why string) {
	if o := t.take(key); o != nil && o.stream != nil {
		t.finish(o, why)
	}
}

func (t *smbTransfers) finish(o *smbOpen, why string) {
	o.stream.expected = o.extent
	t.x.emit(o.stream.finish(why))
}

func (t *smbTransfers) drop(why string, match func(smb2FileKey) bool) {
	for key := range t.opens {
		if match(key) {
			t.abandon(key, why)
		}
	}
	for key := range t.trees {
		if match(key) {
			delete(t.trees, key)
			t.x.trees.Add(-1)
		}
	}
}

// end gives back everything the connection holds.
func (t *smbTransfers) end(why string) {
	if t == nil {
		return
	}
	t.drop(why, func(smb2FileKey) bool { return true })
	t.x.free(t.held)
	t.held, t.done = 0, nil
}

// expect records how far a WRITE asked to extend the file. A file shorter
// than that at CLOSE is missing writes which failed or were never answered.
func (o *smbOpen) expect(io *smbFileIO) {
	if io.offset <= math.MaxInt64-uint64(io.size) {
		o.extent = max(o.extent, int64(io.offset)+int64(io.size))
	}
}
