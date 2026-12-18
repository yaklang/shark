package pcaputil

import (
	"encoding/binary"
	"time"
)

// SMB2 files are rebuilt from the wire bytes of each Direct TCP message, so
// extraction does not depend on decoded fields. A file needs an observed
// CREATE; READ responses and WRITE requests place data by FileId and offset,
// and CLOSE delivers it. Named pipes are skipped.
type smbFileTracker struct {
	pending map[smbOpKey]smbOp
	opens   map[smbFileKey]*smbOpen
	trees   map[smbTreeKey]smbTree
}

type smbOpKey struct{ flow, message uint64 }

type smbFileKey struct {
	flow uint64
	id   [16]byte
}

type smbTreeKey struct {
	flow, session uint64
	tree          uint32
}

type smbTree struct {
	share string
	pipe  bool
}

type smbOp struct {
	command uint16
	file    [16]byte
	offset  int64
	name    string
	tree    smbTreeKey
	last    time.Time
}

type smbOpen struct {
	name, share string
	eof         int64
	stream      *fileStream
	last        time.Time
}

const (
	smbTreeConnect = 0x03
	smbCreate      = 0x05
	smbClose       = 0x06
	smbRead        = 0x08
	smbWrite       = 0x09
	smbPending     = 0x00000103
)

var smbRelatedFile = [16]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}

func (x *fileExtractor) observeSMB2(a *binParser, e *ProtocolEvent) {
	if len(e.Raw) < 4+smb2HeaderSize || e.Raw[0] != 0 {
		return
	}
	x.mu.Lock()
	t := &x.smb
	if t.opens == nil {
		t.pending = make(map[smbOpKey]smbOp)
		t.opens = make(map[smbFileKey]*smbOpen)
		t.trees = make(map[smbTreeKey]smbTree)
	}
	var done []*File
	var last [16]byte // FileId of the previous command in a compound
	for msg := e.Raw[4:]; len(msg) >= smb2HeaderSize && binary.LittleEndian.Uint32(msg) == smb2Magic; {
		pdu := msg
		next := binary.LittleEndian.Uint32(msg[20:])
		if next != 0 {
			if next < smb2HeaderSize || uint64(next) > uint64(len(msg)) {
				break
			}
			pdu = msg[:next]
		}
		if f := x.smbCommand(e, msg, pdu, &last); f != nil {
			done = append(done, f)
		}
		if next == 0 {
			break
		}
		msg = msg[next:]
	}
	if e.Timestamp.Sub(x.lastSweep) > x.config.IdleTimeout/4 {
		x.lastSweep = e.Timestamp
		done = append(done, t.expire(e.Timestamp.Add(-x.config.IdleTimeout))...)
	}
	x.mu.Unlock()
	for _, f := range done {
		x.emit(a, f)
	}
}

// smbCommand handles one SMB2 header. data offsets are relative to the
// header, so h extends to the end of the message; pdu stops at NextCommand.
func (x *fileExtractor) smbCommand(e *ProtocolEvent, h, pdu []byte, last *[16]byte) *File {
	t := &x.smb
	flags := binary.LittleEndian.Uint32(h[16:])
	command := binary.LittleEndian.Uint16(h[12:])
	status := binary.LittleEndian.Uint32(h[8:])
	session := binary.LittleEndian.Uint64(h[40:])
	key := smbOpKey{e.FlowID, binary.LittleEndian.Uint64(h[24:])}
	tree := smbTreeKey{flow: e.FlowID, session: session}
	if flags&smb2FlagAsync == 0 {
		tree.tree = binary.LittleEndian.Uint32(h[36:])
	}
	body := pdu[smb2HeaderSize:]
	// A related command names the previous FileId with all ones. After a
	// CREATE request it stays unresolved until the CREATE response.
	fileID := func(at int) [16]byte {
		var id [16]byte
		copy(id[:], body[at:at+16])
		if id == smbRelatedFile && flags&smb2FlagRelated != 0 && *last != ([16]byte{}) {
			id = *last
		}
		if id != smbRelatedFile {
			*last = id
		}
		return id
	}
	if flags&smb2FlagResp == 0 {
		op := smbOp{command: command, tree: tree, last: e.Timestamp}
		switch {
		case command == smbTreeConnect && len(body) >= 8:
			op.name = smbString(h, binary.LittleEndian.Uint16(body[4:]), binary.LittleEndian.Uint16(body[6:]))
		case command == smbCreate && len(body) >= 48:
			op.name = smbString(h, binary.LittleEndian.Uint16(body[44:]), binary.LittleEndian.Uint16(body[46:]))
		case command == smbClose && len(body) >= 24:
			op.file = fileID(8)
		case command == smbRead && len(body) >= 32:
			op.file, op.offset = fileID(16), int64(binary.LittleEndian.Uint64(body[8:]))
		case command == smbWrite && len(body) >= 32:
			op.file, op.offset = fileID(16), int64(binary.LittleEndian.Uint64(body[8:]))
			at, n := int(binary.LittleEndian.Uint16(body[2:])), int(binary.LittleEndian.Uint32(body[4:]))
			if at >= smb2HeaderSize && n <= len(h)-at {
				x.smbData(e, op.file, op.offset, h[at:at+n], "upload")
			}
		default:
			return nil
		}
		if len(t.pending) < x.config.MaxPendingFiles {
			t.pending[key] = op
		}
		return nil
	}
	op, ok := t.pending[key]
	if !ok || op.command != command || status == smbPending {
		return nil
	}
	delete(t.pending, key)
	id := op.file
	if id == smbRelatedFile {
		id = *last
	}
	switch command {
	case smbTreeConnect:
		if status == 0 && len(body) >= 3 {
			t.trees[tree] = smbTree{share: op.name, pipe: body[2] == 2}
		}
	case smbCreate:
		if status != 0 || len(body) < 80 || len(t.opens) >= x.config.MaxPendingFiles {
			return nil
		}
		id = fileID(64)
		share := t.trees[op.tree]
		if share.pipe {
			return nil
		}
		t.opens[smbFileKey{e.FlowID, id}] = &smbOpen{name: op.name, share: share.share, eof: int64(binary.LittleEndian.Uint64(body[48:])), last: e.Timestamp}
	case smbRead:
		if status != 0 || len(body) < 8 {
			return nil
		}
		at, n := int(body[2]), int(binary.LittleEndian.Uint32(body[4:]))
		if at >= smb2HeaderSize && n <= len(h)-at {
			x.smbData(e, id, op.offset, h[at:at+n], "download")
		}
	case smbWrite:
		if o := t.opens[smbFileKey{e.FlowID, id}]; status != 0 && o != nil && o.stream != nil {
			o.stream.abandon("write failed")
		}
	case smbClose:
		k := smbFileKey{e.FlowID, id}
		o := t.opens[k]
		if o == nil {
			return nil
		}
		delete(t.opens, k)
		if o.stream == nil {
			return nil
		}
		if status == 0 && len(body) >= 56 && binary.LittleEndian.Uint16(body[2:])&1 != 0 {
			o.stream.f.DeclaredSize = int64(binary.LittleEndian.Uint64(body[48:]))
		}
		o.stream.f.EventID, o.stream.f.Timestamp = e.ID, e.Timestamp
		return o.stream.finish("")
	}
	return nil
}

func (x *fileExtractor) smbData(e *ProtocolEvent, id [16]byte, offset int64, data []byte, direction string) {
	o := x.smb.opens[smbFileKey{e.FlowID, id}]
	if o == nil || offset < 0 || len(data) == 0 {
		return
	}
	o.last = e.Timestamp
	if o.stream == nil {
		f := x.newFile(e, "smb2")
		f.Direction, f.Filename = direction, o.name
		f.URI = o.share + `\` + o.name
		if direction == "download" {
			// A reader sees the size CREATE reported; a writer sets it.
			f.DeclaredSize = o.eof
		}
		o.stream = x.newStream(f)
	}
	o.stream.writeAt(offset, data)
}

// expire drops state idle since before deadline, abandoning files with data.
func (t *smbFileTracker) expire(deadline time.Time) []*File {
	for k, op := range t.pending {
		if op.last.Before(deadline) {
			delete(t.pending, k)
		}
	}
	var out []*File
	for k, o := range t.opens {
		if o.last.Before(deadline) {
			delete(t.opens, k)
			if o.stream != nil {
				out = append(out, o.stream.finish("idle timeout before CLOSE"))
			}
		}
	}
	return out
}

func (t *smbFileTracker) flush(why string) []*File {
	var out []*File
	for k, o := range t.opens {
		delete(t.opens, k)
		if o.stream != nil {
			out = append(out, o.stream.finish(why))
		}
	}
	clear(t.pending)
	return out
}

func smbString(h []byte, offset, length uint16) string {
	start, end := int(offset), int(offset)+int(length)
	if length == 0 || start < smb2HeaderSize || end > len(h) {
		return ""
	}
	return smb2UTF16LE(h[start:end])
}
