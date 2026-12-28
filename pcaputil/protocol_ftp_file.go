package pcaputil

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"mime"
	"path/filepath"
	"time"
)

const MaxFTPFileBytes = 64 << 20

// WithProtocolFTPFileAssembly selects bounded observed RETR/STOR file
// assembly. A file is exposed only after both a matching 226/250 completion
// reply and gap-free data stream closure.
func WithProtocolFTPFileAssembly(maximum int) CaptureOption {
	return func(c *CaptureConfig) error {
		if maximum < 1 || maximum > MaxFTPFileBytes {
			return fmt.Errorf("FTP file assembly requires 1..67108864 bytes")
		}
		if c.binParserConfig == nil {
			c.binParserConfig = &BinParserConfig{}
		}
		c.binParserConfig.FTPFileBytesLimit = maximum
		return nil
	}
}

// WithSessionFTPFileAssembly selects the same finite FTP file profile.
func WithSessionFTPFileAssembly(maximum int) ProtocolSessionOption {
	return func(s *captureSession) error {
		if maximum < 1 || maximum > MaxFTPFileBytes {
			return fmt.Errorf("FTP file assembly requires 1..67108864 bytes")
		}
		s.f.a.config.FTPFileBytesLimit = maximum
		return nil
	}
}

type ftpFileTransfer struct {
	id, control                   uint64
	command, filename, direction  string
	body                          []byte
	nextOffset                    uint64
	packetRefs                    []PacketReference
	parents                       []uint64
	sources                       []map[string]any
	source, destination, byteKind string
	protected                     bool

	dataBound          bool
	dataClosed         bool
	dataCleanFIN       bool
	controlDone        bool
	completionCode     int
	completionID       uint64
	controlTCPFlowID   uint64
	controlDirection   int
	controlSource      string
	controlDestination string
	controlDomain      CaptureDomain
	controlTimestamp   time.Time
	controlByteSource  ByteSource
}

func cloneFTPByteSource(src ByteSource) ByteSource {
	out := src
	out.ParentPDUs = append([]uint64(nil), src.ParentPDUs...)
	out.PacketRefs = append([]PacketReference(nil), src.PacketRefs...)
	if src.CompletedIn != nil {
		completed := *src.CompletedIn
		out.CompletedIn = &completed
	}
	return out
}

func (f *binFlow) startFTPFileTransferLocked(e *ProtocolEvent, command, filename string) {
	a := f.a
	if a.config.FTPFileBytesLimit == 0 || command != "RETR" && command != "STOR" {
		return
	}
	if a.ftpFiles == nil {
		a.ftpFiles = make(map[uint64]*ftpFileTransfer)
	}
	if len(a.ftpFiles) >= min(256, sessionCollectionLimit(a.budget.MaxCollectionElements)) {
		return
	}
	a.abortFTPFileLocked(e.ID)
	direction := "download"
	if command == "STOR" {
		direction = "upload"
	}
	a.ftpFiles[e.ID] = &ftpFileTransfer{
		id: e.ID, control: f.id, command: command, filename: filename,
		direction: direction, protected: f.ftp.dataProtected,
	}
}

func (a *binParser) appendFTPFileChunk(e *ProtocolEvent, binding *ftpDataBinding) {
	if binding == nil || a.config.FTPFileBytesLimit == 0 || len(e.Raw) == 0 {
		return
	}
	a.ftpMu.Lock()
	defer a.ftpMu.Unlock()
	state := a.ftpFiles[binding.transfer]
	if state == nil {
		return
	}
	if len(state.sources) >= a.budget.MaxCollectionElements ||
		len(state.packetRefs) >= a.budget.MaxCollectionElements ||
		len(state.parents) >= a.budget.MaxCollectionElements {
		a.abortFTPFileLocked(binding.transfer)
		return
	}
	offset, ok := ftpFileUint64(e.Session["Stream Offset"])
	if !ok || offset != state.nextOffset {
		a.abortFTPFileLocked(binding.transfer)
		return
	}
	if len(e.Raw) > a.config.FTPFileBytesLimit-len(state.body) || a.ftpFileBytes+int64(len(e.Raw)) > int64(a.config.MaxBufferedBytes/2) {
		a.abortFTPFileLocked(binding.transfer)
		return
	}
	fileOffset := len(state.body)
	state.body = append(state.body, e.Raw...)
	state.nextOffset += uint64(len(e.Raw))
	if state.source == "" {
		state.source, state.destination = e.Source, e.Destination
	}
	if state.byteKind == "" || e.SourceBytes.Kind == "decrypted" {
		state.byteKind = e.SourceBytes.Kind
	}
	for _, ref := range e.SourceBytes.PacketRefs {
		if !packetReferenceContains(state.packetRefs, ref) {
			state.packetRefs = append(state.packetRefs, ref)
		}
	}
	numbers := make([]uint64, 0, len(e.SourceBytes.PacketRefs))
	for _, ref := range e.SourceBytes.PacketRefs {
		numbers = append(numbers, ref.Number)
	}
	state.sources = append(state.sources, map[string]any{
		"Event ID":       e.ID,
		"File Offset":    fileOffset,
		"Length":         len(e.Raw),
		"Packet Numbers": numbers,
	})
	if e.ID != 0 && !containsProtocolObjectUint64(state.parents, e.ID) {
		state.parents = append(state.parents, e.ID)
	}
	a.ftpFileBytes += int64(len(e.Raw))
}

func (a *binParser) populateFTPFileSessionLocked(state *ftpFileTransfer, e *ProtocolEvent, code int) bool {
	if state == nil || e == nil {
		return false
	}
	if code != 226 && code != 250 || len(state.body) == 0 || state.nextOffset != uint64(len(state.body)) {
		return false
	}
	filename := state.filename
	if filename == "" {
		filename = "ftp-object"
	}
	contentType := mime.TypeByExtension(filepath.Ext(filename))
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	parent := append([]uint64(nil), state.parents...)
	if state.id != 0 && !containsProtocolObjectUint64(parent, state.id) {
		parent = append(parent, state.id)
	}
	if state.completionID != 0 && state.completionID != e.ID && !containsProtocolObjectUint64(parent, state.completionID) {
		parent = append(parent, state.completionID)
	}
	sum := sha256.Sum256(state.body)
	source := ByteSource{
		Kind:       state.byteKind,
		SHA256:     hex.EncodeToString(sum[:]),
		ParentPDUs: parent,
		PacketRefs: append([]PacketReference(nil), state.packetRefs...),
	}
	if source.Kind == "" {
		source.Kind = "reassembled"
	}
	if len(source.PacketRefs) > 0 {
		completed := source.PacketRefs[len(source.PacketRefs)-1]
		source.CompletedIn = &completed
	}
	body := bytes.Clone(state.body)
	e.Session["File Bytes"] = body
	e.Session["Filename"] = filename
	e.Session["File Byte Count"] = len(body)
	e.Session["File SHA256"] = source.SHA256
	e.Session["File Transfer"] = state.direction
	e.Session["File Request ID"] = state.id
	e.Session["File Byte Source"] = source
	e.Session["FTP Command"] = state.command
	e.Session["FTP Completion Code"] = code
	e.Session["FTP File Content Type"] = contentType
	e.Session["FTP File Source"] = state.source
	e.Session["FTP File Destination"] = state.destination
	e.Session["FTP File Protected"] = state.protected
	e.Session["FTP File Sources"] = cloneSessionValue(state.sources)
	return true
}

func (a *binParser) hasPendingFTPEndpointLocked(transfer uint64) bool {
	if transfer == 0 {
		return false
	}
	for _, b := range a.ftpEndpoints {
		if b.transfer == transfer && !b.ambiguous {
			return true
		}
	}
	return false
}

func (a *binParser) onFTPControlCompletionLocked(f *binFlow, dir int, transfer uint64, e *ProtocolEvent, code int) {
	if transfer == 0 || e == nil {
		return
	}
	state := a.ftpFiles[transfer]
	if state == nil {
		return
	}
	if code != 226 && code != 250 {
		a.abortFTPFileLocked(transfer)
		return
	}
	if state.dataClosed {
		if state.dataCleanFIN {
			a.populateFTPFileSessionLocked(state, e, code)
		}
		a.abortFTPFileLocked(transfer)
		return
	}
	if !state.dataBound && !a.hasPendingFTPEndpointLocked(transfer) {
		a.abortFTPFileLocked(transfer)
		return
	}
	if e.ID == 0 {
		e.ID = a.ids.Add(1)
	}
	src, dst := e.Source, e.Destination
	if src == "" && dst == "" && f != nil && dir >= 0 && dir < 2 {
		src, dst = f.endpoints[dir], f.endpoints[1-dir]
	}
	domain := e.Domain
	if f != nil && domain == (CaptureDomain{}) {
		domain = f.domain
	}
	tcpFlowID := e.TCPFlowID
	if tcpFlowID == 0 && f != nil && f.transportFlow != nil {
		tcpFlowID = f.transportFlow.Index
	}
	e.Session["Data Transfer ID"] = state.id
	e.Session["File Completion Deferred"] = true
	state.controlDone = true
	state.completionCode = code
	state.completionID = e.ID
	state.controlTCPFlowID = tcpFlowID
	state.controlDirection = dir
	state.controlSource = src
	state.controlDestination = dst
	state.controlDomain = domain
	state.controlTimestamp = e.Timestamp
	state.controlByteSource = cloneFTPByteSource(e.SourceBytes)
}

func (a *binParser) completeFTPDataFlow(transfer uint64, cleanFIN bool, closeTS time.Time) *ProtocolEvent {
	if transfer == 0 || a.config.FTPFileBytesLimit == 0 {
		return nil
	}
	a.ftpMu.Lock()
	defer a.ftpMu.Unlock()
	state := a.ftpFiles[transfer]
	if state == nil {
		return nil
	}
	if !cleanFIN {
		a.abortFTPFileLocked(transfer)
		return nil
	}
	state.dataClosed = true
	state.dataCleanFIN = true
	if !state.controlDone {
		return nil
	}
	ts := state.controlTimestamp
	if closeTS.After(ts) {
		ts = closeTS
	}
	ev := &ProtocolEvent{
		ID:            a.ids.Add(1),
		Domain:        state.controlDomain,
		SourceBytes:   cloneFTPByteSource(state.controlByteSource),
		Profile:       "ftp-observed-file-transfer",
		Admission:     "observed-control-reply-and-data-eof",
		Completeness:  "transaction",
		TransactionID: state.id,
		ResponseTo:    state.id,
		FlowID:        state.control,
		TCPFlowID:     state.controlTCPFlowID,
		Timestamp:     ts,
		Transport:     "tcp",
		Source:        state.controlSource,
		Destination:   state.controlDestination,
		Protocol:      "ftp",
		Direction:     state.controlDirection,
		Status:        "decoded",
		Session: map[string]any{
			"Packet Name":              "File",
			"Role":                     "reply",
			"Reply Code":               state.completionCode,
			"In Reply To":              state.command,
			"Data Transfer ID":         state.id,
			"Completion Reply PDU":     state.completionID,
			"File Completion Deferred": true,
		},
	}
	if !a.populateFTPFileSessionLocked(state, ev, state.completionCode) {
		a.abortFTPFileLocked(transfer)
		return nil
	}
	ev.Summary = fmt.Sprintf("FTP FILE %s %s · %d bytes", state.command, ev.Session["Filename"], ev.Session["File Byte Count"])
	ev.semanticFields = cloneSession(ev.Session)
	a.abortFTPFileLocked(transfer)
	return ev
}

func (f *binFlow) finishFTPDataClose(reason TrafficFlowCloseReason) {
	if f.ftpData == nil {
		return
	}
	b := f.ftpData
	f.ftpData = nil
	cleanFIN := reason == TrafficFlowCloseReason_FIN &&
		!f.directions[0].stopped && !f.directions[1].stopped &&
		len(f.directions[0].buffer) == 0 && len(f.directions[1].buffer) == 0 &&
		(f.transportFlow == nil || !f.transportFlow.HasPendingGaps())
	if f.tls != nil {
		if f.tls.child == nil ||
			f.plaintextGap[0] || f.plaintextGap[1] ||
			f.tls.child.directions[0].stopped || f.tls.child.directions[1].stopped ||
			len(f.tls.handshake[0]) != 0 || len(f.tls.handshake[1]) != 0 ||
			f.tls.alertPending[0] || f.tls.alertPending[1] {
			cleanFIN = false
		}
		if f.tls.child != nil {
			f.tls.child.ftpData = nil
		}
	}
	ts := f.directions[0].ts
	if f.directions[1].ts.After(ts) {
		ts = f.directions[1].ts
	}
	if ev := f.a.completeFTPDataFlow(b.transfer, cleanFIN, ts); ev != nil {
		f.a.messages.Add(1)
		f.a.decoded.Add(1)
		f.a.emit(ev)
	}
}

func (a *binParser) abortFTPFileLocked(transfer uint64) {
	state := a.ftpFiles[transfer]
	if state == nil {
		return
	}
	a.ftpFileBytes -= int64(len(state.body))
	delete(a.ftpFiles, transfer)
}

func (a *binParser) abortFTPFilesForControl(control uint64) {
	for transfer, state := range a.ftpFiles {
		if state.control == control {
			if state.controlDone && state.dataBound && !state.dataClosed {
				continue
			}
			a.abortFTPFileLocked(transfer)
		}
	}
}

func containsProtocolObjectUint64(values []uint64, want uint64) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func ftpFileUint64(value any) (uint64, bool) {
	switch value := value.(type) {
	case uint64:
		return value, true
	case uint32:
		return uint64(value), true
	case uint:
		return uint64(value), true
	case int:
		return uint64(value), value >= 0
	case int64:
		return uint64(value), value >= 0
	default:
		return 0, false
	}
}
