package pcaputil

import (
	"bytes"
	"container/heap"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
	"math"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gopacket/gopacket/layers"
)

// File is one object carried by HTTP/1.x, SMB2, FTP-DATA or TFTP. Hashes
// cover Size bytes delivered in order from offset zero, after HTTP chunk and
// content decoding.
type File struct {
	Protocol string // "http", "smb2", "ftp" or "tftp"
	// Direction is "upload" (client to server) or "download".
	Direction   string
	CommunityID string // Community ID v1 of the connection carrying the bytes
	Transport   string
	// Source sends the file bytes; Destination receives them.
	Source, Destination string
	// FlowID is the flow of EventID. For FTP that is the control connection,
	// while CommunityID, Source and Destination describe the data connection.
	FlowID    uint64
	EventID   uint64 // the event which completed or abandoned the file
	Timestamp time.Time
	// Filename is what the peers called the file: a base name for HTTP, a path
	// for the others. Do not use it as a local path without sanitizing it.
	Filename string
	// URI is the HTTP request target or the SMB2 share and path.
	URI, Host string
	// ContentType is the type declared by HTTP; MIME is sniffed from the bytes.
	ContentType, MIME string
	// ContentEncoding names the HTTP content codings still applied to the
	// hashed bytes. It is empty for identity and decoded bodies.
	ContentEncoding string
	// DeclaredSize is the size announced by the protocol, -1 when unknown.
	DeclaredSize int64
	Size         int64
	Complete     bool
	// Incomplete says why Complete is false.
	Incomplete        string
	MD5, SHA1, SHA256 string
	// Content holds the bytes when no Writer is configured and the file fits
	// MaxContentBytes. ContentTruncated reports content that was not kept.
	Content          []byte
	ContentTruncated bool
	// Writer is what FileExtraction.Writer returned for this file. It has been
	// closed if it is an io.Closer.
	Writer io.Writer
}

// FileExtraction bounds file reconstruction. Zero values select defaults.
type FileExtraction struct {
	// MaxContentBytes keeps up to this many bytes per file in File.Content.
	// Zero keeps hashes only.
	MaxContentBytes int
	// MaxBufferedBytes bounds kept content, out-of-order SMB2 data and SMB2
	// writes awaiting their response across all files in flight. Default 64 MiB
	// or the parser's MaxBufferedBytes, whichever is smaller.
	MaxBufferedBytes int64
	// MaxPendingFiles bounds open SMB2 files, and separately SMB2 tree
	// connects, across all connections. Default 4096.
	MaxPendingFiles int
	// IdleTimeout abandons an SMB2 file which its connection has not read or
	// written for this much capture time. A file also ends with its connection.
	// Default two minutes.
	IdleTimeout time.Duration
	// MaxDecodedBytes stops gzip/deflate decoding of one HTTP body. Default 64 MiB.
	MaxDecodedBytes int64
	// RawEncoding hashes HTTP bodies as sent instead of decoding gzip/deflate.
	RawEncoding bool
	// Writer, when set, receives each file's bytes in order instead of
	// Content. It is called before the first byte with a copy of the metadata
	// known so far; nil discards the content. A Closer is closed before
	// delivery, which returns the writer in File.Writer.
	// Different files may be written concurrently; Write must not retain p.
	Writer func(*File) io.Writer
}

// WithOnFile reconstructs files and delivers each one when it completes or is
// abandoned. Calls are serialized and h owns the File; with several handlers
// each gets its own. Empty files are not reported. It also turns on FTP and
// port 69 TFTP assembly, up to 16 MiB per file, unless they are configured or
// port 69 is assigned with WithProtocolDecodeAs. Protocol events look the same
// as without it.
func WithOnFile(h func(*File)) CaptureOption {
	return func(c *CaptureConfig) error {
		if h == nil {
			return fmt.Errorf("file callback is nil")
		}
		c.fileExtractor().handlers = append(c.fileExtractor().handlers, h)
		return nil
	}
}

// WithFileExtraction configures the limits used by WithOnFile. It does nothing
// on its own.
func WithFileExtraction(config FileExtraction) CaptureOption {
	return func(c *CaptureConfig) error {
		if config.MaxContentBytes < 0 || config.MaxBufferedBytes < 0 || config.MaxPendingFiles < 0 || config.IdleTimeout < 0 || config.MaxDecodedBytes < 0 {
			return fmt.Errorf("file extraction limits must not be negative")
		}
		c.fileExtractor().config = config
		return nil
	}
}

func (c *CaptureConfig) fileExtractor() *fileExtractor {
	if c.files == nil {
		c.files = &fileExtractor{}
	}
	return c.files
}

const (
	fileSniffBytes = 512
	// Out-of-order data is charged for its bookkeeping too, and one file may
	// not hold more pieces than this however small they are.
	fileChunkOverhead = 64
	maxFileChunks     = 4096
)

// fileExtractor is shared by all flows. Everything a file needs while it is
// in flight belongs to its flow, which one worker feeds at a time; only
// counters and delivery are shared.
type fileExtractor struct {
	config       FileExtraction
	handlers     []func(*File)
	a            *binParser
	buffered     atomic.Int64
	opens, trees atomic.Int64
	deliver      sync.Mutex
	// Assembly the caller did not ask for must not show in protocol events.
	hideFTP, hideTFTP bool
}

// active returns nil unless a WithOnFile handler can receive the files.
func (x *fileExtractor) active() *fileExtractor {
	if x == nil || len(x.handlers) == 0 {
		return nil
	}
	return x
}

// prepare fills in defaults, all within the parser's own memory budget, and
// turns on the FTP and TFTP assembly the caller has not configured.
func (x *fileExtractor) prepare(config *BinParserConfig, port69 string) {
	c := &x.config
	if c.MaxBufferedBytes == 0 {
		c.MaxBufferedBytes = min(64<<20, int64(config.MaxBufferedBytes))
	}
	if c.MaxPendingFiles == 0 {
		c.MaxPendingFiles = 4096
	}
	if c.IdleTimeout == 0 {
		c.IdleTimeout = 2 * time.Minute
	}
	if c.MaxDecodedBytes == 0 {
		c.MaxDecodedBytes = 64 << 20
	}
	if config.FTPFileBytesLimit == 0 {
		x.hideFTP = true
		config.FTPFileBytesLimit = min(16<<20, config.MaxBufferedBytes/2)
	}
	if config.TFTPFileBytesLimit == 0 && port69 == "" {
		x.hideTFTP = true
		config.TFTPFilePort, config.TFTPFileBytesLimit = 69, min(MaxTFTPFileBytes, config.MaxBufferedBytes)
	}
}

func (e *ProtocolEvent) accepted() bool {
	return e.Status == "decoded" || e.Status == "deferred"
}

// observeFiles feeds HTTP and SMB2 messages to the extractor before their
// event is delivered. Nothing of e is retained.
func (f *binFlow) observeFiles(e *ProtocolEvent) {
	x := f.a.files
	if x == nil || e.Protocol != "http" && e.Protocol != "smb2" {
		return
	}
	if e.ID == 0 {
		e.ID = f.a.ids.Add(1)
	}
	if e.Protocol == "http" {
		x.observeHTTP(f, e)
	} else if f.smb2 != nil && f.smb2.transfers != nil {
		f.smb2.transfers.observe(e)
	}
}

// closeFiles abandons every file the flow still has in flight.
func (f *binFlow) closeFiles(why string) {
	if f.a.files == nil {
		return
	}
	for dir := range f.directions {
		f.finishHTTPFile(f.directions[dir].http, why)
	}
	if f.smb2 != nil {
		f.smb2.transfers.end(why)
	}
	f.httpTargets = nil
}

// observeAssembled delivers the files FTP and TFTP assembly attached to e.
func (x *fileExtractor) observeAssembled(e *ProtocolEvent) {
	body, ok := e.Session["File Bytes"].([]byte)
	if !ok {
		return
	}
	switch e.Protocol {
	case "ftp":
		x.observeFTP(e, body)
	case "tftp":
		x.observeTFTP(e, body)
	}
}

func (x *fileExtractor) observeFTP(e *ProtocolEvent, body []byte) {
	f := x.newFile(e, "ftp")
	f.Transport = "tcp"
	f.Filename, _ = e.Session["Filename"].(string)
	f.Direction, _ = e.Session["File Transfer"].(string)
	f.Source, _ = e.Session["FTP File Source"].(string)
	f.Destination, _ = e.Session["FTP File Destination"].(string)
	x.deliverAssembled(e, f, body)
	if x.hideFTP {
		hideSession(e, "File Bytes", "Filename", "File Byte Count", "File SHA256", "File Transfer", "File Request ID", "File Byte Source",
			"FTP Command", "FTP Completion Code", "FTP File Content Type", "FTP File Source", "FTP File Destination", "FTP File Protected", "FTP File Sources")
	}
}

func (x *fileExtractor) observeTFTP(e *ProtocolEvent, body []byte) {
	f := x.newFile(e, "tftp")
	f.Filename, _ = e.Session["Filename"].(string)
	f.Direction = e.applicationObjectDirection
	// The final ACK travels from the receiver back to the sender.
	f.Source, f.Destination = e.Destination, e.Source
	x.deliverAssembled(e, f, body)
	if x.hideTFTP {
		e.applicationObjectDirection = ""
		hideSession(e, "File Bytes", "File Byte Count", "File SHA256", "File Request ID", "File Request Packets",
			"File Negotiation ID", "File Negotiation Packets", "File Sources")
	}
}

func (x *fileExtractor) deliverAssembled(e *ProtocolEvent, f *File, body []byte) {
	if len(body) == 0 {
		return
	}
	f.CommunityID = eventCommunityID(f.Transport, f.Source, f.Destination)
	if e.announcedFileSize != nil {
		f.DeclaredSize = *e.announcedFileSize
	}
	s := x.newStream(f)
	s.Write(body)
	x.emit(s.finish(""))
}

func hideSession(e *ProtocolEvent, keys ...string) {
	for _, key := range keys {
		delete(e.Session, key)
		delete(e.semanticFields, key)
	}
}

func (x *fileExtractor) newFile(e *ProtocolEvent, protocol string) *File {
	return &File{
		Protocol: protocol, Transport: e.Transport, Source: e.Source, Destination: e.Destination,
		CommunityID: eventCommunityID(e.Transport, e.Source, e.Destination),
		FlowID:      e.FlowID, EventID: e.ID, Timestamp: e.Timestamp, DeclaredSize: -1,
	}
}

// emit hands every handler a File of its own.
func (x *fileExtractor) emit(f *File) {
	x.deliver.Lock()
	defer x.deliver.Unlock()
	last := len(x.handlers) - 1
	for _, h := range x.handlers[:last] {
		owned := *f
		owned.Content = bytes.Clone(f.Content)
		x.call(h, &owned)
	}
	x.call(x.handlers[last], f)
}

func (x *fileExtractor) call(h func(*File), f *File) {
	defer x.contain("file callback")
	h(f)
}

// contain is deferred around user code: a panic is reported like that of any
// other protocol callback and stops nothing else.
func (x *fileExtractor) contain(what string) {
	if p := recover(); p != nil {
		x.a.panics.Add(1)
		x.a.err.CompareAndSwap(nil, &binParserError{fmt.Errorf("%s panic: %v", what, p)})
	}
}

func (x *fileExtractor) reserve(n int64) bool {
	for {
		held := x.buffered.Load()
		if n > x.config.MaxBufferedBytes-held {
			return false
		}
		if x.buffered.CompareAndSwap(held, held+n) {
			return true
		}
	}
}

func (x *fileExtractor) free(n int64) { x.buffered.Add(-n) }

// admit takes one of limit slots.
func admit(used *atomic.Int64, limit int) bool {
	if used.Add(1) > int64(limit) {
		used.Add(-1)
		return false
	}
	return true
}

func eventCommunityID(transport, source, destination string) string {
	src, err := netip.ParseAddrPort(source)
	if err != nil {
		return ""
	}
	dst, err := netip.ParseAddrPort(destination)
	if err != nil {
		return ""
	}
	proto := layers.IPProtocolTCP
	if transport == "udp" {
		proto = layers.IPProtocolUDP
	}
	return CommunityID(proto, src.Addr(), dst.Addr(), src.Port(), dst.Port())
}

// fileStream hashes bytes in offset order. Data ahead of the next offset is
// buffered within MaxBufferedBytes; anything that cannot be placed makes the
// file incomplete instead of failing the capture.
type fileStream struct {
	x                 *fileExtractor
	f                 *File
	md5, sha1, sha256 hash.Hash
	sniff             []byte
	opened            bool
	content           []byte
	next              int64
	expected          int64 // the writer meant to reach this offset
	ahead             fileChunks
	gap               string
}

type fileChunk struct {
	offset int64
	data   []byte
}

func (c fileChunk) cost() int64 { return int64(len(c.data)) + fileChunkOverhead }

// fileChunks is a min-heap by offset.
type fileChunks []fileChunk

func (h fileChunks) Len() int           { return len(h) }
func (h fileChunks) Less(i, j int) bool { return h[i].offset < h[j].offset }
func (h fileChunks) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *fileChunks) Push(c any)        { *h = append(*h, c.(fileChunk)) }
func (h *fileChunks) Pop() any {
	last := len(*h) - 1
	c := (*h)[last]
	(*h)[last] = fileChunk{} // do not pin the data
	*h = (*h)[:last]
	if last == 0 {
		*h = nil
	}
	return c
}

func (x *fileExtractor) newStream(f *File) *fileStream {
	return &fileStream{x: x, f: f, md5: md5.New(), sha1: sha1.New(), sha256: sha256.New()}
}

// Write consumes the bytes at the next offset.
func (s *fileStream) Write(p []byte) (int, error) {
	if len(p) == 0 || s.gap != "" {
		return len(p), nil
	}
	if int64(len(p)) > math.MaxInt64-s.next {
		s.abandon("file exceeds the largest offset")
		return len(p), nil
	}
	s.md5.Write(p)
	s.sha1.Write(p)
	s.sha256.Write(p)
	if n := min(len(p), fileSniffBytes-len(s.sniff)); n > 0 {
		s.sniff = append(s.sniff, p[:n]...)
	}
	s.next += int64(len(p))
	s.keep(p)
	return len(p), nil
}

func (s *fileStream) keep(p []byte) {
	limit := s.x.config.MaxContentBytes
	switch {
	case s.f.ContentTruncated:
	case s.x.config.Writer != nil:
		s.f.ContentTruncated = !s.forward(p)
	case limit == 0:
	case len(p) > limit-len(s.content) || !s.x.reserve(int64(len(p))):
		s.x.free(int64(len(s.content)))
		s.content = nil
		s.f.ContentTruncated = true
	default:
		s.content = append(s.content, p...)
	}
}

// forward passes p to the user's writer and reports whether it took it.
func (s *fileStream) forward(p []byte) (ok bool) {
	defer s.x.contain("file writer")
	if !s.opened {
		s.opened = true
		known := *s.f // s.f still changes while the user holds this one
		s.f.Writer = s.x.config.Writer(&known)
	}
	if s.f.Writer == nil {
		return true
	}
	_, err := s.f.Writer.Write(p)
	return err == nil
}

func (s *fileStream) closeWriter() (ok bool) {
	c, closes := s.f.Writer.(io.Closer)
	if !closes {
		return true
	}
	defer s.x.contain("file writer")
	return c.Close() == nil
}

// writeFrom places p at an offset taken from the wire.
func (s *fileStream) writeFrom(offset uint64, p []byte) {
	if offset > math.MaxInt64-uint64(len(p)) {
		s.abandon(fmt.Sprintf("offset %d is out of range", offset))
		return
	}
	s.writeAt(int64(offset), p)
}

// writeAt places p at offset, hashing whatever becomes contiguous. The end
// of p must be a valid offset.
func (s *fileStream) writeAt(offset int64, p []byte) {
	if s.gap != "" || len(p) == 0 {
		return
	}
	if offset > s.next {
		s.hold(fileChunk{offset, p})
		return
	}
	s.advance(offset, p)
	for len(s.ahead) > 0 && s.ahead[0].offset <= s.next {
		c := heap.Pop(&s.ahead).(fileChunk)
		s.x.free(c.cost())
		s.advance(c.offset, c.data)
	}
}

// advance writes what p adds beyond the next offset. The rest was
// retransmitted or read again.
func (s *fileStream) advance(offset int64, p []byte) {
	if known := s.next - offset; known < int64(len(p)) {
		s.Write(p[known:])
	}
}

func (s *fileStream) hold(c fileChunk) {
	if len(s.ahead) >= maxFileChunks || !s.x.reserve(c.cost()) {
		s.abandon(fmt.Sprintf("out-of-order data at offset %d exceeds buffer", c.offset))
		return
	}
	c.data = bytes.Clone(c.data)
	heap.Push(&s.ahead, c)
}

func (s *fileStream) abandon(why string) {
	if s.gap == "" {
		s.gap = why
	}
	for _, c := range s.ahead {
		s.x.free(c.cost())
	}
	s.ahead = nil
}

// finish completes the File. why is a protocol reason for incompleteness.
func (s *fileStream) finish(why string) *File {
	f := s.f
	if len(s.ahead) > 0 {
		s.abandon(fmt.Sprintf("missing bytes at offset %d", s.next))
	}
	switch {
	case why != "":
	case s.gap != "":
		why = s.gap
	case s.next < s.expected:
		why = fmt.Sprintf("%d of %d written bytes were accepted", s.next, s.expected)
	case f.DeclaredSize >= 0 && f.DeclaredSize != s.next:
		why = fmt.Sprintf("%d of %d declared bytes", s.next, f.DeclaredSize)
	}
	f.Size, f.Complete, f.Incomplete = s.next, why == "", why
	if s.next > 0 {
		f.MD5 = hex.EncodeToString(s.md5.Sum(nil))
		f.SHA1 = hex.EncodeToString(s.sha1.Sum(nil))
		f.SHA256 = hex.EncodeToString(s.sha256.Sum(nil))
		f.MIME = sniffMIME(s.sniff)
	}
	if !s.closeWriter() {
		f.ContentTruncated = true
	}
	s.x.free(int64(len(s.content)))
	f.Content, s.content = s.content, nil
	return f
}

// sniffMIME adds executable and archive signatures that the WHATWG sniffer
// leaves as application/octet-stream.
func sniffMIME(b []byte) string {
	for _, m := range fileMagic {
		if bytes.HasPrefix(b, []byte(m[0])) {
			return m[1]
		}
	}
	t, _, _ := strings.Cut(http.DetectContentType(b), ";")
	return t
}

var fileMagic = [][2]string{
	{"MZ", "application/x-dosexec"},
	{"\x7fELF", "application/x-elf"},
	{"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "application/x-ole-storage"},
	{"7z\xbc\xaf\x27\x1c", "application/x-7z-compressed"},
	{"MSCF", "application/vnd.ms-cab-compressed"},
	{"\xcf\xfa\xed\xfe", "application/x-mach-binary"},
	{"\xfe\xed\xfa\xcf", "application/x-mach-binary"},
}
