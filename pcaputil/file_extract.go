package pcaputil

import (
	"bytes"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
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
	FlowID              uint64
	EventID             uint64 // the event which completed or abandoned the file
	Timestamp           time.Time
	Filename            string
	// URI is the HTTP request target or the SMB2 share and path.
	URI, Host string
	// ContentType is the type declared by HTTP; MIME is sniffed from the bytes.
	ContentType, MIME string
	// ContentEncoding names an HTTP Content-Encoding still applied to the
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
}

// FileExtraction bounds file reconstruction. Zero values select defaults.
type FileExtraction struct {
	// MaxContentBytes keeps up to this many bytes per file in File.Content.
	// Zero keeps hashes only.
	MaxContentBytes int
	// MaxBufferedBytes bounds kept content and out-of-order SMB2 data across
	// all files in flight. Default 64 MiB.
	MaxBufferedBytes int64
	// MaxPendingFiles bounds SMB2 opens and outstanding operations. Default 4096.
	MaxPendingFiles int
	// IdleTimeout abandons an SMB2 file after this much capture time without
	// traffic. Default two minutes.
	IdleTimeout time.Duration
	// MaxDecodedBytes stops gzip/deflate decoding of one HTTP body. Default 64 MiB.
	MaxDecodedBytes int64
	// RawEncoding hashes HTTP bodies as sent instead of decoding gzip/deflate.
	RawEncoding bool
	// Writer, when set, receives each file's bytes in order instead of
	// Content. It is called before the first byte with the metadata known so
	// far; nil discards the content. A Closer is closed before delivery.
	// Different files may be written concurrently; Write must not retain p.
	Writer func(*File) io.Writer
}

// WithOnFile reconstructs files and delivers each one when it completes or is
// abandoned. Calls are serialized and h owns the File. Enabling it also turns
// on FTP (16 MiB) and port 69 TFTP assembly unless configured otherwise.
func WithOnFile(h func(*File)) CaptureOption {
	return func(c *CaptureConfig) error {
		if h == nil {
			return fmt.Errorf("file callback is nil")
		}
		c.fileExtractor().handlers = append(c.fileExtractor().handlers, h)
		return nil
	}
}

// WithFileExtraction configures the limits used by WithOnFile.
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

const fileSniffBytes = 512

type fileExtractor struct {
	config   FileExtraction
	handlers []func(*File)
	buffered atomic.Int64
	deliver  sync.Mutex

	mu          sync.Mutex
	ftpSizes    map[uint64]int64
	requests    map[uint64]httpFileRequest
	requestRing []uint64
	smb         smbFileTracker
	lastSweep   time.Time
}

func (x *fileExtractor) prepare(config *BinParserConfig) {
	c := &x.config
	if c.MaxBufferedBytes == 0 {
		c.MaxBufferedBytes = 64 << 20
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
		config.FTPFileBytesLimit = 16 << 20
	}
	if config.TFTPFileBytesLimit == 0 {
		config.TFTPFilePort, config.TFTPFileBytesLimit = 69, MaxTFTPFileBytes
	}
}

// observe runs before an event is delivered; it never retains e or e.Raw.
func (x *fileExtractor) observe(a *binParser, e *ProtocolEvent) {
	switch e.Protocol {
	case "http":
		x.observeHTTP(a, e)
	case "smb2":
		x.observeSMB2(a, e)
	case "ftp":
		if body, ok := e.Session["File Bytes"].([]byte); ok {
			x.observeFTP(a, e, body)
		} else if code, _ := e.Session["Reply Code"].(int); code == 150 || code == 125 {
			x.observeFTPSize(e)
		}
	case "tftp":
		if body, ok := e.Session["File Bytes"].([]byte); ok {
			x.observeTFTP(a, e, body)
		}
	}
}

func (x *fileExtractor) observeFTP(a *binParser, e *ProtocolEvent, body []byte) {
	f := x.newFile(e, "ftp")
	f.Transport = "tcp"
	f.Filename, _ = e.Session["Filename"].(string)
	f.Direction, _ = e.Session["File Transfer"].(string)
	f.Source, _ = e.Session["FTP File Source"].(string)
	f.Destination, _ = e.Session["FTP File Destination"].(string)
	f.CommunityID = eventCommunityID(f.Transport, f.Source, f.Destination)
	x.mu.Lock()
	if n, ok := x.ftpSizes[e.FlowID]; ok {
		f.DeclaredSize = n
		delete(x.ftpSizes, e.FlowID)
	}
	x.mu.Unlock()
	s := x.newStream(f)
	s.Write(body)
	x.emit(a, s.finish(""))
}

// observeFTPSize keeps the size announced as "(N bytes)" by a 150 reply
// until the transfer on the same control connection completes.
func (x *fileExtractor) observeFTPSize(e *ProtocolEvent) {
	_, text, _ := strings.Cut(string(e.Raw), "(")
	text, _, ok := strings.Cut(text, " bytes)")
	n, err := strconv.ParseInt(text, 10, 64)
	x.mu.Lock()
	defer x.mu.Unlock()
	delete(x.ftpSizes, e.FlowID)
	if !ok || err != nil || n < 0 || len(x.ftpSizes) >= x.config.MaxPendingFiles {
		return
	}
	if x.ftpSizes == nil {
		x.ftpSizes = make(map[uint64]int64)
	}
	x.ftpSizes[e.FlowID] = n
}

func (x *fileExtractor) observeTFTP(a *binParser, e *ProtocolEvent, body []byte) {
	f := x.newFile(e, "tftp")
	f.Filename, _ = e.Session["Filename"].(string)
	f.Direction = e.applicationObjectDirection
	// The final ACK travels from the receiver back to the sender.
	f.Source, f.Destination = e.Destination, e.Source
	s := x.newStream(f)
	s.Write(body)
	x.emit(a, s.finish(""))
}

func (x *fileExtractor) newFile(e *ProtocolEvent, protocol string) *File {
	return &File{
		Protocol: protocol, Transport: e.Transport, Source: e.Source, Destination: e.Destination,
		CommunityID: eventCommunityID(e.Transport, e.Source, e.Destination),
		FlowID:      e.FlowID, EventID: e.ID, Timestamp: e.Timestamp, DeclaredSize: -1,
	}
}

// finish abandons every file still in flight when the capture ends.
func (x *fileExtractor) finish(a *binParser) {
	x.mu.Lock()
	files := x.smb.flush("capture ended")
	x.mu.Unlock()
	for _, f := range files {
		x.emit(a, f)
	}
}

func (x *fileExtractor) emit(a *binParser, f *File) {
	if f == nil {
		return
	}
	x.deliver.Lock()
	defer x.deliver.Unlock()
	defer func() {
		if p := recover(); p != nil {
			a.panics.Add(1)
			a.err.CompareAndSwap(nil, &binParserError{fmt.Errorf("file callback panic: %v", p)})
		}
	}()
	for _, h := range x.handlers {
		h(f)
	}
}

func (x *fileExtractor) reserve(n int64) bool {
	if x.buffered.Add(n) > x.config.MaxBufferedBytes {
		x.buffered.Add(-n)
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
	w                 io.Writer
	opened            bool
	content           []byte
	next              int64
	ahead             []fileChunk
	gap               string
}

type fileChunk struct {
	offset int64
	data   []byte
}

func (x *fileExtractor) newStream(f *File) *fileStream {
	return &fileStream{x: x, f: f, md5: md5.New(), sha1: sha1.New(), sha256: sha256.New()}
}

// Write consumes the bytes at the next offset.
func (s *fileStream) Write(p []byte) (int, error) {
	if len(p) == 0 || s.gap != "" {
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
	if s.f.ContentTruncated {
		return
	}
	if s.x.config.Writer != nil {
		if !s.opened {
			s.opened, s.w = true, s.x.config.Writer(s.f)
		}
		if s.w != nil {
			if _, err := s.w.Write(p); err != nil {
				s.f.ContentTruncated = true
			}
		}
		return
	}
	if s.x.config.MaxContentBytes == 0 {
		return
	}
	if len(s.content)+len(p) > s.x.config.MaxContentBytes || !s.x.reserve(int64(len(p))) {
		s.dropContent()
		return
	}
	s.content = append(s.content, p...)
}

func (s *fileStream) dropContent() {
	s.x.buffered.Add(-int64(len(s.content)))
	s.content = nil
	s.f.ContentTruncated = true
}

// writeAt places p at offset, hashing whatever becomes contiguous.
func (s *fileStream) writeAt(offset int64, p []byte) {
	if s.gap != "" || len(p) == 0 {
		return
	}
	if offset < s.next {
		if offset+int64(len(p)) <= s.next {
			return // retransmitted or re-read bytes
		}
		p = p[s.next-offset:]
		offset = s.next
	}
	if offset > s.next {
		if !s.x.reserve(int64(len(p))) {
			s.abandon(fmt.Sprintf("out-of-order data at offset %d exceeds buffer", offset))
			return
		}
		i := sort.Search(len(s.ahead), func(i int) bool { return s.ahead[i].offset > offset })
		s.ahead = append(s.ahead, fileChunk{})
		copy(s.ahead[i+1:], s.ahead[i:])
		s.ahead[i] = fileChunk{offset, bytes.Clone(p)}
		return
	}
	s.Write(p)
	for len(s.ahead) > 0 && s.ahead[0].offset <= s.next {
		c := s.ahead[0]
		s.ahead = s.ahead[1:]
		s.release(c)
		if end := c.offset + int64(len(c.data)); end > s.next {
			s.Write(c.data[s.next-c.offset:])
		}
	}
}

func (s *fileStream) release(c fileChunk) {
	s.x.buffered.Add(-int64(len(c.data)))
}

func (s *fileStream) abandon(why string) {
	if s.gap == "" {
		s.gap = why
	}
	for _, c := range s.ahead {
		s.release(c)
	}
	s.ahead = nil
}

// finish completes the File. why is a protocol reason for incompleteness.
func (s *fileStream) finish(why string) *File {
	f := s.f
	if len(s.ahead) > 0 && s.gap == "" {
		s.gap = fmt.Sprintf("missing bytes at offset %d", s.next)
	}
	s.abandon("")
	if why == "" {
		why = s.gap
	}
	if why == "" && f.DeclaredSize >= 0 && f.DeclaredSize != s.next {
		why = fmt.Sprintf("%d of %d declared bytes", s.next, f.DeclaredSize)
	}
	f.Size, f.Complete, f.Incomplete = s.next, why == "", why
	if s.next > 0 {
		f.MD5 = hex.EncodeToString(s.md5.Sum(nil))
		f.SHA1 = hex.EncodeToString(s.sha1.Sum(nil))
		f.SHA256 = hex.EncodeToString(s.sha256.Sum(nil))
		f.MIME = sniffMIME(s.sniff)
	}
	if c, ok := s.w.(io.Closer); ok && c.Close() != nil {
		f.ContentTruncated = true
	}
	if s.content != nil {
		s.x.buffered.Add(-int64(len(s.content)))
		f.Content = s.content
	}
	s.content = nil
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
