package pcaputil

import (
	"bufio"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"io"
	"mime"
	"net/http/httputil"
	"net/url"
	"path"
	"strconv"
	"strings"
)

// httpTarget names the bodies answering one request.
type httpTarget struct {
	id        uint64
	uri, host string
}

// noteHTTPTarget keeps the request just queued in httpIDs. Like that queue it
// never outgrows the pipeline limit.
func (f *binFlow) noteHTTPTarget(h *binHTTPState) {
	if f.a.files == nil {
		return
	}
	for len(f.httpTargets) > 0 && f.httpTargets[0].id < f.httpIDs[0] {
		f.httpTargets = f.httpTargets[1:]
	}
	t := httpTarget{id: h.requestID}
	t.uri, _ = h.headerFields["Request URI"].(string)
	t.host, _ = h.headerFields["Host"].(string)
	f.httpTargets = append(f.httpTargets, t)
}

func (f *binFlow) takeHTTPTarget(id uint64) httpTarget {
	for len(f.httpTargets) > 0 && f.httpTargets[0].id <= id {
		t := f.httpTargets[0]
		f.httpTargets = f.httpTargets[1:]
		if t.id == id {
			return t
		}
	}
	return httpTarget{}
}

// observeHTTP turns each admitted HTTP/1.x body into a file. Bodies the
// framer skips for size are handled by omittedHTTP instead.
func (x *fileExtractor) observeHTTP(f *binFlow, e *ProtocolEvent) {
	h := e.nativeHTTPMessage
	if h == nil || !h.complete || !e.accepted() || e.Completeness != "message" && e.Completeness != "transaction" {
		return
	}
	file, partial := x.httpFile(f, e)
	if file == nil || h.header >= len(e.Raw) {
		return
	}
	s := x.newStream(file)
	body := e.Raw[h.header:]
	if !h.chunked && (file.ContentEncoding == "" || x.config.RawEncoding) {
		if partial == "" {
			file.DeclaredSize = int64(len(body))
		}
		s.Write(body)
		x.emit(s.finish(partial))
		return
	}
	var r io.Reader = bytes.NewReader(body)
	if h.chunked {
		r = httputil.NewChunkedReader(r)
	}
	err := x.decodeHTTP(s, r)
	if err == nil && s.next == 0 {
		return // nothing was transferred, as with Content-Length: 0
	}
	if err != nil && partial == "" {
		partial = "content decoding failed: " + err.Error()
	}
	x.emit(s.finish(partial))
}

// omittedHTTP runs for a body the framer skips because it exceeds the
// message limit. A fixed-length or close-delimited body is hashed as it
// passes, still encoded and never kept in memory; the returned stream is
// finished by the flow. Chunked and partial bodies are reported now.
func (x *fileExtractor) omittedHTTP(f *binFlow, e *ProtocolEvent) *fileStream {
	file, partial := x.httpFile(f, e)
	if file == nil {
		return nil
	}
	if n, ok := e.Session["Declared Body Bytes"].(int64); ok && n >= 0 && partial == "" {
		file.DeclaredSize = n
	}
	s := x.newStream(file)
	if e.nativeHTTPMessage.chunked || partial != "" {
		x.emit(s.finish("body exceeds the parser message limit"))
		return nil
	}
	file.ContentTruncated = x.config.Writer == nil && x.config.MaxContentBytes > 0
	return s
}

// finishHTTPFile delivers a streamed omitted body. An empty why means its
// framing completed.
func (f *binFlow) finishHTTPFile(h *binHTTPState, why string) {
	if h == nil || h.file == nil {
		return
	}
	s := h.file
	h.file = nil
	f.a.files.emit(s.finish(why))
}

// httpFile describes the body of e, and why it is only part of a file if it
// is. It returns nil for interim responses, which leave the request waiting
// for its final one. A 101 ends the exchange and upgrades the connection.
func (x *fileExtractor) httpFile(f *binFlow, e *ProtocolEvent) (file *File, partial string) {
	h := e.nativeHTTPMessage
	status, _ := h.fields["Status Code"].(int)
	if h.response && status < 200 && status != 101 {
		return nil, ""
	}
	var target httpTarget
	if h.response {
		target = f.takeHTTPTarget(e.ResponseTo)
	} else {
		target.uri, _ = h.fields["Request URI"].(string)
		target.host, _ = h.fields["Host"].(string)
	}
	if status == 101 {
		return nil, ""
	}
	headers, _ := h.fields["Headers"].(map[string]any)
	header := func(name string) string {
		values, _ := headers[name].([]string)
		return strings.TrimSpace(strings.Join(values, ","))
	}
	file = x.newFile(e, "http")
	file.Direction = "upload"
	if h.response {
		file.Direction = "download"
	}
	file.URI, file.Host = target.uri, target.host
	file.Filename = httpFilename(header("Content-Disposition"), target.uri)
	contentType, _, _ := strings.Cut(header("Content-Type"), ";")
	file.ContentType = strings.ToLower(strings.TrimSpace(contentType))
	file.ContentEncoding = strings.Join(contentCodings(header("Content-Encoding")), ", ")
	// The Content-Range of a 416 describes the file, not the error page.
	if r := header("Content-Range"); status == 206 || r != "" && status != 416 {
		partial = "partial content " + r
		_, total, _ := strings.Cut(r, "/")
		if n, err := strconv.ParseUint(total, 10, 63); err == nil {
			file.DeclaredSize = int64(n)
		}
	}
	return file, partial
}

// contentCodings lists the codings in the order they were applied.
func contentCodings(header string) (codings []string) {
	for _, coding := range strings.Split(strings.ToLower(header), ",") {
		if coding = strings.TrimSpace(coding); coding != "" && coding != "identity" {
			codings = append(codings, coding)
		}
	}
	return codings
}

// maxContentCodings bounds the decoders stacked on one body; each has a
// window of its own.
const maxContentCodings = 4

// decodeHTTP writes the body in r to s, undoing gzip and deflate from the
// last coding applied to the first. An unsupported coding, and those below
// it, stay in ContentEncoding, as does one that cannot be opened.
func (x *fileExtractor) decodeHTTP(s *fileStream, r io.Reader) (err error) {
	codings := contentCodings(s.f.ContentEncoding)
	if x.config.RawEncoding {
		codings = nil
	}
	if len(codings) > maxContentCodings {
		return fileError("too many content codings")
	}
	for i := len(codings) - 1; i >= 0; i-- {
		decoder, openErr := contentDecoder(r, codings[i])
		if openErr != nil {
			return openErr
		}
		if decoder == nil {
			break
		}
		defer func() {
			if closed := decoder.Close(); err == nil {
				err = closed
			}
		}()
		r = decoder
		s.f.ContentEncoding = strings.Join(codings[:i], ", ")
	}
	return copyBounded(s, r, x.config.MaxDecodedBytes)
}

// contentDecoder returns nil for a coding it does not support.
func contentDecoder(r io.Reader, coding string) (io.ReadCloser, error) {
	switch coding {
	case "gzip", "x-gzip":
		d, err := gzip.NewReader(r)
		if err != nil {
			return nil, err
		}
		return d, nil
	case "deflate":
		// Servers send both zlib-wrapped and raw deflate under this name.
		b := bufio.NewReaderSize(r, 64)
		head, _ := b.Peek(2)
		if len(head) == 2 && head[0]&0x0f == 8 && (uint16(head[0])<<8|uint16(head[1]))%31 == 0 {
			return zlib.NewReader(b)
		}
		return flate.NewReader(b), nil
	}
	return nil, nil
}

// copyBounded reads r to its end: decoders verify checksums only there.
func copyBounded(w io.Writer, r io.Reader, limit int64) error {
	_, err := io.CopyN(w, r, limit)
	if err == nil {
		var beyond [1]byte
		if _, err = io.ReadFull(r, beyond[:]); err == nil {
			return errDecodedLimit
		}
	}
	if err == io.EOF {
		return nil
	}
	return err
}

type fileError string

func (e fileError) Error() string { return string(e) }

const errDecodedLimit = fileError("decoded size exceeds the limit")

func httpFilename(disposition, uri string) string {
	if _, params, err := mime.ParseMediaType(disposition); err == nil {
		if name := fileBaseName(params["filename"]); name != "" {
			return name
		}
	}
	if u, err := url.ParseRequestURI(uri); err == nil {
		uri = u.Path
	}
	return fileBaseName(uri)
}

// fileBaseName returns the last element of a path in either slash style, or
// "" when that does not name a file.
func fileBaseName(p string) string {
	switch name := path.Base(strings.ReplaceAll(p, `\`, "/")); name {
	case ".", "..", "/":
		return ""
	default:
		return name
	}
}
