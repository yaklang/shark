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

type httpFileRequest struct{ uri, host string }

// observeHTTP turns each admitted HTTP/1.x body into a file. Bodies the
// framer skips for size are handled by omittedHTTP instead.
func (x *fileExtractor) observeHTTP(a *binParser, e *ProtocolEvent) {
	h := e.nativeHTTPMessage
	if h == nil || e.ExpertCode == "HTTPPayloadOmitted" {
		return
	}
	f, status, header := x.httpFile(e)
	if f == nil || !h.complete || e.Completeness != "message" && e.Completeness != "transaction" || e.Status == "malformed" || h.header >= len(e.Raw) {
		return
	}
	why := ""
	if r := header("Content-Range"); status == 206 || r != "" {
		why = "partial content " + r
		if _, total, ok := strings.Cut(r, "/"); ok {
			if n, err := strconv.ParseInt(total, 10, 64); err == nil {
				f.DeclaredSize = n
			}
		}
	}
	s := x.newStream(f)
	body := e.Raw[h.header:]
	if !h.chunked && (f.ContentEncoding == "" || x.config.RawEncoding) {
		if why == "" {
			f.DeclaredSize = int64(len(body))
		}
		s.Write(body)
		x.emit(a, s.finish(why))
		return
	}
	var r io.Reader = bytes.NewReader(body)
	if h.chunked {
		r = httputil.NewChunkedReader(r)
	}
	decoded, err := x.decodeHTTP(r, f.ContentEncoding)
	if err == nil {
		err = copyBounded(s, decoded, x.config.MaxDecodedBytes)
	}
	if decoded != r {
		f.ContentEncoding = ""
	}
	if err != nil && why == "" {
		why = "content decoding failed: " + err.Error()
	}
	x.emit(a, s.finish(why))
}

// omittedHTTP runs for a body the framer skips because it exceeds the
// message limit. A fixed-length or close-delimited body is hashed as it
// passes, still encoded and never kept in memory; the returned stream is
// finished by the flow. Chunked and partial bodies are reported now.
func (x *fileExtractor) omittedHTTP(a *binParser, e *ProtocolEvent) *fileStream {
	f, status, header := x.httpFile(e)
	if f == nil {
		return nil
	}
	if n, ok := e.Session["Declared Body Bytes"].(int64); ok && n >= 0 {
		f.DeclaredSize = n
	}
	s := x.newStream(f)
	if e.nativeHTTPMessage.chunked || status == 206 || header("Content-Range") != "" {
		x.emit(a, s.finish("body exceeds the parser message limit"))
		return nil
	}
	f.ContentTruncated = x.config.Writer == nil && x.config.MaxContentBytes > 0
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
	f.a.files.emit(f.a, s.finish(why))
}

// httpFile describes the body of e and keeps request context for responses.
// It returns nil for interim responses.
func (x *fileExtractor) httpFile(e *ProtocolEvent) (*File, int, func(string) string) {
	h := e.nativeHTTPMessage
	status, _ := h.fields["Status Code"].(int)
	var req httpFileRequest
	if h.response {
		// Interim responses share the final response's request ID. A 101
		// ends the HTTP exchange and upgrades the connection.
		if status >= 200 || status == 101 {
			req = x.takeRequest(e.ResponseTo)
		}
	} else {
		req.uri, _ = h.fields["Request URI"].(string)
		req.host, _ = h.fields["Host"].(string)
		x.rememberRequest(e.ID, req)
	}
	headers, _ := h.fields["Headers"].(map[string]any)
	header := func(name string) string {
		values, _ := headers[name].([]string)
		if len(values) == 0 {
			return ""
		}
		return strings.TrimSpace(values[0])
	}
	if h.response && status < 200 {
		return nil, status, header
	}
	f := x.newFile(e, "http")
	f.Direction = "upload"
	if h.response {
		f.Direction = "download"
	}
	f.URI, f.Host = req.uri, req.host
	f.Filename = httpFilename(header("Content-Disposition"), req.uri)
	contentType, _, _ := strings.Cut(header("Content-Type"), ";")
	f.ContentType = strings.ToLower(strings.TrimSpace(contentType))
	if f.ContentEncoding = strings.ToLower(header("Content-Encoding")); f.ContentEncoding == "identity" {
		f.ContentEncoding = ""
	}
	return f, status, header
}

func (x *fileExtractor) decodeHTTP(r io.Reader, encoding string) (io.Reader, error) {
	if x.config.RawEncoding {
		return r, nil
	}
	switch encoding {
	case "gzip", "x-gzip":
		return gzip.NewReader(r)
	case "deflate":
		// Servers send both zlib-wrapped and raw deflate under this name.
		b := bufio.NewReader(r)
		head, _ := b.Peek(2)
		if len(head) == 2 && head[0]&0x0f == 8 && (uint16(head[0])<<8|uint16(head[1]))%31 == 0 {
			return zlib.NewReader(b)
		}
		return flate.NewReader(b), nil
	}
	return r, nil
}

func copyBounded(w io.Writer, r io.Reader, limit int64) error {
	_, err := io.CopyN(w, r, limit)
	if err == io.EOF {
		return nil
	}
	if err == nil {
		var one [1]byte
		if n, _ := r.Read(one[:]); n > 0 {
			return errDecodedLimit
		}
	}
	return err
}

type fileError string

func (e fileError) Error() string { return string(e) }

const errDecodedLimit = fileError("decoded size exceeds the limit")

// The request ring remembers the last MaxPendingFiles requests so their
// responses can be named; responses without a request keep an empty URI.
func (x *fileExtractor) rememberRequest(id uint64, r httpFileRequest) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.requests == nil {
		x.requests = make(map[uint64]httpFileRequest)
		x.requestRing = make([]uint64, x.config.MaxPendingFiles)
	}
	slot := &x.requestRing[id%uint64(len(x.requestRing))]
	delete(x.requests, *slot)
	*slot = id
	x.requests[id] = r
}

func (x *fileExtractor) takeRequest(id uint64) httpFileRequest {
	x.mu.Lock()
	defer x.mu.Unlock()
	r := x.requests[id]
	delete(x.requests, id)
	return r
}

func httpFilename(disposition, uri string) string {
	if _, params, err := mime.ParseMediaType(disposition); err == nil && params["filename"] != "" {
		return path.Base(strings.ReplaceAll(params["filename"], `\`, "/"))
	}
	p := uri
	if u, err := url.ParseRequestURI(uri); err == nil {
		p = u.Path
	}
	name := path.Base(p)
	if name == "/" || name == "." {
		return ""
	}
	return name
}
