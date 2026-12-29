package match

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"unicode"
)

func trimLeftHTTPPacket(raw []byte) []byte {
	return bytes.TrimLeftFunc(raw, unicode.IsSpace)
}

func parseHTTPHeaderLines(headerBlock []byte) http.Header {
	header := make(http.Header)
	lines := bytes.Split(headerBlock, []byte("\n"))
	var lastName string
	for _, line := range lines {
		line = bytes.TrimSuffix(line, []byte("\r"))
		if len(line) == 0 {
			continue
		}
		if (line[0] == ' ' || line[0] == '\t') && lastName != "" {
			vals := header[lastName]
			if len(vals) > 0 {
				vals[len(vals)-1] += " " + strings.TrimSpace(string(line))
				header[lastName] = vals
			}
			continue
		}
		name, value, ok := bytes.Cut(line, []byte(":"))
		if !ok {
			continue
		}
		nameStr := strings.TrimSpace(string(name))
		if nameStr == "" {
			continue
		}
		canonical := http.CanonicalHeaderKey(nameStr)
		valueStr := strings.TrimLeftFunc(string(value), unicode.IsSpace)
		header[canonical] = append(header[canonical], valueStr)
		lastName = canonical
	}
	return header
}

func headerValuesFold(header http.Header, name string) []string {
	for k, vals := range header {
		if strings.EqualFold(k, name) {
			return vals
		}
	}
	return nil
}

func parseHTTPRequestBody(payload []byte) (body []byte, contentLength int64, hasCL bool, transferChunked bool, err error) {
	_, headerLen, ok := findHTTPHeaderEnd(payload)
	if !ok {
		return nil, 0, false, false, errors.New("incomplete http headers")
	}
	header := parseHTTPHeaderLines(payload[bytes.IndexByte(payload, '\n')+1 : func() int {
		_, end, _ := findHTTPHeaderEnd(payload)
		if end >= 2 {
			if payload[end-1] == '\n' && end >= 3 && payload[end-2] == '\r' && payload[end-3] == '\n' {
				return end - 3
			}
			if payload[end-1] == '\n' && payload[end-2] == '\n' {
				return end - 2
			}
		}
		return end
	}()])
	_ = header
	body = payload[headerLen:]
	return body, -1, false, false, nil
}

func parseRequestHeaderAndBody(payload []byte) (http.Header, int, int64, bool, []string, error) {
	headerEnd, headerLen, ok := findHTTPHeaderEnd(payload)
	if !ok {
		return nil, 0, 0, false, nil, errors.New("incomplete http headers")
	}
	firstNL := bytes.IndexByte(payload, '\n')
	if firstNL < 0 || firstNL+1 > headerEnd {
		return make(http.Header), headerLen, 0, false, nil, nil
	}
	header := parseHTTPHeaderLines(payload[firstNL+1 : headerEnd])
	var contentLength int64
	hasCL := false
	if vals := headerValuesFold(header, "Content-Length"); len(vals) > 0 {
		s := strings.TrimSpace(vals[0])
		if n, err := strconv.ParseInt(s, 10, 64); err == nil && n >= 0 {
			contentLength = n
			hasCL = true
		}
	}
	var transferEncoding []string
	if vals := headerValuesFold(header, "Transfer-Encoding"); len(vals) > 0 {
		for _, v := range vals {
			transferEncoding = append(transferEncoding, strings.TrimSpace(v))
		}
	}
	return header, headerLen, contentLength, hasCL, transferEncoding, nil
}

func parseRequestURL(method, rawURI, host string) *url.URL {
	u := &url.URL{}
	if method == "CONNECT" {
		if h, p, ok := strings.Cut(rawURI, ":"); ok && h != "" && p != "" {
			u.Host = h + ":" + p
		} else {
			u.Host = strings.Trim(rawURI, "/")
		}
		return u
	}
	before, fragment, hasFragment := strings.Cut(rawURI, "#")
	if parsed, err := url.ParseRequestURI(before); err == nil {
		u = parsed
	} else if parsed, err := url.Parse(before); err == nil {
		u = parsed
	} else {
		path, query, _ := strings.Cut(before, "?")
		u = &url.URL{Path: path, RawQuery: query}
	}
	if u.Host == "" && host != "" && strings.HasPrefix(rawURI, "/") {
		// Keep Host header separately; matches net/http request parsing.
	}
	if hasFragment {
		u.Fragment = fragment
	}
	return u
}

func readHTTPRequestFromBytes(payload []byte) (*http.Request, error) {
	trimmed := trimLeftHTTPPacket(payload)
	headerEnd, headerLen, ok := findHTTPHeaderEnd(trimmed)
	if !ok {
		return nil, errors.New("incomplete http request headers")
	}
	firstLine, _, _ := bytes.Cut(trimmed, []byte("\n"))
	firstLine = bytes.TrimSuffix(firstLine, []byte("\r"))
	sp := bytes.IndexByte(firstLine, ' ')
	if sp <= 0 {
		return nil, errors.New("invalid http request line")
	}
	method := string(firstLine[:sp])
	rest := bytes.TrimLeft(firstLine[sp+1:], " \t")
	proto := "HTTP/1.1"
	major, minor := 1, 1
	rawURI := string(rest)
	if lastSp := bytes.LastIndexAny(rest, " \t"); lastSp > 0 {
		cand := string(rest[lastSp+1:])
		if strings.HasPrefix(cand, "HTTP/") {
			if m, n, valid := http.ParseHTTPVersion(cand); valid {
				major, minor = m, n
				proto = cand
				rawURI = strings.TrimRight(string(rest[:lastSp]), " \t")
			}
		}
	}
	firstNL := bytes.IndexByte(trimmed, '\n')
	headerBlock := []byte(nil)
	if headerEnd > firstNL+1 {
		headerBlock = trimmed[firstNL+1 : headerEnd]
	}
	header := parseHTTPHeaderLines(headerBlock)
	host := ""
	if vals := headerValuesFold(header, "Host"); len(vals) > 0 {
		host = strings.TrimSpace(vals[0])
	}
	req := &http.Request{
		Method:     method,
		RequestURI: rawURI,
		URL:        parseRequestURL(method, rawURI, host),
		Proto:      proto,
		ProtoMajor: major,
		ProtoMinor: minor,
		Host:       host,
		Header:     header,
		Body:       http.NoBody,
	}
	if req.URL != nil && req.URL.Host != "" && req.Host == "" {
		req.Host = req.URL.Host
	}
	body := trimmed[headerLen:]
	if len(body) > 0 {
		req.Body = io.NopCloser(bytes.NewReader(body))
		req.ContentLength = int64(len(body))
	}
	if vals := headerValuesFold(header, "Content-Length"); len(vals) > 0 {
		if n, err := strconv.ParseInt(strings.TrimSpace(vals[0]), 10, 64); err == nil && n >= 0 {
			req.ContentLength = n
		}
	}
	if vals := headerValuesFold(header, "Transfer-Encoding"); len(vals) > 0 {
		for _, v := range vals {
			req.TransferEncoding = append(req.TransferEncoding, strings.TrimSpace(v))
		}
	}
	if vals := headerValuesFold(header, "Connection"); len(vals) > 0 && strings.EqualFold(vals[0], "close") {
		req.Close = true
	}
	setBareRequestBytes(req, append([]byte(nil), trimmed...))
	return req, nil
}

func readHTTPResponseFromBytes(payload []byte, req *http.Request) (*http.Response, error) {
	trimmed := trimLeftHTTPPacket(payload)
	if len(trimmed) == 0 {
		return nil, errors.New("empty http response")
	}
	headerEnd, headerLen, ok := findHTTPHeaderEnd(trimmed)
	if !ok {
		return nil, errors.New("incomplete http response headers")
	}
	firstLine, _, _ := bytes.Cut(trimmed, []byte("\n"))
	firstLine = bytes.TrimSuffix(firstLine, []byte("\r"))
	parts := strings.SplitN(string(firstLine), " ", 3)
	if len(parts) < 2 || !strings.HasPrefix(parts[0], "HTTP/") {
		return nil, errors.New("invalid http response line")
	}
	code, err := strconv.Atoi(parts[1])
	if err != nil || code < 100 {
		return nil, fmt.Errorf("invalid http response status code: %q", parts[1])
	}
	statusText := ""
	if len(parts) == 3 {
		statusText = parts[2]
	}
	major, minor, _ := http.ParseHTTPVersion(parts[0])
	if major == 0 && minor == 0 {
		major, minor = 1, 1
	}
	firstNL := bytes.IndexByte(trimmed, '\n')
	headerBlock := []byte(nil)
	if headerEnd > firstNL+1 {
		headerBlock = trimmed[firstNL+1 : headerEnd]
	}
	header := parseHTTPHeaderLines(headerBlock)
	res := &http.Response{
		Status:     fmt.Sprintf("%d %s", code, statusText),
		StatusCode: code,
		Proto:      parts[0],
		ProtoMajor: major,
		ProtoMinor: minor,
		Header:     header,
		Request:    req,
		Body:       http.NoBody,
	}
	if vals := headerValuesFold(header, "Content-Length"); len(vals) > 0 {
		if n, err := strconv.ParseInt(strings.TrimSpace(vals[0]), 10, 64); err == nil && n >= 0 {
			res.ContentLength = n
		}
	}
	if vals := headerValuesFold(header, "Transfer-Encoding"); len(vals) > 0 {
		for _, v := range vals {
			res.TransferEncoding = append(res.TransferEncoding, strings.TrimSpace(v))
		}
	}
	headOnly := req != nil && strings.EqualFold(req.Method, http.MethodHead)
	body := trimmed[headerLen:]
	if !headOnly && code != http.StatusNoContent && code != http.StatusNotModified && !(code >= 100 && code < 200) && len(body) > 0 {
		res.Body = io.NopCloser(bytes.NewReader(append([]byte(nil), body...)))
	}
	if vals := headerValuesFold(header, "Connection"); len(vals) > 0 && strings.EqualFold(vals[0], "close") {
		res.Close = true
	}
	return res, nil
}

func readSingleHTTPResponseFromBytes(payload []byte, req *http.Request) (*http.Response, error) {
	return readHTTPResponseFromBytes(payload, req)
}

func fixHTTPRequest(raw []byte) []byte {
	if len(raw) == 0 {
		return nil
	}
	normalized := bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\n"))
	lines := bytes.Split(normalized, []byte("\n"))
	var buf bytes.Buffer
	buf.Grow(len(raw) + 8)
	trimmedTrailing := false
	for _, line := range lines {
		if trimmedTrailing {
			break
		}
		if len(line) == 0 {
			trimmedTrailing = true
			buf.WriteString("\r\n")
			continue
		}
		buf.Write(line)
		buf.WriteString("\r\n")
	}
	if !bytes.HasSuffix(buf.Bytes(), []byte("\r\n\r\n")) {
		buf.WriteString("\r\n")
	}
	return buf.Bytes()
}

type bareBytesContextKey struct{}

type bareBytesPair struct {
	req []byte
	rsp []byte
}

func bareContext(req *http.Request) *bareBytesPair {
	if req == nil {
		return nil
	}
	if v, ok := req.Context().Value(bareBytesContextKey{}).(*bareBytesPair); ok {
		return v
	}
	return nil
}

func setBareRequestBytes(req *http.Request, raw []byte) {
	if req == nil {
		return
	}
	pair := bareContext(req)
	if pair == nil {
		pair = &bareBytesPair{}
		*req = *req.WithContext(context.WithValue(req.Context(), bareBytesContextKey{}, pair))
	}
	pair.req = raw
}

func setBareResponseBytes(req *http.Request, raw []byte) {
	if req == nil {
		return
	}
	pair := bareContext(req)
	if pair == nil {
		pair = &bareBytesPair{}
		*req = *req.WithContext(context.WithValue(req.Context(), bareBytesContextKey{}, pair))
	}
	pair.rsp = raw
}

func getBareRequestBytes(req *http.Request) []byte {
	if pair := bareContext(req); pair != nil {
		return pair.req
	}
	return nil
}

func getBareResponseBytes(req *http.Request) []byte {
	if pair := bareContext(req); pair != nil {
		return pair.rsp
	}
	return nil
}

func dumpHTTPRequest(req *http.Request, loadBody bool) ([]byte, error) {
	if req == nil {
		return nil, errors.New("nil request")
	}
	var buf bytes.Buffer
	method := req.Method
	if method == "" {
		method = "GET"
	}
	target := req.RequestURI
	if target == "" && req.URL != nil {
		target = req.URL.RequestURI()
	}
	if target == "" {
		target = "/"
	}
	proto := req.Proto
	if proto == "" {
		pmaj, pmin := req.ProtoMajor, req.ProtoMinor
		if pmaj == 0 && pmin == 0 {
			pmaj, pmin = 1, 1
		}
		proto = fmt.Sprintf("HTTP/%d.%d", pmaj, pmin)
	}
	fmt.Fprintf(&buf, "%s %s %s\r\n", method, target, proto)
	host := req.Host
	if host == "" && req.URL != nil {
		host = req.URL.Host
	}
	if host != "" {
		fmt.Fprintf(&buf, "Host: %s\r\n", host)
	}
	var body []byte
	if req.Body != nil && req.Body != http.NoBody {
		if loadBody {
			body, _ = io.ReadAll(req.Body)
			req.Body = io.NopCloser(bytes.NewReader(body))
		}
	}
	hasCL := false
	hasTE := false
	for k, vals := range req.Header {
		switch strings.ToLower(k) {
		case "host":
			continue
		case "content-length":
			hasCL = true
		case "transfer-encoding":
			hasTE = true
		}
		for _, v := range vals {
			fmt.Fprintf(&buf, "%s: %s\r\n", k, v)
		}
	}
	if !hasCL && !hasTE && len(body) > 0 {
		fmt.Fprintf(&buf, "Content-Length: %d\r\n", len(body))
	}
	buf.WriteString("\r\n")
	if loadBody && len(body) > 0 {
		buf.Write(body)
	}
	return buf.Bytes(), nil
}

func dumpHTTPResponse(rsp *http.Response, loadBody bool) ([]byte, error) {
	if rsp == nil {
		return nil, errors.New("nil response")
	}
	var buf bytes.Buffer
	proto := rsp.Proto
	if proto == "" {
		pmaj, pmin := rsp.ProtoMajor, rsp.ProtoMinor
		if pmaj == 0 && pmin == 0 {
			pmaj, pmin = 1, 1
		}
		proto = fmt.Sprintf("HTTP/%d.%d", pmaj, pmin)
	}
	status := rsp.Status
	if status == "" {
		status = fmt.Sprintf("%d %s", rsp.StatusCode, http.StatusText(rsp.StatusCode))
	}
	fmt.Fprintf(&buf, "%s %s\r\n", proto, status)
	for k, vals := range rsp.Header {
		for _, v := range vals {
			fmt.Fprintf(&buf, "%s: %s\r\n", k, v)
		}
	}
	var body []byte
	if rsp.Body != nil && rsp.Body != http.NoBody && loadBody {
		body, _ = io.ReadAll(rsp.Body)
		rsp.Body = io.NopCloser(bytes.NewReader(body))
	}
	buf.WriteString("\r\n")
	if loadBody && len(body) > 0 {
		buf.Write(body)
	}
	return buf.Bytes(), nil
}
