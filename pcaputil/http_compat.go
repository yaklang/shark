package pcaputil

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net/http"
	"time"
)

type requestOffsetKey struct{}
type requestTimeKey struct{}
type responseTimeKey struct{}

// HTTPFlowTimes returns capture times from the legacy full-stream callback.
func HTTPFlowTimes(req *http.Request) (time.Time, time.Time) {
	a, _ := req.Context().Value(requestTimeKey{}).(time.Time)
	b, _ := req.Context().Value(responseTimeKey{}).(time.Time)
	return a, b
}
func readRequest(r *bufio.Reader) (*http.Request, error) {
	req, err := http.ReadRequest(r)
	if err != nil {
		return nil, err
	}
	req.Body, err = retainedBody(req.Body)
	return req, err
}
func readResponse(r *bufio.Reader) (*http.Response, error) {
	rsp, err := http.ReadResponse(r, nil)
	if err != nil {
		return nil, err
	}
	rsp.Body, err = retainedBody(rsp.Body)
	return rsp, err
}
func retainedBody(body io.ReadCloser) (io.ReadCloser, error) {
	if body == nil || body == http.NoBody {
		return body, nil
	}
	const limit = 16 << 20
	data, err := io.ReadAll(io.LimitReader(body, limit+1))
	if err != nil {
		return nil, err
	}
	if len(data) > limit {
		return nil, fmt.Errorf("HTTP body exceeds full-stream callback capacity")
	}
	if err = body.Close(); err != nil {
		return nil, err
	}
	return io.NopCloser(bytes.NewReader(data)), nil
}
