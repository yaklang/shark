package reassembly

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/google/uuid"
)

var tsconst = uuid.New().String()

type requestOffsetKey struct{}
type requestTimeKey struct{}
type responseTimeKey struct{}

// HTTPFlowTimes returns capture times from the legacy full-stream callback.
func HTTPFlowTimes(req *http.Request) (time.Time, time.Time) {
	a, _ := req.Context().Value(requestTimeKey{}).(time.Time)
	b, _ := req.Context().Value(responseTimeKey{}).(time.Time)
	return a, b
}

// RequestWithOffset binds the request stream offset used to recover request
// completion time in full-stream callbacks.
func RequestWithOffset(req *http.Request, offset int) *http.Request {
	if req == nil {
		return nil
	}
	return req.WithContext(context.WithValue(req.Context(), requestOffsetKey{}, offset))
}

// SetResponseOffsetHeader records the response stream offset in the internal
// header consumed by AutoTriggerHTTPFlow.
func SetResponseOffsetHeader(h http.Header, offset int) {
	if h != nil {
		h.Set(tsconst, fmt.Sprint(offset))
	}
}

// ReadHTTPRequest reads one HTTP request and retains a bounded body snapshot.
func ReadHTTPRequest(r *bufio.Reader) (*http.Request, error) {
	req, err := http.ReadRequest(r)
	if err != nil {
		return nil, err
	}
	req.Body, err = retainedBody(req.Body)
	return req, err
}

// ReadHTTPResponse reads one HTTP response and retains a bounded body snapshot.
func ReadHTTPResponse(r *bufio.Reader) (*http.Response, error) {
	rsp, err := http.ReadResponse(r, nil)
	if err != nil {
		return nil, err
	}
	rsp.Body, err = retainedBody(rsp.Body)
	return rsp, err
}

func readRequest(r *bufio.Reader) (*http.Request, error)   { return ReadHTTPRequest(r) }
func readResponse(r *bufio.Reader) (*http.Response, error) { return ReadHTTPResponse(r) }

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
