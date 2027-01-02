package pcaputil

import (
	"net/http"
	"time"

	"github.com/yaklang/shark/reassembly"
)

// HTTPFlowTimes returns capture times from the legacy full-stream callback.
func HTTPFlowTimes(req *http.Request) (time.Time, time.Time) {
	return reassembly.HTTPFlowTimes(req)
}
