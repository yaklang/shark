package pcaputil

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestHTTP2MalformedHeadersFailOnlyTheirStream(t *testing.T) {
	valid := []string{":method", "POST", ":scheme", "http", ":path", "/"}
	for _, tt := range []struct {
		name   string
		dir    int
		flags  byte
		fields []string
	}{
		{"request field name", 0, 4, append(append([]string{}, valid...), "bad name", "x")},
		{"request pseudo-header order", 0, 4, append([]string{"x", "y"}, valid...)},
		{"request connection field", 0, 5, append(append([]string{}, valid...), "connection", "close")},
		{"request missing pseudo-header", 0, 4, []string{":method", "GET"}},
		{"response status", 1, 4, []string{":status", "099"}},
		{"response informational end", 1, 5, []string{":status", "103"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s, err := NewProtocolSession(DefaultParserBudget())
			require.NoError(t, err)
			defer s.Close("test")
			feed := func(dir int, wire []byte) *ProtocolEvent {
				t.Helper()
				r := s.Feed(dir, time.Unix(1, 0), wire)
				require.Len(t, r.Events, 1, "%v", r.Err)
				return r.Events[0]
			}
			ok := func(dir int, wire []byte) *ProtocolEvent {
				t.Helper()
				e := feed(dir, wire)
				require.Empty(t, e.Error)
				return e
			}
			ok(0, append([]byte(binH2Preface), h2TestFrame(4, 0, 0, nil)...))
			ok(1, h2TestFrame(4, 0, 0, nil))
			if tt.dir == 1 {
				ok(0, h2TestFrame(1, 4, 1, h2TestHeaders(t, valid...)))
			}

			bad := feed(tt.dir, h2TestFrame(1, tt.flags, 1, h2TestHeaders(t, tt.fields...)))
			require.Equal(t, "malformed", bad.Status)
			require.Equal(t, "stream", bad.Session["Error Scope"])
			require.Equal(t, uint32(1), bad.Session["Stream ID"])
			require.NotContains(t, bad.Session, "Header Kind")

			if tt.flags&1 == 0 {
				later := ok(tt.dir, h2TestFrame(0, 0, 1, []byte("body")))
				require.Equal(t, "invalid-message-stream", later.Session["GRPC State"])
				later = ok(tt.dir, h2TestFrame(1, 5, 1, h2TestHeaders(t, "x-trailer", "yes")))
				require.NotContains(t, later.Session, "Header Kind")
				require.Equal(t, true, later.Session["End Stream"])
			}

			good := ok(0, h2TestFrame(1, 5, 3, h2TestHeaders(t, valid...)))
			require.Equal(t, "request", good.Session["Header Kind"])
			done := ok(1, h2TestFrame(1, 5, 3, h2TestHeaders(t, ":status", "200")))
			require.Equal(t, true, done.Session["Exchange Complete"])
		})
	}
}

// The compression context advanced by a rejected block stays usable.
func TestHTTP2MalformedHeadersKeepHPACKTable(t *testing.T) {
	s, err := NewProtocolSession(DefaultParserBudget())
	require.NoError(t, err)
	defer s.Close("test")
	ts := time.Unix(1, 0)
	require.Nil(t, s.Feed(0, ts, append([]byte(binH2Preface), h2TestFrame(4, 0, 0, nil)...)).Err)
	require.Nil(t, s.Feed(1, ts, h2TestFrame(4, 0, 0, nil)).Err)
	// Literal with incremental indexing: "k: v", then no request pseudo-headers.
	r := s.Feed(0, ts, h2TestFrame(1, 5, 1, []byte{0x40, 1, 'k', 1, 'v'}))
	require.Len(t, r.Events, 1)
	require.Equal(t, "stream", r.Events[0].Session["Error Scope"])
	// GET, http, / from the static table and "k: v" from dynamic index 62.
	r = s.Feed(0, ts, h2TestFrame(1, 5, 3, []byte{0x82, 0x86, 0x84, 0xbe}))
	require.Nil(t, r.Err, "%v", r.Err)
	headers := r.Events[0].Session["Headers"].([]map[string]any)
	require.Equal(t, "k", headers[3]["Name"])
	require.Equal(t, "v", headers[3]["Value"])
}
