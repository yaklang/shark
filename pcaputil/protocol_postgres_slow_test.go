package pcaputil

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// A reply may take longer than 30 seconds. Only silence loses the session, and
// not for longer than the requests that were outstanding.
func TestPostgresSlowReplies(t *testing.T) {
	query := pgSessionMsg('Q', []byte("SELECT a, b FROM t\x00"))
	columns, row := pgSessionMsg('T', pgSizeColumns(2)), pgRow("1", "2")
	done := pgRowMessages(pgSessionMsg('C', []byte("SELECT 1\x00")), pgSessionMsg('Z', []byte("I")))
	reply := pgRowMessages(columns, row, done)
	extended := pgRowMessages(pgSessionMsg('P', []byte("s\x00SELECT a, b FROM t\x00\x00\x00")), pgRowBind("", "s"), pgRowExecute("", 0), pgSessionMsg('S', nil))
	prepared := pgRowMessages(pgSessionMsg('1', nil), pgSessionMsg('2', nil), row, done)
	at := func(dir int, wire []byte, seconds int) pgRowStep {
		return pgRowStep{dir, wire, time.Duration(seconds) * time.Second}
	}
	for _, tc := range []struct {
		name  string
		steps []pgRowStep
		lost  []bool // per CommandComplete
	}{
		{"rows keep arriving", []pgRowStep{at(0, query, 0), at(1, columns, 20), at(1, row, 45), at(1, row, 70), at(1, done, 95), at(0, query, 95), at(1, reply, 95)}, []bool{false, false}},
		{"silence", []pgRowStep{at(0, query, 0), at(1, reply, 31), at(0, query, 32), at(1, reply, 33)}, []bool{true, false}},
		{"silence after the first rows", []pgRowStep{at(0, query, 0), at(1, columns, 1), at(1, row, 40), at(1, done, 40), at(0, extended, 41), at(1, prepared, 41)}, []bool{true, false}},
		{"idle connection", []pgRowStep{at(0, query, 0), at(1, reply, 0), at(0, query, 600), at(1, reply, 600)}, []bool{false, false}},
		{"pipelined", []pgRowStep{at(0, pgRowMessages(query, extended), 0), at(1, reply, 31), at(0, query, 32), at(1, pgRowMessages(prepared, reply), 33), at(0, query, 34), at(1, reply, 34)}, []bool{true, true, true, false}},
		{"request before the late reply", []pgRowStep{at(0, query, 0), at(0, query, 31), at(1, reply, 32), at(1, reply, 32), at(0, extended, 33), at(1, prepared, 33)}, []bool{true, true, false}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			events, pg, _ := pgRowReplay(t, pgRowSteps(tc.steps...), 0, BinParserConfig{})
			var lost []bool
			for _, e := range events {
				if e.Session["Message Name"] == "CommandComplete" {
					lost = append(lost, e.Session["Context Level"] == "expired-context")
					require.Equal(t, lost[len(lost)-1], e.TransactionID == 0)
				}
				require.Empty(t, e.Error)
			}
			require.Equal(t, tc.lost, lost)
			require.False(t, pg.state.lost)
			require.Empty(t, pg.state.queue)
		})
	}
}
