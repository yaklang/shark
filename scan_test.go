package shark_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/yaklang/shark"
	"github.com/yaklang/shark/pcaputil"
)

func TestScan(t *testing.T) {
	ctx := context.Background()
	stop := errors.New("done")
	for _, ng := range []bool{false, true} {
		b := capture(t, ng)
		var kept []map[string]any
		s, err := shark.Scan(ctx, bytes.NewReader(b), func(v shark.View) error {
			require.Equal(t, "dns", v.Protocol())
			require.Equal(t, "deferred", v.Status())
			require.Equal(t, query(t), v.Raw())
			require.Equal(t, v.Length(), cap(v.Raw()))
			fields, err := v.Fields()
			require.NoError(t, err)
			fields["local"] = true
			again, err := v.Fields()
			require.NoError(t, err)
			require.Equal(t, true, again["local"])
			kept = append(kept, fields)
			return nil
		}, pcaputil.WithOnProtocolMessage(func(*shark.Event) { t.Error("old callback") }))
		require.NoError(t, err)
		require.EqualValues(t, 2, s.Deferred)
		require.Len(t, kept, 2)
		calls := 0
		_, err = shark.Scan(ctx, bytes.NewReader(b), func(v shark.View) error { calls++; return stop })
		require.ErrorIs(t, err, stop)
		require.Equal(t, 1, calls)
		clear(b)
		clear(kept[0]["Questions"].([]map[string]any)[0]["Name Wire"].([]byte))
		require.Equal(t, query(t)[12:25], kept[1]["Questions"].([]map[string]any)[0]["Name Wire"])
	}
	_, err := shark.Scan(ctx, bytes.NewReader(nil), nil)
	require.Error(t, err)
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	_, err = shark.Scan(canceled, bytes.NewReader(nil), func(shark.View) error { return nil })
	require.ErrorIs(t, err, context.Canceled)
}

// The view may skip presentation work, never a refusal, state transition or
// message. Compare every retained projection after recycling the input bytes.
func TestEnterpriseViews(t *testing.T) {
	for i, raw := range slices.Concat(enterpriseCaptures(t), otherCaptures(t), quicCaptures(t)) {
		var events []*shark.Event
		want, err := shark.Analyze(context.Background(), bytes.NewReader(raw), func(e *shark.Event) error {
			events = append(events, e)
			return nil
		}, pcaputil.WithProtocolDeferred(true))
		require.NoError(t, err)
		next := 0
		fields := make([]map[string]any, len(events))
		got, err := shark.Scan(context.Background(), bytes.NewReader(raw), func(v shark.View) error {
			if next >= len(events) {
				return errors.New("extra event")
			}
			e := events[next]
			if e.Protocol != v.Protocol() || e.ID != v.ID() || e.TransactionID != v.TransactionID() || e.ResponseTo != v.ResponseTo() || e.Status != v.Status() || e.Source != v.Source() || e.Destination != v.Destination() || e.Transport != v.Transport() || e.Offset != v.Offset() || e.Direction != v.Direction() || e.Length != v.Length() || e.FlowID != v.FlowID() || e.Domain != v.Domain() || e.Error != v.Error() || !e.Timestamp.Equal(v.Timestamp()) || !bytes.Equal(e.Raw, v.Raw()) {
				return fmt.Errorf("file %d event %d changed: %s/%s vs %s/%s", i+1, next, e.Protocol, e.Status, v.Protocol(), v.Status())
			}
			f, err := v.Fields()
			if e.Status == "decoded" || e.Status == "deferred" {
				if err != nil {
					return fmt.Errorf("file %d event %d %s: %w", i+1, next, e.Protocol, err)
				}
				fields[next] = f
			} else if err == nil || f != nil {
				return fmt.Errorf("accepted diagnostic %d", next)
			}
			next++
			return nil
		})
		require.NoError(t, err)
		require.Equal(t, len(events), next)
		require.Equal(t, want, got)
		clear(raw)
		for k, e := range events {
			if e.Status != "decoded" && e.Status != "deferred" {
				continue
			}
			f, err := e.GetFields()
			require.NoError(t, err)
			err = e.VisitFields(func(borrowed map[string]any) error {
				if !reflect.DeepEqual(f, borrowed) {
					return fmt.Errorf("file %d event %d %s borrowed field mismatch", i+1, k, e.Protocol)
				}
				return nil
			})
			require.NoError(t, err)
			if !reflect.DeepEqual(f, fields[k]) {
				t.Fatalf("file %d event %d %s field mismatch", i+1, k, e.Protocol)
			}
		}
	}
}

func BenchmarkEnterpriseScan(b *testing.B) {
	for _, mode := range []string{"Metadata", "DNS", "All"} {
		b.Run(mode, func(b *testing.B) {
			benchmarkEnterprise(b, func(raw []byte, r *replayCounts) (shark.Stats, error) {
				return shark.Scan(context.Background(), bytes.NewReader(raw), func(v shark.View) error {
					r.observe(v.Protocol(), v.Status(), v.Length())
					if v.Status() != "decoded" && v.Status() != "deferred" {
						return nil
					}
					if mode == "All" || mode == "DNS" && v.Protocol() == "dns" {
						if f, err := v.Fields(); err != nil || f == nil {
							return fmt.Errorf("%s fields: %v", v.Protocol(), err)
						}
					}
					return nil
				}, pcaputil.WithTCPReassemblyWorkers(1), pcaputil.WithOnTCPReassemblyStats(r.capture))
			})
		})
	}
}

func BenchmarkOtherScan(b *testing.B) {
	benchmarkCaptures(b, otherCaptures(b), otherWant, func(raw []byte, r *replayCounts) (shark.Stats, error) {
		return shark.Scan(context.Background(), bytes.NewReader(raw), func(v shark.View) error {
			r.observe(v.Protocol(), v.Status(), v.Length())
			return nil
		}, pcaputil.WithTCPReassemblyWorkers(1), pcaputil.WithOnTCPReassemblyStats(r.capture))
	})
}

func BenchmarkDNSScan(b *testing.B) {
	const n = 1024
	raw := dnsCapture(b, false, n)
	b.SetBytes(int64(n * len(query(b))))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		events := 0
		s, err := shark.Scan(context.Background(), bytes.NewReader(raw), func(v shark.View) error {
			if v.Protocol() == "dns" && v.Status() == "deferred" {
				events++
			}
			return nil
		}, pcaputil.WithTCPReassemblyWorkers(1))
		if err != nil || events != n || s.Deferred != n {
			b.Fatal(err, events, s.Deferred)
		}
	}
	b.StopTimer()
	rate := float64(n) * float64(b.N) / b.Elapsed().Seconds()
	b.ReportMetric(rate, "packets/s")
	b.ReportMetric(rate*float64(len(raw)-24-16*n)*8/n/1e6, "frame-Mbit/s")
}
