package pcaputil

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestFlowReleaseReturnsPendingBudget(t *testing.T) {
	for _, workers := range []int{1, 2} {
		for _, reverse := range []bool{false, true} {
			p := newTrafficPool(context.Background(), TCPReassemblyOptions{Workers: workers, MaxPendingBytes: 3, MaxTotalPendingBytes: 3})
			feeder := p
			if workers > 1 {
				p.StartWorkers()
				feeder = p.WorkerPool(0)
			}
			var flow *TrafficFlow
			feeder.SetOnFlowCreated(func(f *TrafficFlow) { flow = f })
			openingBudgetFeed(feeder, reverse, 99, 0, true, false, false, "", 1)
			openingBudgetFeed(feeder, reverse, 103, 0, false, false, false, "def", 2)
			require.Equal(t, 3, feeder.PendingBytes())
			require.Equal(t, 1, feeder.PendingSegments())

			flow.Release()
			require.Zero(t, feeder.PendingBytes())
			require.Zero(t, feeder.PendingSegments())
			require.True(t, feeder.ReservePending(3, 1), "the whole budget is available to other flows")
			feeder.ReleasePending(3, 1)
			if workers > 1 {
				require.Zero(t, p.WorkerBudgetBytes())
				require.Zero(t, p.WorkerBudgetSegments())
			}
			p.Close()
			require.Zero(t, feeder.PendingBytes(), "close does not release the budget again")
			require.Zero(t, feeder.PendingSegments())
		}
	}
}
