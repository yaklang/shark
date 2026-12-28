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
				p.captureConf = NewDefaultConfig()
				p.startWorkers()
				feeder = p.parallel.workers[0].pool
			}
			var flow *TrafficFlow
			feeder.onFlowCreated = func(f *TrafficFlow) { flow = f }
			openingBudgetFeed(feeder, reverse, 99, 0, true, false, false, "", 1)
			openingBudgetFeed(feeder, reverse, 103, 0, false, false, false, "def", 2)
			require.Equal(t, 3, feeder.pendingBytes)
			require.Equal(t, 1, feeder.pendingSegments)

			flow.Release()
			require.Zero(t, feeder.pendingBytes)
			require.Zero(t, feeder.pendingSegments)
			require.True(t, feeder.reservePending(3, 1), "the whole budget is available to other flows")
			feeder.releasePending(3, 1)
			if workers > 1 {
				require.Zero(t, p.parallel.budget.bytes)
				require.Zero(t, p.parallel.budget.segments)
			}
			p.Close()
			require.Zero(t, feeder.pendingBytes, "close does not release the budget again")
			require.Zero(t, feeder.pendingSegments)
		}
	}
}
