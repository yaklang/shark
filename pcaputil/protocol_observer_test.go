package pcaputil

import (
	"bytes"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestProtocolEventObserverCoexistsAndAppends(t *testing.T) {
	wire := protocolAPICapture(t)
	var mu sync.Mutex
	var onEvents, obs1, obs2 []string
	err := ReplayPcap(bytes.NewReader(wire), WithTCPReassemblyWorkers(1),
		WithOnProtocolMessage(func(e *ProtocolEvent) {
			mu.Lock()
			onEvents = append(onEvents, e.Protocol+":"+string(e.Raw))
			mu.Unlock()
		}),
		WithProtocolEventObserver(func(e *ProtocolEvent) {
			mu.Lock()
			obs1 = append(obs1, e.Protocol+":"+string(e.Raw))
			mu.Unlock()
		}),
		WithProtocolEventObserver(func(e *ProtocolEvent) {
			mu.Lock()
			obs2 = append(obs2, e.Protocol+":"+string(e.Raw))
			mu.Unlock()
		}),
	)
	require.NoError(t, err)
	require.Len(t, onEvents, 2)
	require.Equal(t, onEvents, obs1)
	require.Equal(t, onEvents, obs2)
}

func TestProtocolEventObserverViewPoolSafety(t *testing.T) {
	wire := protocolAPICapture(t)
	var mu sync.Mutex
	var views, observed []string
	err := ReplayPcap(bytes.NewReader(wire), WithTCPReassemblyWorkers(1),
		WithProtocolEventObserver(func(e *ProtocolEvent) {
			mu.Lock()
			observed = append(observed, e.Protocol+":"+string(e.Raw))
			mu.Unlock()
		}),
		WithOnProtocolView(func(v ProtocolView) {
			mu.Lock()
			views = append(views, v.Protocol()+":"+string(v.Raw()))
			mu.Unlock()
		}),
	)
	require.NoError(t, err)
	require.Len(t, views, 2)
	require.Equal(t, views, observed)
}

func TestProtocolEventObserverRequiresExplicitParserActivation(t *testing.T) {
	wire := protocolAPICapture(t)
	var count int
	err := ReplayPcap(bytes.NewReader(wire), WithProtocolEventObserver(func(*ProtocolEvent) { count++ }))
	require.NoError(t, err)
	require.Zero(t, count, "observer alone must not force full parser activation")

	err = ReplayPcap(bytes.NewReader(wire), WithProtocolEventObserver(func(*ProtocolEvent) { count++ }), WithProtocolParserRequired(true))
	require.NoError(t, err)
	require.Equal(t, 2, count)
}
