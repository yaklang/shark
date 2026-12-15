package pcaputil

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/stretchr/testify/require"
)

func TestBackgroundHandler(t *testing.T) {
	var count, count1 atomic.Int64
	var swg sync.WaitGroup
	swg.Add(2)
	firstCtx, stopFirst := context.WithTimeout(context.Background(), 2*time.Second)
	defer stopFirst()
	secondCtx, stopSecond := context.WithTimeout(context.Background(), 4*time.Second)
	defer stopSecond()
	go func() {
		defer swg.Done()
		err := Start(
			WithEmptyDeviceStop(true),
			WithDevice("en1"),
			WithEveryPacket(func(packet gopacket.Packet) {
				count.Add(1)
			}),
			WithContext(firstCtx),
			WithEnableCache(true),
			WithMockPcapOperation(&MockPcapOperation{}),
		)
		if err != nil {
			t.Error(err)
		}
	}()

	go func() {
		defer swg.Done()
		err := Start(
			WithEmptyDeviceStop(true),
			WithDevice("en1"),
			WithEveryPacket(func(packet gopacket.Packet) {
				count1.Add(1)
			}),
			WithContext(secondCtx),
			WithEnableCache(true),
			WithMockPcapOperation(&MockPcapOperation{}),
		)
		if err != nil {
			t.Error(err)
		}
	}()
	swg.Wait()
	first, second := count.Load(), count1.Load()

	if second-first < 10 {
		t.Fatal("count1-count < 10")
	}
}

func TestStartEnableCacheNotifiesInterfaceCreatedBeforeCaptureStarted(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var interfaceCreated atomic.Bool
	err := Start(
		WithEmptyDeviceStop(true),
		WithDevice("cache-created-order-test"),
		WithContext(ctx),
		WithEnableCache(true),
		WithMockPcapOperation(&MockPcapOperation{}),
		WithNetInterfaceCreated(func(handle *PcapHandleWrapper) {
			interfaceCreated.Store(true)
		}),
		WithCaptureStartedCallback(func() {
			if !interfaceCreated.Load() {
				t.Error("capture started before net interface created callback ran")
			}
			cancel()
		}),
	)
	require.NoError(t, err)
	require.True(t, interfaceCreated.Load(), "net interface created callback was not called")
}
