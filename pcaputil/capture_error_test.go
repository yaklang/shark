package pcaputil

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestStartReportsDeviceOpenFailure(t *testing.T) {
	const first, second = "shark-missing-0", "shark-missing-1"
	for _, spec := range []struct {
		name    string
		options []CaptureOption
	}{
		{"device", []CaptureOption{WithDevice(first, second)}},
		{"adapter", []CaptureOption{WithDeviceAdapter(&DeviceAdapter{DeviceName: first}, &DeviceAdapter{DeviceName: second})}},
		{"cached", []CaptureOption{WithDevice(first, second), WithEnableCache(true)}},
	} {
		t.Run(spec.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			err := Start(append(spec.options, WithContext(ctx))...)
			require.ErrorContains(t, err, first)
			require.ErrorContains(t, err, second)
			require.NoError(t, ctx.Err(), "open failure must not wait for cancellation")
		})
	}
}
