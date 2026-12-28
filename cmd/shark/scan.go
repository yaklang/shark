package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/signal"

	"github.com/yaklang/urfavecli"
	"github.com/yaklang/shark"
	"github.com/yaklang/shark/pcaputil"
)

// scan keeps a bounded set of protocol/status counters. A frame can yield
// zero or multiple events and a reassembled message can span many frames.
func scan(c *cli.Context) error {
	if c.NArg() != 0 {
		return errors.New("usage: shark scan [-r FILE] [--eager]")
	}
	input := os.Stdin
	if path := c.String("read"); path != "-" {
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		input = f
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	var report struct {
		Packets   uint64                       `json:"packets"`
		Captured  uint64                       `json:"captured_bytes"`
		Input     uint64                       `json:"input_bytes"`
		Events    uint64                       `json:"events"`
		Protocols map[string]map[string]uint64 `json:"protocols"`
	}
	report.Protocols = make(map[string]map[string]uint64)
	count := func(protocol, status string) error {
		if protocol == "" {
			protocol = "unknown"
		}
		states := report.Protocols[protocol]
		if states == nil {
			states = make(map[string]uint64)
			report.Protocols[protocol] = states
		}
		states[status]++
		report.Events++
		return nil
	}
	opts, err := captureSecretOptions(c)
	if err != nil {
		return err
	}
	opts = append(opts,
		pcaputil.WithTCPReassemblyOptions(pcaputil.TCPReassemblyOptions{Workers: 1, AllowIncomplete: !c.Bool("strict")}),
		pcaputil.WithOnTCPReassemblyStats(func(s pcaputil.TCPReassemblyStats) {
			report.Packets, report.Captured = s.CapturedPackets, s.CapturedBytes
		}),
	)
	var stats shark.Stats
	if c.Bool("eager") {
		stats, err = shark.Analyze(ctx, input, func(e *shark.Event) error {
			return count(e.Protocol, e.Status)
		}, opts...)
	} else {
		stats, err = shark.Scan(ctx, input, func(v shark.View) error {
			return count(v.Protocol(), v.Status())
		}, opts...)
	}
	if err != nil {
		return err
	}
	report.Input = stats.InputBytes
	return json.NewEncoder(c.App.Writer).Encode(report)
}
