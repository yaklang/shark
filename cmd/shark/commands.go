package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"

	"github.com/yaklang/urfavecli"

	"github.com/yaklang/shark"
	"github.com/yaklang/shark/match"
	"github.com/yaklang/shark/pcaputil"
)

var commands = []cli.Command{
	{Name: "rules", Usage: "List protocol rule files, entry points and coverage as JSON", Action: func(c *cli.Context) error {
		if c.NArg() != 0 {
			return errors.New("rules takes no arguments")
		}
		return json.NewEncoder(c.App.Writer).Encode(shark.Protocols())
	}},
	{Name: "decode", Usage: "Decode one framed message from hex or binary stdin", Flags: []cli.Flag{
		cli.StringFlag{Name: "rule", Usage: "Dotted rule path, e.g. application-layer.dns"},
		cli.StringFlag{Name: "entry", Usage: "Entry node, e.g. DNS"},
		cli.StringFlag{Name: "hex", Usage: "Hexadecimal message (default: binary stdin)"},
	}, Action: decode},
	{Name: "scan", Usage: "Count protocol events and diagnostics in pcap or pcapng as JSON", Flags: []cli.Flag{
		cli.StringFlag{Name: "read,r", Value: "-", Usage: "Capture path or - for stdin"},
		cli.BoolFlag{Name: "eager", Usage: "Decode owned events before counting them"},
		cli.BoolFlag{Name: "strict", Usage: "Fail on truncated capture records, TCP sequence gaps, or malformed frames"},
		cli.BoolFlag{Name: "ignore-embedded-secrets", Usage: "Validate and discard PCAPNG secret blocks; supply authorized keys separately with --tls-keylog"},
		cli.StringFlag{Name: "tls-keylog", Usage: "Authorized NSS key log (bounded TLS/QUIC AEAD profiles; never exported)"},
	}, Action: scan},
	{Name: "events", Usage: "Stream protocol events from pcap or pcapng as JSON Lines", Flags: []cli.Flag{
		cli.StringFlag{Name: "read,r", Value: "-", Usage: "Capture path or - for stdin"},
		cli.StringSliceFlag{Name: "match", Usage: "Keep payloads matching any pattern (repeatable)"},
		cli.BoolFlag{Name: "strict", Usage: "Fail on truncated capture records, TCP sequence gaps, or malformed frames"},
		cli.BoolFlag{Name: "ignore-embedded-secrets", Usage: "Validate and discard PCAPNG secret blocks; supply authorized keys separately with --tls-keylog"},
		cli.StringFlag{Name: "tls-keylog", Usage: "Authorized NSS key log (bounded TLS/QUIC AEAD profiles; never exported)"},
	}, Action: events},
}

func decode(c *cli.Context) error {
	rule := c.String("rule")
	if c.NArg() != 0 || rule == "" {
		return errors.New("usage: shark decode --rule NAME [--entry NODE] [--hex HEX]")
	}
	const limit = 16 << 20
	var data []byte
	var err error
	if c.IsSet("hex") {
		data, err = hex.DecodeString(strings.TrimSpace(c.String("hex")))
	} else {
		data, err = io.ReadAll(io.LimitReader(os.Stdin, limit+1))
	}
	if err != nil {
		return err
	}
	if len(data) > limit {
		return errors.New("decode: input exceeds 16 MiB")
	}
	var keys []string
	if entry := c.String("entry"); entry != "" {
		keys = []string{entry}
	}
	result, err := shark.ParseStructured(data, rule, keys...)
	if err != nil {
		return err
	}
	return json.NewEncoder(c.App.Writer).Encode(result)
}
func events(c *cli.Context) error {
	if c.NArg() != 0 {
		return errors.New("usage: shark events [-r FILE] [--match PATTERN]")
	}
	input := os.Stdin
	var err error
	if path := c.String("read"); path != "-" {
		input, err = os.Open(path)
		if err != nil {
			return err
		}
		defer input.Close()
	}
	var patterns *match.Set
	if list := c.StringSlice("match"); len(list) > 0 {
		patterns, err = match.Compile(list...)
		if err != nil {
			return fmt.Errorf("match: %w", err)
		}
		defer patterns.Close()
	}
	opts, err := captureSecretOptions(c)
	if err != nil {
		return err
	}
	opts = append(opts, pcaputil.WithTCPReassemblyOptions(pcaputil.TCPReassemblyOptions{Workers: 1, AllowIncomplete: !c.Bool("strict")}))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	out := json.NewEncoder(c.App.Writer)
	_, err = shark.Analyze(ctx, input, func(e *shark.Event) error {
		var hits []int
		if patterns != nil {
			ids, err := patterns.Indexes(e.Raw)
			if err != nil || len(ids) == 0 {
				return err
			}
			hits = ids
		}
		return out.Encode(struct {
			*shark.Event
			Matches []int `json:"matches,omitempty"`
		}{e, hits})
	}, opts...)
	return err
}

func captureSecretOptions(c *cli.Context) ([]shark.CaptureOption, error) {
	var opts []shark.CaptureOption
	if c.Bool("ignore-embedded-secrets") {
		opts = append(opts, pcaputil.WithIgnoreEmbeddedSecrets(true))
	}
	if path := c.String("tls-keylog"); path != "" {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		data, err := io.ReadAll(io.LimitReader(f, (1<<20)+1))
		f.Close()
		if err != nil {
			return nil, err
		}
		keys, err := pcaputil.ParseTLSKeyLog(string(data))
		if err != nil {
			return nil, err
		}
		opts = append(opts, pcaputil.WithTLSSecrets(keys))
	}
	return opts, nil
}
