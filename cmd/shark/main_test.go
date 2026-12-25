package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCommands(t *testing.T) {
	const query = "123401000001000000000000076578616d706c6503636f6d0000010001"
	const ethernet = "060708090a0b000102030405080045000039000000004011f6b0c0000201c0000202afc8003500250000"
	const header = "d4c3b2a1020004000000000000000000ffff0000010000002a000000000000004700000047000000"
	capture, err := hex.DecodeString(header + ethernet + query)
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "example.pcap")
	require.NoError(t, os.WriteFile(path, capture, 0600))
	run := func(args ...string) (string, error) {
		app := newApp()
		var buf bytes.Buffer
		app.Writer = &buf
		app.ErrWriter = &buf
		err := app.Run(append([]string{"shark"}, args...))
		return buf.String(), err
	}
	msg, err := run("decode", "--rule", "application-layer.dns", "--entry", "DNS", "--hex", query)
	require.NoError(t, err)
	require.True(t, json.Valid([]byte(msg)))
	require.Contains(t, msg, "example")
	_, err = run("decode", "--rule", "application-layer.dns", "--hex", "zz")
	require.Error(t, err)
	events, err := run("events", "-r", path, "--match", "absent", "--match", "example")
	require.NoError(t, err)
	require.True(t, json.Valid([]byte(events)))
	require.Contains(t, events, `"Protocol":"dns"`)
	require.Contains(t, events, `"matches":[1]`)
	empty, err := run("events", "-r", path, "--match", "absent")
	require.NoError(t, err)
	require.Empty(t, empty)
	_, err = run("events", "-r", path, "--match", "(")
	require.Error(t, err)
	for _, mode := range []struct{ flag, status string }{{"", "deferred"}, {"--eager", "decoded"}} {
		args := []string{"scan", "-r", path}
		if mode.flag != "" {
			args = append(args, mode.flag)
		}
		report, err := run(args...)
		require.NoError(t, err)
		require.JSONEq(t, `{"packets":1,"captured_bytes":71,"input_bytes":29,"events":1,"protocols":{"dns":{"`+mode.status+`":1}}}`, report)
	}
	_, err = run("scan", "extra")
	require.Error(t, err)
	frames, err := run("-r", path, "--json")
	require.NoError(t, err)
	require.Contains(t, frames, "example.com")
}

func TestSharkSubcommandsTrailingUnexpectedEOFAndStrictMode(t *testing.T) {
	const query = "123401000001000000000000076578616d706c6503636f6d0000010001"
	const ethernet = "060708090a0b000102030405080045000039000000004011f6b0c0000201c0000202afc8003500250000"
	const header = "d4c3b2a1020004000000000000000000ffff0000010000002a000000000000004700000047000000"
	baseCapture, err := hex.DecodeString(header + ethernet + query)
	require.NoError(t, err)

	truncated := append(bytes.Clone(baseCapture), 0x2b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
	path := filepath.Join(t.TempDir(), "trailing-eof.pcap")
	require.NoError(t, os.WriteFile(path, truncated, 0600))

	run := func(args ...string) (string, error) {
		app := newApp()
		var buf bytes.Buffer
		app.Writer = &buf
		app.ErrWriter = &buf
		err := app.Run(append([]string{"shark"}, args...))
		return buf.String(), err
	}

	// Default offline mode succeeds and outputs the first packet's DNS data.
	frames, err := run("-r", path, "--json")
	require.NoError(t, err)
	require.Contains(t, frames, "example.com")

	scanOut, err := run("scan", "-r", path)
	require.NoError(t, err)
	require.Contains(t, scanOut, `"dns"`)

	scanEagerOut, err := run("scan", "-r", path, "--eager")
	require.NoError(t, err)
	require.Contains(t, scanEagerOut, `"dns"`)

	eventsOut, err := run("events", "-r", path)
	require.NoError(t, err)
	require.Contains(t, eventsOut, `"Protocol":"dns"`)

	// Opt-in --strict fails on trailing unexpected EOF across all offline subcommands.
	_, err = run("-r", path, "--json", "--strict")
	require.Error(t, err)
	_, err = run("scan", "-r", path, "--strict")
	require.Error(t, err)
	_, err = run("events", "-r", path, "--strict")
	require.Error(t, err)
}
