package pcaputil

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/yaklang/shark/internal/trafficfixture"
)

// A size announced for one transfer never describes another.
func TestFileExtractionFTPAnnouncedSize(t *testing.T) {
	for text, want := range map[string]int64{
		"150 Opening BINARY mode data connection for a.zip (1048576 bytes).\r\n": 1048576,
		"150 Opening data connection for copy (1).zip (12 bytes)\r\n":            12,
		"150 Here comes the listing (now).\r\n":                                  -1,
		"150 x (-3 bytes)\r\n":                                                   -1,
		"150 bytes)\r\n":                                                         -1,
	} {
		got := ftpAnnouncedSize([]byte(text))
		if want < 0 {
			require.Nil(t, got, text)
			continue
		}
		require.NotNil(t, got, text)
		require.Equal(t, want, *got)
	}
	var files []*File
	a, err := NewPacketAnalyzer(WithTCPReassemblyWorkers(1), WithOnFile(func(f *File) { files = append(files, f) }))
	require.NoError(t, err)
	control := openTCP(t, a, 40000, 21)
	control.send(1, "220 FTP server ready\r\n")
	transfer := func(port int, command, preliminary, data string) {
		control.send(0, "PASV\r\n")
		control.send(1, fmt.Sprintf("227 Entering Passive Mode (192,0,2,2,%d,%d)\r\n", port>>8, port&255))
		control.send(0, command+"\r\n")
		control.send(1, "150 "+preliminary+"\r\n")
		c := openTCP(t, a, uint16(port-10000), uint16(port))
		c.send(1, data)
		c.fin()
		control.send(1, "226 Transfer complete\r\n")
	}
	transfer(51201, "LIST", "Here comes the listing (999 bytes)", "a.txt\r\n")
	transfer(51202, "RETR a.txt", "Opening data connection", "aaaa")
	transfer(51203, "RETR b.txt", "Opening data connection for b.txt (9 bytes)", "bbbb")
	transfer(51204, "RETR c.txt", "Opening data connection for c.txt (4 bytes)", "cccc")
	control.fin()
	require.NoError(t, a.Close())
	require.Len(t, files, 3)
	require.EqualValues(t, -1, files[0].DeclaredSize)
	require.True(t, files[0].Complete, files[0].Incomplete)
	require.Equal(t, "4 of 9 declared bytes", files[1].Incomplete)
	require.True(t, files[2].Complete, files[2].Incomplete)
	require.EqualValues(t, 4, files[2].DeclaredSize)
}

func tftpDownload(file, mode, options string, body string) []tftpPublicStep {
	steps := []tftpPublicStep{{0, 40000, 69, []byte("\x00\x01" + file + "\x00" + mode + "\x00" + options)}}
	if options != "" {
		steps = append(steps, tftpPublicStep{1, 50000, 40000, []byte("\x00\x06tsize\x005\x00")}, tftpPublicStep{0, 40000, 50000, []byte{0, 4, 0, 0}})
	}
	return append(steps, tftpPublicStep{1, 50000, 40000, []byte("\x00\x03\x00\x01" + body)}, tftpPublicStep{0, 40000, 50000, []byte{0, 4, 0, 1}})
}

func TestFileExtractionTFTPAnnouncedSize(t *testing.T) {
	for body, want := range map[string]string{"hello": "", "hell": "4 of 5 declared bytes"} {
		var files []*File
		tftpPublicPackets(t, tftpDownload("a", "octet", "tsize\x000\x00", body), WithOnFile(func(f *File) { files = append(files, f) }))
		require.Len(t, files, 1)
		require.EqualValues(t, 5, files[0].DeclaredSize)
		require.Equal(t, want, files[0].Incomplete)
	}
}

// Asking for files must not change what the event stream says.
func TestFileExtractionLeavesEventsAlone(t *testing.T) {
	compare := func(t *testing.T, without, with []*ProtocolEvent) {
		t.Helper()
		require.NotEmpty(t, without)
		require.Equal(t, len(without), len(with))
		for i, e := range without {
			got := with[i]
			require.Equal(t, e.Session, got.Session, "event %d", i)
			require.Equal(t, e.Fields, got.Fields, "event %d", i)
			require.Equal(t, []any{e.ID, e.Protocol, e.Profile, e.Status, e.Error, e.Summary}, []any{got.ID, got.Protocol, got.Profile, got.Status, got.Error, got.Summary})
			require.Equal(t, e.ApplicationObjectDirection(), got.ApplicationObjectDirection())
		}
	}
	for _, name := range []string{"ndpi-ftp.pcap", "ndpi-tftp.pcap"} {
		t.Run(name, func(t *testing.T) {
			raw, err := trafficfixture.ReadFile("../bin-parser/testdata/protocol-corpus/captures/ndpi/" + name)
			require.NoError(t, err)
			without, _, err := binReplay(t, raw, 1)
			require.NoError(t, err)
			var files int
			with, _, err := binReplay(t, raw, 1, WithOnFile(func(*File) { files++ }))
			require.NoError(t, err)
			require.Equal(t, 1, files)
			compare(t, without, with)
		})
	}
	for _, mode := range []string{"octet", "netascii"} {
		t.Run(mode, func(t *testing.T) {
			steps := tftpDownload("a", mode, "", "hello")
			without, _ := tftpPublicPackets(t, steps)
			with, _ := tftpPublicPackets(t, steps, WithOnFile(func(*File) {}))
			compare(t, without, with)
		})
	}
	// Assembly the caller configured keeps reporting to the caller.
	var files int
	events, _ := tftpPublicPackets(t, tftpDownload("a", "octet", "", "hello"), WithProtocolTFTPFileAssembly(69, 100), WithOnFile(func(*File) { files++ }))
	require.Equal(t, 1, files)
	require.Equal(t, []byte("hello"), events[len(events)-1].Session["File Bytes"])
}

func TestFileExtractionConfiguration(t *testing.T) {
	prepare := func(options ...CaptureOption) (*CaptureConfig, error) {
		c := NewDefaultConfig()
		for _, option := range options {
			require.NoError(t, option(c))
		}
		return c, c.prepareBinParser()
	}
	c, err := prepare(WithFileExtraction(FileExtraction{}))
	require.NoError(t, err)
	require.Nil(t, c.binParser, "limits alone start no parser")
	c, err = prepare(WithFileExtraction(FileExtraction{}), WithOnProtocolMessage(func(*ProtocolEvent) {}))
	require.NoError(t, err)
	require.Nil(t, c.binParser.files)
	require.Zero(t, c.binParser.config.TFTPFilePort)

	onFile := WithOnFile(func(*File) {})
	c, err = prepare(onFile, WithProtocolDecodeAs("udp", 69, "syslog"))
	require.NoError(t, err)
	require.Zero(t, c.binParser.config.TFTPFileBytesLimit)
	require.Equal(t, 16<<20, c.binParser.config.FTPFileBytesLimit)

	c, err = prepare(onFile, WithProtocolBudget(1<<20, 4<<20))
	require.NoError(t, err)
	require.Equal(t, 2<<20, c.binParser.config.FTPFileBytesLimit)
	require.Equal(t, 4<<20, c.binParser.config.TFTPFileBytesLimit)
	require.EqualValues(t, 4<<20, c.files.config.MaxBufferedBytes)

	c, err = prepare(onFile, WithProtocolFTPFileAssembly(77), WithProtocolTFTPFileAssembly(1069, 88))
	require.NoError(t, err)
	require.Equal(t, 77, c.binParser.config.FTPFileBytesLimit)
	require.EqualValues(t, 1069, c.binParser.config.TFTPFilePort)
	require.False(t, c.files.hideFTP || c.files.hideTFTP)
}
