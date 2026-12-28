package pcaputil

import (
	"bytes"
	"fmt"
	"io"
	"math"
	"math/rand"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/stretchr/testify/require"
	"github.com/yaklang/shark/internal/trafficfixture"
)

// tcpTalk is one TCP connection fed to a PacketAnalyzer segment by segment.
type tcpTalk struct {
	t     *testing.T
	a     *PacketAnalyzer
	ports [2]uint16
	seq   [2]uint32
}

func openTCP(t *testing.T, a *PacketAnalyzer, client, server uint16) *tcpTalk {
	c := &tcpTalk{t: t, a: a, ports: [2]uint16{client, server}, seq: [2]uint32{100, 900}}
	c.packet(0, layers.TCP{SYN: true}, "")
	c.packet(1, layers.TCP{SYN: true, ACK: true}, "")
	c.packet(0, layers.TCP{ACK: true}, "")
	return c
}

func (c *tcpTalk) packet(dir int, tcp layers.TCP, data string) {
	c.t.Helper()
	ends := [2]net.IP{{192, 0, 2, 1}, {192, 0, 2, 2}}
	ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: ends[dir], DstIP: ends[1-dir]}
	tcp.SrcPort, tcp.DstPort = layers.TCPPort(c.ports[dir]), layers.TCPPort(c.ports[1-dir])
	tcp.Seq, tcp.Ack, tcp.Window = c.seq[dir], c.seq[1-dir], 65535
	require.NoError(c.t, tcp.SetNetworkLayerForChecksum(ip))
	eth := &layers.Ethernet{SrcMAC: net.HardwareAddr{0, 1, 2, 3, 4, 5}, DstMAC: net.HardwareAddr{6, 7, 8, 9, 10, 11}, EthernetType: layers.EthernetTypeIPv4}
	buf := gopacket.NewSerializeBuffer()
	require.NoError(c.t, gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, ip, &tcp, gopacket.Payload(data)))
	raw := buf.Bytes()
	require.NoError(c.t, c.a.Feed(raw, gopacket.CaptureInfo{Timestamp: time.Unix(1700000000, 0), CaptureLength: len(raw), Length: len(raw)}, layers.LinkTypeEthernet))
	c.seq[dir] += uint32(len(data))
	if tcp.SYN || tcp.FIN {
		c.seq[dir]++
	}
}

func (c *tcpTalk) send(dir int, data string) { c.packet(dir, layers.TCP{ACK: true, PSH: true}, data) }

func (c *tcpTalk) fin() {
	c.packet(1, layers.TCP{ACK: true, FIN: true}, "")
	c.packet(0, layers.TCP{ACK: true, FIN: true}, "")
	c.packet(1, layers.TCP{ACK: true}, "")
}

func httpOK(body string) string {
	return fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
}

func TestFileStreamPlacesDataInAnyOrder(t *testing.T) {
	newStream := func(config FileExtraction) *fileStream {
		x := &fileExtractor{config: config}
		return x.newStream(&File{DeclaredSize: -1})
	}
	want := make([]byte, 3000)
	random := rand.New(rand.NewSource(1))
	random.Read(want)
	s := newStream(FileExtraction{MaxBufferedBytes: 1 << 20, MaxContentBytes: 1 << 20})
	for _, i := range random.Perm(300) {
		s.writeAt(int64(i*10), want[i*10:min(len(want), i*10+15)]) // overlapping pieces
	}
	require.Nil(t, s.ahead, "an empty heap must not pin its array")
	f := s.finish("")
	require.True(t, f.Complete, f.Incomplete)
	require.True(t, bytes.Equal(want, f.Content))
	require.Zero(t, s.x.buffered.Load())

	// Single bytes in reverse order: bounded in number and charged for more
	// than their payload.
	s = newStream(FileExtraction{MaxBufferedBytes: 1 << 30})
	for i := maxFileChunks; i > 0; i-- {
		s.writeAt(int64(i), []byte{1})
	}
	require.Len(t, s.ahead, maxFileChunks)
	require.EqualValues(t, maxFileChunks*(fileChunkOverhead+1), s.x.buffered.Load())
	s.writeAt(maxFileChunks+1, []byte{1})
	require.Empty(t, s.ahead)
	require.Zero(t, s.x.buffered.Load())
	require.Contains(t, s.finish("").Incomplete, "exceeds buffer")

	s = newStream(FileExtraction{MaxBufferedBytes: math.MaxInt64, MaxContentBytes: math.MaxInt})
	s.writeFrom(math.MaxInt64-4, []byte("last"))
	s.writeFrom(0, []byte("head"))
	s.writeFrom(math.MaxInt64-3, []byte("beyond"))
	f = s.finish("")
	require.Contains(t, f.Incomplete, "out of range")
	require.Equal(t, "head", string(f.Content))
	require.Zero(t, s.x.buffered.Load())
}

type brokenWriter struct{ in string }

func (w brokenWriter) Write(p []byte) (int, error) {
	if w.in == "Write" {
		panic(w.in)
	}
	return len(p), nil
}

func (w brokenWriter) Close() error {
	if w.in == "Close" {
		panic(w.in)
	}
	return nil
}

// A panic in user code is reported once and costs neither other files nor
// other handlers, and never leaves a lock behind.
func TestFileExtractionContainsPanics(t *testing.T) {
	smb, err := trafficfixture.ReadFile("../testdata/enterprise-traffic-analysis/lateral-movement-psexec/capture.pcapng")
	require.NoError(t, err)
	web := httpFilePcap(t, "GET /a.bin HTTP/1.1\r\nHost: h\r\n\r\n", httpOK("body"))
	for name, pcap := range map[string][]byte{"smb2": smb, "http": web} {
		for _, in := range []string{"Writer", "Write", "Close"} {
			t.Run(name+" "+in, func(t *testing.T) {
				var files []*File
				err := ReplayPcap(bytes.NewReader(pcap), WithTCPReassemblyWorkers(2),
					WithFileExtraction(FileExtraction{Writer: func(*File) io.Writer {
						if in == "Writer" {
							panic(in)
						}
						return brokenWriter{in}
					}}),
					WithOnFile(func(f *File) { files = append(files, f) }))
				require.ErrorContains(t, err, "file writer panic: "+in)
				require.Len(t, files, 1)
				require.True(t, files[0].Complete, files[0].Incomplete)
				require.True(t, files[0].ContentTruncated)
				require.NotEmpty(t, files[0].SHA256)
			})
		}
		t.Run(name+" handler", func(t *testing.T) {
			var files []*File
			err := ReplayPcap(bytes.NewReader(pcap), WithOnFile(func(*File) { panic("first") }), WithOnFile(func(f *File) { files = append(files, f) }))
			require.ErrorContains(t, err, "file callback panic: first")
			require.Len(t, files, 1)
		})
	}
}

func TestFileExtractionHandlersOwnTheirFile(t *testing.T) {
	var first, last *File
	pcap := httpFilePcap(t, "GET /a.bin HTTP/1.1\r\nHost: h\r\n\r\n", httpOK("body"))
	require.NoError(t, ReplayPcap(bytes.NewReader(pcap), WithFileExtraction(FileExtraction{MaxContentBytes: 10}),
		WithOnFile(func(f *File) { first = f; f.Filename = "changed"; clear(f.Content) }),
		WithOnFile(func(f *File) { last = f })))
	require.NotSame(t, first, last)
	require.Equal(t, "a.bin", last.Filename)
	require.Equal(t, "body", string(last.Content))
}

// One slow writer must not hold up the files of other connections.
func TestFileExtractionSlowWriterBlocksOnlyItsFlow(t *testing.T) {
	const flows = 8
	var mu sync.Mutex
	delivered := map[string]bool{}
	others := make(chan struct{})
	var once sync.Once
	a, err := NewPacketAnalyzer(WithTCPReassemblyWorkers(4),
		WithFileExtraction(FileExtraction{Writer: func(f *File) io.Writer {
			if f.Filename == "0" {
				select {
				case <-others:
				case <-time.After(20 * time.Second):
					t.Error("no other file was delivered meanwhile")
				}
			}
			return nil
		}}),
		WithOnFile(func(f *File) {
			mu.Lock()
			delivered[f.Filename] = true
			mu.Unlock()
			once.Do(func() { close(others) })
		}))
	require.NoError(t, err)
	for i := range flows {
		c := openTCP(t, a, uint16(40000+i), 80)
		c.send(0, fmt.Sprintf("GET /%d HTTP/1.1\r\nHost: h\r\n\r\n", i))
		c.send(1, httpOK("body"))
		c.fin()
	}
	require.NoError(t, a.Close())
	require.Len(t, delivered, flows)
}

func TestFileExtractionHTTPBoundaries(t *testing.T) {
	const get = "GET /dl/report.txt HTTP/1.1\r\nHost: example.test\r\n\r\n"
	plain := []byte(strings.Repeat("shark ", 50))
	zipped := gzipBytes(t, plain)
	reply := func(headers string, body []byte) string {
		return fmt.Sprintf("HTTP/1.1 200 OK\r\n%sContent-Length: %d\r\n\r\n%s", headers, len(body), body)
	}
	one := func(t *testing.T, response string, config FileExtraction) *File {
		t.Helper()
		files := replayFiles(t, httpFilePcap(t, get, response), WithFileExtraction(config))
		require.Len(t, files, 1)
		return files[0]
	}
	t.Run("checksum behind the exact limit", func(t *testing.T) {
		config := FileExtraction{MaxDecodedBytes: int64(len(plain))}
		f := one(t, reply("Content-Encoding: gzip\r\n", zipped), config)
		require.True(t, f.Complete, f.Incomplete)
		bad := bytes.Clone(zipped)
		bad[len(bad)-8] ^= 1
		f = one(t, reply("Content-Encoding: gzip\r\n", bad), config)
		require.Contains(t, f.Incomplete, "invalid checksum")
		f = one(t, reply("Content-Encoding: gzip\r\n", zipped[:len(zipped)-4]), config)
		require.Contains(t, f.Incomplete, "unexpected EOF")
	})
	t.Run("decoder which cannot start", func(t *testing.T) {
		f := one(t, reply("Content-Encoding: gzip\r\n", []byte("not gzip at all")), FileExtraction{})
		require.False(t, f.Complete)
		require.Equal(t, "gzip", f.ContentEncoding)
	})
	t.Run("several codings", func(t *testing.T) {
		f := one(t, reply("Content-Encoding: gzip\r\nContent-Encoding: identity, GZIP\r\n", gzipBytes(t, zipped)), FileExtraction{})
		require.Equal(t, fileSHA256(plain), f.SHA256)
		require.Empty(t, f.ContentEncoding)
		f = one(t, reply("Content-Encoding: br, gzip\r\n", gzipBytes(t, []byte("brotli"))), FileExtraction{})
		require.Equal(t, fileSHA256([]byte("brotli")), f.SHA256)
		require.Equal(t, "br", f.ContentEncoding)
		f = one(t, reply("Content-Encoding: gzip, br\r\n", []byte("brotli")), FileExtraction{})
		require.Equal(t, "gzip, br", f.ContentEncoding)
		require.True(t, f.Complete)
		f = one(t, reply("Content-Encoding: "+strings.Repeat("gzip,", 2000)+"\r\n", zipped), FileExtraction{})
		require.Contains(t, f.Incomplete, "too many content codings")
	})
	t.Run("names", func(t *testing.T) {
		for disposition, want := range map[string]string{
			`".."`: "report.txt", `"a/.."`: "report.txt", `"."`: "report.txt", `"/"`: "report.txt", `"..\\..\\x.exe"`: "x.exe", `"dir/y"`: "y",
		} {
			f := one(t, reply("Content-Disposition: attachment; filename="+disposition+"\r\n", plain), FileExtraction{})
			require.Equal(t, want, f.Filename, disposition)
		}
		for uri, want := range map[string]string{"/a/..": "", "/": "", "/a/..%5c..%5cz.exe": "z.exe", "/a/%2e%2e": ""} {
			require.Equal(t, want, httpFilename("", uri), uri)
		}
	})
	t.Run("content range", func(t *testing.T) {
		for header, want := range map[string]int64{"bytes 0-3/-5": -1, "bytes 0-3/+5": -1, "bytes 0-3/*": -1, "bytes 0-3/99999999999999999999": -1, "bytes 0-3/10": 10} {
			f := one(t, "HTTP/1.1 206 Partial Content\r\nContent-Range: "+header+"\r\nContent-Length: 4\r\n\r\nabcd", FileExtraction{})
			require.Equal(t, want, f.DeclaredSize, header)
			require.Equal(t, "partial content "+header, f.Incomplete)
		}
		f := one(t, "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Range: bytes */10\r\nContent-Length: 4\r\n\r\noops", FileExtraction{})
		require.True(t, f.Complete, f.Incomplete)
		require.EqualValues(t, 4, f.DeclaredSize)
	})
	t.Run("nothing transferred", func(t *testing.T) {
		for _, response := range []string{
			"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
			"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
			reply("Content-Encoding: gzip\r\n", gzipBytes(t, nil)),
		} {
			require.Empty(t, replayFiles(t, httpFilePcap(t, get, response)))
		}
	})
	t.Run("pipelined requests keep their names", func(t *testing.T) {
		var requests, responses strings.Builder
		for i := range 100 {
			fmt.Fprintf(&requests, "GET /%d HTTP/1.1\r\nHost: h\r\n\r\n", i)
			responses.WriteString(httpOK(fmt.Sprint("body ", i)))
		}
		files := replayFiles(t, httpFilePcap(t, requests.String(), responses.String()), WithFileExtraction(FileExtraction{MaxPendingFiles: 1, MaxContentBytes: 20}))
		require.Len(t, files, 100)
		for _, f := range files {
			require.Equal(t, "body "+f.Filename, string(f.Content))
		}
	})
	t.Run("connection cut inside an omitted body", func(t *testing.T) {
		var w recordingWriter
		files := replayFiles(t, httpFilePcap(t, get, "HTTP/1.1 200 OK\r\nContent-Length: 9000\r\n\r\n"+strings.Repeat("x", 4096)),
			WithProtocolBudget(1024, 1<<20), WithFileExtraction(FileExtraction{Writer: func(*File) io.Writer { return &w }}))
		require.Len(t, files, 1)
		require.False(t, files[0].Complete)
		require.True(t, w.closed)
		require.Equal(t, 4096, w.Len())
	})
}
