package pcaputil

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/yaklang/shark/internal/trafficfixture"
)

func replayFiles(t testing.TB, pcap []byte, options ...CaptureOption) []*File {
	t.Helper()
	var mu sync.Mutex
	var files []*File
	opts := append([]CaptureOption{WithOnFile(func(f *File) { mu.Lock(); files = append(files, f); mu.Unlock() })}, options...)
	require.NoError(t, ReplayPcap(bytes.NewReader(pcap), opts...))
	sort.Slice(files, func(i, j int) bool { return files[i].EventID < files[j].EventID })
	return files
}

func fileSHA256(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// The expected hashes were produced by tshark 4.4 --export-objects on the same
// captures. tshark also exports SMB named pipes, which are not files here.
// Its ftp-data export of ndpi-ftp drops an out-of-order segment; the expected
// value there is tshark's follow,tcp,raw stream, which matches the capture.
func TestFileExtractionMatchesTsharkExports(t *testing.T) {
	type want struct {
		protocol, direction, filename string
		size                          int64
		complete                      bool
		sha256                        string
	}
	cases := []struct {
		capture, keys string
		count         int
		want          []want
	}{
		{capture: "../testdata/enterprise-traffic-analysis/lateral-movement-psexec/capture.pcapng", count: 1, want: []want{
			{"smb2", "upload", "PSEXESVC.exe", 145568, true, "141b2190f51397dbd0dfde0e3904b264c91b6f81febc823ff0c33da980b69944"},
		}},
		{capture: "../testdata/enterprise-traffic-analysis/redline-infostealer-2023-07/capture.pcap", count: 7, want: []want{
			{"smb2", "download", `coolweathercoat.com\Policies\{31B2F340-016D-11D2-945F-00C04FB984F9}\Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf`, 1098, true, "01406b7bd612a8321213382482e44ea2c7b5467b57e17e9c135eab2a8221faea"},
			{"smb2", "download", `coolweathercoat.com\Policies\{31B2F340-016D-11D2-945F-00C04FB984F9}\Machine\Registry.pol`, 2806, true, "28e7587990dba721cab6cc6f064202eeb6dbfea12f0471bf18bd860a748bb0b8"},
			{"smb2", "download", `coolweathercoat.com\Policies\{31B2F340-016D-11D2-945F-00C04FB984F9}\gpt.ini`, 22, true, "4cac14573e271cd786fdfc02287143fd3de95cbbd84754d29bd3387ecd914669"},
			{"http", "download", "", 14, true, "abc074e8c11608e0b0accd67106b0f4c91b7056d0756227fba77ec0eda248612"},
			{"http", "download", "czx.jpg", 169, true, "5b111ef9f2dbaf8e8870567dc8e2302efe2b0feb9d4ba62ce74c1039ab663523"},
		}},
		{capture: "../testdata/enterprise-traffic-analysis/http-dga-c2/capture.pcapng", count: 4, want: []want{
			{"http", "download", "db54a845.top2020298.sig", 256, true, "a0718ae77fc25e1d38cd992683aaffe4edaae538f8d7feb10bc8762030612ee3"},
			{"http", "download", "2014", 324, true, "d811eb5af1ba132dd05c621bc6d9c72204d87bf6de78c81063bc2456ba3c2f27"},
			{"http", "upload", "en", 4464, true, "3fa31e8d261fafbf21a297c2492c852fce2b9de6879a6965f204b99451d17179"},
			{"http", "download", "en", 49, true, "eb4aa544d0d860bd78eaea0efc59a05a1ae95d63907f4244e59aeca8c17079ad"},
		}},
		{capture: "../testdata/enterprise-traffic-analysis/https-keylog-dridex/capture.pcap", keys: "../testdata/enterprise-traffic-analysis/https-keylog-dridex/capture.keys", count: 13, want: []want{
			{"http", "download", "invest_20.dll", 463872, true, "31cf42b2a7c5c558f44cfc67684cc344c17d4946d3a1e0b2cecb8eb58173cb2f"},
			{"http", "download", "docs.php", 393, true, "456e7660b4dcf401a5b188a39714c84cd0e303d4f6a3c3dd403f887c25416bd1"},
		}},
		{capture: "../testdata/enterprise-traffic-analysis/host-user-identification/Wireshark-tutorial-identifying-hosts-and-users-3-of-5.pcap", count: 49, want: []want{
			// gzip, 6642 bytes on the wire
			{"http", "download", "yvu8zri.js", 16486, true, "3a6c984d7cb8267eb441c426e924aa9377358d4fd295243b3ca82bcd0a7bcee7"},
			// chunked
			{"http", "download", "statehistoricalparks", 86034, true, "1aa18752fca2f820ad64d1b830e0b84d8246fd7a5525dbc0c440df738cc9a7d4"},
		}},
		{capture: "../bin-parser/testdata/protocol-corpus/captures/ndpi/ndpi-tftp.pcap", count: 1, want: []want{
			{"tftp", "download", "rfc1350.txt", 24599, true, "39c9534e5fa6fecd3ac083ffd6256c2cc9a58f9f1058cb2e472d1782040231f9"},
		}},
		{capture: "../bin-parser/testdata/protocol-corpus/captures/ndpi/ndpi-ftp.pcap", count: 1, want: []want{
			// The 150 reply announces 1048576 bytes; the capture holds the first 109440.
			{"ftp", "download", "1MB.zip", 109440, false, "e7bdd0dc6a20da6a5d685ef7a4c9dff386e3eaea3bcb7841cf9af358368feb3d"},
		}},
	}
	for _, tc := range cases {
		t.Run(tc.capture[strings.LastIndex(tc.capture, "/testdata/")+10:], func(t *testing.T) {
			raw, err := trafficfixture.ReadFile(tc.capture)
			require.NoError(t, err)
			opts := []CaptureOption{WithTCPReassemblyWorkers(1)}
			if tc.keys != "" {
				text, err := trafficfixture.ReadFile(tc.keys)
				require.NoError(t, err)
				keys, err := ParseTLSKeyLog(string(text))
				require.NoError(t, err)
				opts = append(opts, WithTLSSecrets(keys))
			}
			files := replayFiles(t, raw, opts...)
			require.Len(t, files, tc.count)
			got := map[string]*File{}
			for _, f := range files {
				require.NotEmpty(t, f.CommunityID)
				got[f.SHA256] = f
			}
			for _, w := range tc.want {
				f := got[w.sha256]
				require.NotNil(t, f, "missing %s %s", w.filename, w.sha256)
				require.Equal(t, w, want{f.Protocol, f.Direction, f.Filename, f.Size, f.Complete, f.SHA256})
			}
		})
	}
}

func TestFileExtractionSMB2WriteHashesAndMetadata(t *testing.T) {
	raw, err := trafficfixture.ReadFile("../testdata/enterprise-traffic-analysis/lateral-movement-psexec/capture.pcapng")
	require.NoError(t, err)
	var content []byte
	files := replayFiles(t, raw, WithTCPReassemblyWorkers(2), WithFileExtraction(FileExtraction{MaxContentBytes: 1 << 20}),
		WithOnFile(func(f *File) { content = f.Content }))
	require.Len(t, files, 1)
	f := files[0]
	require.Equal(t, "75b55bb34dac9d02740b9ad6b6820360", f.MD5)
	require.Equal(t, "a17c21b909c56d93d978014e63fb06926eaea8e7", f.SHA1)
	require.Equal(t, "application/x-dosexec", f.MIME)
	require.Equal(t, `\\172.16.66.36\ADMIN$\PSEXESVC.exe`, f.URI)
	require.EqualValues(t, 145568, f.DeclaredSize)
	require.Equal(t, "tcp", f.Transport)
	require.Equal(t, f.SHA256, fileSHA256(content))
	require.False(t, f.ContentTruncated)
}

func httpFilePcap(t *testing.T, request, response string) []byte {
	t.Helper()
	return binTestPcap(t, []tcpStep{
		{seq: 0, syn: true},
		{seq: 0, syn: true, reverse: true},
		{seq: 1, data: request},
		{seq: 1, data: response, reverse: true},
		{seq: 1 + uint32(len(response)), fin: true, reverse: true},
		{seq: 1 + uint32(len(request)), fin: true},
	}, 80, false, false)
}

func gzipBytes(t *testing.T, b []byte) []byte {
	var out bytes.Buffer
	w := gzip.NewWriter(&out)
	_, err := w.Write(b)
	require.NoError(t, err)
	require.NoError(t, w.Close())
	return out.Bytes()
}

func chunk(b []byte) string {
	var s strings.Builder
	for len(b) > 0 {
		n := min(len(b), 7)
		fmt.Fprintf(&s, "%x\r\n%s\r\n", n, b[:n])
		b = b[n:]
	}
	return s.String() + "0\r\n\r\n"
}

func TestFileExtractionHTTPDecoding(t *testing.T) {
	plain := []byte(strings.Repeat("shark file extraction ", 40))
	zipped := gzipBytes(t, plain)
	get := "GET /dl/report.txt?x=1 HTTP/1.1\r\nHost: example.test\r\n\r\n"

	t.Run("chunked gzip", func(t *testing.T) {
		response := "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n" + chunk(zipped)
		files := replayFiles(t, httpFilePcap(t, get, response), WithFileExtraction(FileExtraction{MaxContentBytes: 4096}))
		require.Len(t, files, 1)
		f := files[0]
		require.True(t, f.Complete, f.Incomplete)
		require.Equal(t, plain, f.Content)
		require.Equal(t, fileSHA256(plain), f.SHA256)
		require.Equal(t, "", f.ContentEncoding)
		require.EqualValues(t, -1, f.DeclaredSize)
		require.Equal(t, "report.txt", f.Filename)
		require.Equal(t, "/dl/report.txt?x=1", f.URI)
		require.Equal(t, "example.test", f.Host)
		require.Equal(t, "text/plain", f.ContentType)
		require.Equal(t, "text/plain", f.MIME)
		require.Equal(t, "192.0.2.2:80", f.Source)
		require.Equal(t, "download", f.Direction)
	})
	t.Run("raw encoding", func(t *testing.T) {
		response := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: %d\r\n\r\n%s", len(zipped), zipped)
		files := replayFiles(t, httpFilePcap(t, get, response), WithFileExtraction(FileExtraction{RawEncoding: true}))
		require.Len(t, files, 1)
		require.Equal(t, fileSHA256(zipped), files[0].SHA256)
		require.Equal(t, "gzip", files[0].ContentEncoding)
		require.EqualValues(t, len(zipped), files[0].DeclaredSize)
		require.True(t, files[0].Complete)
		require.Nil(t, files[0].Content)
	})
	t.Run("corrupt gzip", func(t *testing.T) {
		bad := append(bytes.Clone(zipped[:len(zipped)-12]), make([]byte, 12)...)
		response := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: %d\r\n\r\n%s", len(bad), bad)
		files := replayFiles(t, httpFilePcap(t, get, response))
		require.Len(t, files, 1)
		require.False(t, files[0].Complete)
		require.Contains(t, files[0].Incomplete, "content decoding failed")
	})
	t.Run("decoded limit", func(t *testing.T) {
		response := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: %d\r\n\r\n%s", len(zipped), zipped)
		files := replayFiles(t, httpFilePcap(t, get, response), WithFileExtraction(FileExtraction{MaxDecodedBytes: 100}))
		require.Len(t, files, 1)
		require.False(t, files[0].Complete)
		require.Contains(t, files[0].Incomplete, "decoded size exceeds the limit")
	})
	t.Run("unsupported encoding", func(t *testing.T) {
		response := "HTTP/1.1 200 OK\r\nContent-Encoding: br\r\nContent-Length: 4\r\n\r\nabcd"
		files := replayFiles(t, httpFilePcap(t, get, response))
		require.Len(t, files, 1)
		require.Equal(t, "br", files[0].ContentEncoding)
		require.True(t, files[0].Complete)
		require.EqualValues(t, 4, files[0].Size)
	})
	t.Run("range", func(t *testing.T) {
		response := "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-3/10\r\nContent-Length: 4\r\n\r\nMZab"
		files := replayFiles(t, httpFilePcap(t, get, response))
		require.Len(t, files, 1)
		require.False(t, files[0].Complete)
		require.Equal(t, "partial content bytes 0-3/10", files[0].Incomplete)
		require.EqualValues(t, 10, files[0].DeclaredSize)
		require.Equal(t, "application/x-dosexec", files[0].MIME)
	})
	t.Run("upload and disposition", func(t *testing.T) {
		post := "POST /upload HTTP/1.1\r\nHost: example.test\r\nContent-Length: 5\r\n\r\nhello"
		response := "HTTP/1.1 200 OK\r\nContent-Disposition: attachment; filename=\"..\\\\evil.exe\"\r\nContent-Length: 2\r\n\r\nMZ"
		files := replayFiles(t, httpFilePcap(t, post, response))
		require.Len(t, files, 2)
		require.Equal(t, []string{"upload", "upload"}, []string{files[0].Direction, files[0].Filename})
		require.Equal(t, "192.0.2.1:12345", files[0].Source)
		require.Equal(t, []string{"download", "evil.exe"}, []string{files[1].Direction, files[1].Filename})
	})
	t.Run("omitted body", func(t *testing.T) {
		body := strings.Repeat("x", 4096)
		budget := WithProtocolBudget(1024, 1<<20)
		response := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
		files := replayFiles(t, httpFilePcap(t, get, response), budget, WithFileExtraction(FileExtraction{MaxContentBytes: 1 << 20}))
		require.Len(t, files, 1)
		require.True(t, files[0].Complete, files[0].Incomplete)
		require.EqualValues(t, 4096, files[0].DeclaredSize)
		require.EqualValues(t, 4096, files[0].Size)
		require.Equal(t, fileSHA256([]byte(body)), files[0].SHA256)
		require.Equal(t, "report.txt", files[0].Filename)
		require.True(t, files[0].ContentTruncated)

		response = fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s", 2*len(body), body)
		files = replayFiles(t, httpFilePcap(t, get, response), budget)
		require.Len(t, files, 1)
		require.False(t, files[0].Complete)
		require.Contains(t, files[0].Incomplete, "body boundary was not reached")
		require.EqualValues(t, 4096, files[0].Size)
		require.EqualValues(t, 8192, files[0].DeclaredSize)

		response = "HTTP/1.0 200 OK\r\n\r\n" + body
		files = replayFiles(t, httpFilePcap(t, get, response), budget)
		require.Len(t, files, 1)
		require.True(t, files[0].Complete, files[0].Incomplete)
		require.Equal(t, fileSHA256([]byte(body)), files[0].SHA256)
		require.EqualValues(t, -1, files[0].DeclaredSize)

		response = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + chunk([]byte(body))
		files = replayFiles(t, httpFilePcap(t, get, response), budget)
		require.Len(t, files, 1)
		require.False(t, files[0].Complete)
		require.Empty(t, files[0].SHA256)
	})
}

type recordingWriter struct {
	bytes.Buffer
	closed bool
}

func (w *recordingWriter) Close() error { w.closed = true; return nil }

func TestFileExtractionContentLimits(t *testing.T) {
	body := strings.Repeat("0123456789", 100)
	pcap := httpFilePcap(t, "GET /a.bin HTTP/1.1\r\nHost: h\r\n\r\n", fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s", len(body), body))

	files := replayFiles(t, pcap, WithFileExtraction(FileExtraction{MaxContentBytes: 999}))
	require.True(t, files[0].ContentTruncated)
	require.Nil(t, files[0].Content)
	require.Equal(t, fileSHA256([]byte(body)), files[0].SHA256)

	files = replayFiles(t, pcap, WithFileExtraction(FileExtraction{MaxContentBytes: 1000, MaxBufferedBytes: 10}))
	require.True(t, files[0].ContentTruncated)

	var w recordingWriter
	var seen *File
	files = replayFiles(t, pcap, WithFileExtraction(FileExtraction{MaxContentBytes: 1000, Writer: func(f *File) io.Writer { seen = f; return &w }}))
	require.Same(t, seen, files[0])
	require.Equal(t, body, w.String())
	require.True(t, w.closed)
	require.Nil(t, files[0].Content)
	require.False(t, files[0].ContentTruncated)
}

// SMB2 messages are fed to the extractor directly: the cases need responses
// in an order no single capture flow exercises.
type smbTest struct {
	t     *testing.T
	x     *fileExtractor
	a     *binParser
	files []*File
	now   time.Time
	mid   uint64
}

func newSMBTest(t *testing.T) *smbTest {
	s := &smbTest{t: t, a: &binParser{}, now: time.Unix(1700000000, 0)}
	s.x = &fileExtractor{handlers: []func(*File){func(f *File) { s.files = append(s.files, f) }}}
	s.x.config.MaxContentBytes = 1 << 10
	s.x.prepare(&BinParserConfig{})
	return s
}

func (s *smbTest) send(response bool, command uint16, mid uint64, tree uint32, body []byte, data []byte) {
	h := make([]byte, smb2HeaderSize)
	binary.LittleEndian.PutUint32(h, smb2Magic)
	binary.LittleEndian.PutUint16(h[4:], 64)
	binary.LittleEndian.PutUint16(h[12:], command)
	if response {
		binary.LittleEndian.PutUint32(h[16:], smb2FlagResp)
	}
	binary.LittleEndian.PutUint64(h[24:], mid)
	binary.LittleEndian.PutUint32(h[36:], tree)
	binary.LittleEndian.PutUint64(h[40:], 7)
	msg := append(append(h, body...), data...)
	raw := append([]byte{0, byte(len(msg) >> 16), byte(len(msg) >> 8), byte(len(msg))}, msg...)
	src, dst := "192.0.2.1:50000", "192.0.2.2:445"
	if response {
		src, dst = dst, src
	}
	s.x.observe(s.a, &ProtocolEvent{Protocol: "smb2", Transport: "tcp", FlowID: 1, Raw: raw, Timestamp: s.now, Source: src, Destination: dst})
}

func (s *smbTest) treeConnect(tree uint32, shareType byte) {
	s.mid++
	s.send(false, smbTreeConnect, s.mid, 0, make([]byte, 8), nil)
	s.send(true, smbTreeConnect, s.mid, tree, []byte{16, 0, shareType, 0, 0, 0, 0, 0}, nil)
}

func (s *smbTest) create(tree uint32, name string, id byte, eof uint64) {
	s.mid++
	body := make([]byte, 56)
	utf16 := make([]byte, 0, 2*len(name))
	for _, r := range name {
		utf16 = append(utf16, byte(r), 0)
	}
	binary.LittleEndian.PutUint16(body[44:], smb2HeaderSize+56)
	binary.LittleEndian.PutUint16(body[46:], uint16(len(utf16)))
	s.send(false, smbCreate, s.mid, tree, body, utf16)
	resp := make([]byte, 88)
	binary.LittleEndian.PutUint64(resp[48:], eof)
	resp[64] = id
	s.send(true, smbCreate, s.mid, tree, resp, nil)
}

// read issues a READ request and returns a function sending its response.
func (s *smbTest) read(id byte, offset uint64, data string) func() {
	s.mid++
	mid := s.mid
	body := make([]byte, 48)
	binary.LittleEndian.PutUint64(body[8:], offset)
	body[16] = id
	s.send(false, smbRead, mid, 1, body, nil)
	return func() {
		resp := make([]byte, 16)
		resp[2] = smb2HeaderSize + 16
		binary.LittleEndian.PutUint32(resp[4:], uint32(len(data)))
		s.send(true, smbRead, mid, 1, resp, []byte(data))
	}
}

func (s *smbTest) close(id byte) {
	s.mid++
	body := make([]byte, 24)
	body[8] = id
	s.send(false, smbClose, s.mid, 1, body, nil)
	s.send(true, smbClose, s.mid, 1, make([]byte, 60), nil)
}

func TestFileExtractionSMB2Reassembly(t *testing.T) {
	t.Run("out of order reads", func(t *testing.T) {
		s := newSMBTest(t)
		s.treeConnect(1, 1)
		s.create(1, `dir\a.exe`, 1, 12)
		r0, r1, r2 := s.read(1, 0, "MZ00"), s.read(1, 4, "1111"), s.read(1, 8, "2222")
		r2()
		r1()
		r0()
		s.read(1, 2, "00")() // a re-read of hashed bytes changes nothing
		s.close(1)
		require.Len(t, s.files, 1)
		f := s.files[0]
		require.True(t, f.Complete, f.Incomplete)
		require.Equal(t, "MZ0011112222", string(f.Content))
		require.Equal(t, fileSHA256(f.Content), f.SHA256)
		require.Equal(t, "download", f.Direction)
		require.Equal(t, `dir\a.exe`, f.Filename)
		require.Equal(t, "192.0.2.2:445", f.Source)
		require.Zero(t, s.x.buffered.Load())
	})
	t.Run("gap", func(t *testing.T) {
		s := newSMBTest(t)
		s.create(1, "b.bin", 2, 12)
		s.read(2, 0, "aaaa")()
		s.read(2, 8, "cccc")()
		s.close(2)
		require.Len(t, s.files, 1)
		require.False(t, s.files[0].Complete)
		require.Equal(t, "missing bytes at offset 4", s.files[0].Incomplete)
		require.EqualValues(t, 4, s.files[0].Size)
		require.Zero(t, s.x.buffered.Load())
	})
	t.Run("short read", func(t *testing.T) {
		s := newSMBTest(t)
		s.create(1, "c.bin", 3, 100)
		s.read(3, 0, "abcd")()
		s.close(3)
		require.Equal(t, "4 of 100 declared bytes", s.files[0].Incomplete)
	})
	t.Run("pipe", func(t *testing.T) {
		s := newSMBTest(t)
		s.treeConnect(5, 2)
		s.create(5, "srvsvc", 4, 0)
		s.read(4, 0, "rpc")()
		s.close(4)
		require.Empty(t, s.files)
	})
	t.Run("idle and end", func(t *testing.T) {
		s := newSMBTest(t)
		s.create(1, "d.bin", 5, 4)
		s.read(5, 0, "dd")()
		s.now = s.now.Add(3 * time.Minute)
		s.create(1, "e.bin", 6, 4)
		s.read(6, 0, "ee")()
		require.Len(t, s.files, 1)
		require.Equal(t, "idle timeout before CLOSE", s.files[0].Incomplete)
		s.x.finish(s.a)
		require.Len(t, s.files, 2)
		require.Equal(t, "capture ended", s.files[1].Incomplete)
		require.Zero(t, s.x.buffered.Load())
	})
	t.Run("buffer bound", func(t *testing.T) {
		s := newSMBTest(t)
		s.x.config.MaxBufferedBytes = 8
		s.create(1, "f.bin", 7, 40)
		s.read(7, 20, strings.Repeat("x", 20))()
		s.read(7, 0, "head")()
		s.close(7)
		require.False(t, s.files[0].Complete)
		require.Contains(t, s.files[0].Incomplete, "exceeds buffer")
		require.Zero(t, s.x.buffered.Load())
	})
}

// Borrowed views and deferred decoding carry the same message bytes.
func TestFileExtractionWithProtocolViews(t *testing.T) {
	for _, name := range []string{
		"../testdata/enterprise-traffic-analysis/lateral-movement-psexec/capture.pcapng",
		"../testdata/enterprise-traffic-analysis/http-dga-c2/capture.pcapng",
	} {
		raw, err := trafficfixture.ReadFile(name)
		require.NoError(t, err)
		hashes := func(files []*File) (out []string) {
			for _, f := range files {
				out = append(out, f.SHA256)
			}
			return out
		}
		want := hashes(replayFiles(t, raw))
		require.NotEmpty(t, want)
		require.Equal(t, want, hashes(replayFiles(t, raw, WithOnProtocolView(func(ProtocolView) {}))))
		require.Equal(t, want, hashes(replayFiles(t, raw, WithProtocolDeferred(true), WithOnProtocolMessage(func(*ProtocolEvent) {}))))
	}
}

func TestFileExtractionHTTPInterimResponses(t *testing.T) {
	const request = "GET /dl/report.txt HTTP/1.1\r\nHost: example.test\r\n\r\n"
	const response = "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc"
	const hints = "HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload\r\n\r\n"
	const cont = "HTTP/1.1 100 Continue\r\n\r\n"
	for _, interim := range []string{"", hints, cont, cont + hints} {
		files := replayFiles(t, httpFilePcap(t, request, interim+response))
		require.Len(t, files, 1)
		f := files[0]
		require.Equal(t, "report.txt", f.Filename)
		require.Equal(t, "/dl/report.txt", f.URI)
		require.Equal(t, "example.test", f.Host)
		require.Equal(t, fileSHA256([]byte("abc")), f.SHA256)
	}
}
