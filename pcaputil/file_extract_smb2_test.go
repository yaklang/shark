package pcaputil

import (
	"bytes"
	"encoding/binary"
	"io"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

const smbTestSession = 7

// smbTest sends complete SMB2 messages through the framer, decoder and
// request matching of one flow.
type smbTest struct {
	t     *testing.T
	x     *fileExtractor
	f     *binFlow
	files []*File
	now   time.Time
	mid   uint64
}

func newSMBTest(t *testing.T, config FileExtraction) *smbTest {
	s := &smbTest{t: t, now: time.Unix(1700000000, 0)}
	if config.Writer == nil {
		config.MaxContentBytes = 1 << 10
	}
	c := NewDefaultConfig()
	require.NoError(t, WithOnFile(func(f *File) { s.files = append(s.files, f) })(c))
	require.NoError(t, WithFileExtraction(config)(c))
	require.NoError(t, c.prepareBinParser())
	s.x = c.files
	s.f = s.flow(1)
	return s
}

func (s *smbTest) flow(id uint64) *binFlow {
	return &binFlow{a: s.x.a, id: id, endpoints: [2]string{"192.0.2.1:50000", "192.0.2.2:445"}}
}

func (s *smbTest) request(wire []byte)  { s.f.feed(0, wire, s.now) }
func (s *smbTest) response(wire []byte) { s.f.feed(1, wire, s.now) }

// done closes the connection and checks that nothing outlives it.
func (s *smbTest) done() []*File {
	s.t.Helper()
	s.f.close(TrafficFlowCloseReason_FIN)
	require.Zero(s.t, s.x.buffered.Load())
	require.Zero(s.t, s.x.opens.Load())
	require.Zero(s.t, s.x.trees.Load())
	require.Zero(s.t, s.x.a.buffered.Load())
	return s.files
}

func (s *smbTest) next() uint64 { s.mid++; return s.mid }

func smbFID(id byte) []byte { return bytes.Repeat([]byte{id}, 16) }

func smbStatus(wire []byte, status uint32) []byte {
	binary.LittleEndian.PutUint32(wire[4+8:], status)
	return wire
}

// smbPut64 sets a body field of a single-command message.
func smbPut64(wire []byte, at int, v uint64) []byte {
	binary.LittleEndian.PutUint64(wire[4+smb2HeaderSize+at:], v)
	return wire
}

func smbTreeResp(mid uint64, tree uint32, share byte) []byte {
	wire := smb2TreeConnectResp(mid, smbTestSession, tree)
	wire[4+smb2HeaderSize+2] = share
	return wire
}

func smbCreateResp(mid uint64, tree uint32, id byte, eof uint64) []byte {
	return smbPut64(smb2CreateResp(mid, smbTestSession, tree, smbFID(id)), 48, eof)
}

func (s *smbTest) tree(tree uint32, path string, share byte) {
	mid := s.next()
	s.request(smb2TreeConnect(mid, smbTestSession, path))
	s.response(smbTreeResp(mid, tree, share))
}

func (s *smbTest) create(tree uint32, name string, id byte, eof uint64) {
	mid := s.next()
	s.request(smb2Create(mid, smbTestSession, tree, name))
	s.response(smbCreateResp(mid, tree, id, eof))
}

// read issues a READ request and returns a function sending its response.
func (s *smbTest) read(tree uint32, id byte, offset uint64, data string) func() {
	mid := s.next()
	s.request(smbPut64(smb2Read(mid, smbTestSession, tree, smbFID(id), uint32(len(data))), 8, offset))
	return func() { s.response(smb2ReadResp(mid, smbTestSession, tree, []byte(data))) }
}

// write issues a WRITE request and returns a function answering it.
func (s *smbTest) write(tree uint32, id byte, offset uint64, data string) func(status uint32, count int) {
	mid := s.next()
	s.request(smbPut64(smb2Write(mid, smbTestSession, tree, smbFID(id), []byte(data)), 8, offset))
	return func(status uint32, count int) {
		if status != 0 {
			s.response(smb2ErrorResponse(9, mid, smbTestSession, tree, status, nil))
			return
		}
		s.response(smb2WriteResp(mid, smbTestSession, tree, uint32(count)))
	}
}

func (s *smbTest) close(tree uint32, id byte) {
	mid := s.next()
	s.request(smb2Close(mid, smbTestSession, tree, smbFID(id)))
	s.response(smb2CloseResp(mid, smbTestSession, tree, nil))
}

const smbAccessDenied = 0xc0000022

func TestFileExtractionSMB2Reassembly(t *testing.T) {
	t.Run("out of order reads", func(t *testing.T) {
		s := newSMBTest(t, FileExtraction{})
		s.tree(1, `\\srv\disk`, 1)
		s.create(1, `dir\a.exe`, 1, 12)
		r0, r1, r2 := s.read(1, 1, 0, "MZ00"), s.read(1, 1, 4, "1111"), s.read(1, 1, 8, "2222")
		r2()
		r1()
		r0()
		s.read(1, 1, 2, "00")() // a re-read of hashed bytes changes nothing
		s.close(1, 1)
		require.Len(t, s.files, 1)
		f := s.files[0]
		require.True(t, f.Complete, f.Incomplete)
		require.Equal(t, "MZ0011112222", string(f.Content))
		require.Equal(t, fileSHA256(f.Content), f.SHA256)
		require.Equal(t, "download", f.Direction)
		require.Equal(t, `dir\a.exe`, f.Filename)
		require.Equal(t, `\\srv\disk\dir\a.exe`, f.URI)
		require.Equal(t, "192.0.2.2:445", f.Source)
		require.Len(t, s.done(), 1)
	})
	t.Run("gap", func(t *testing.T) {
		s := newSMBTest(t, FileExtraction{})
		s.create(1, "b.bin", 2, 12)
		s.read(1, 2, 0, "aaaa")()
		s.read(1, 2, 8, "cccc")()
		s.close(1, 2)
		f := s.done()[0]
		require.False(t, f.Complete)
		require.Equal(t, "missing bytes at offset 4", f.Incomplete)
		require.EqualValues(t, 4, f.Size)
		require.Equal(t, "b.bin", f.URI, "an unknown share adds no separator")
	})
	t.Run("short read", func(t *testing.T) {
		s := newSMBTest(t, FileExtraction{})
		s.create(1, "c.bin", 3, 100)
		s.read(1, 3, 0, "abcd")()
		s.close(1, 3)
		require.Equal(t, "4 of 100 declared bytes", s.done()[0].Incomplete)
	})
	t.Run("partial data status", func(t *testing.T) {
		s := newSMBTest(t, FileExtraction{})
		s.create(1, "c.bin", 3, 4)
		mid := s.next()
		s.request(smb2Read(mid, smbTestSession, 1, smbFID(3), 4))
		s.response(smbStatus(smb2ReadResp(mid, smbTestSession, 1, []byte("abcd")), smbBufferOverflow))
		s.close(1, 3)
		require.Equal(t, "abcd", string(s.done()[0].Content))
	})
	t.Run("pipe", func(t *testing.T) {
		s := newSMBTest(t, FileExtraction{})
		s.tree(5, `\\srv\IPC$`, smbSharePipe)
		s.create(5, "srvsvc", 4, 0)
		s.read(5, 4, 0, "rpc")()
		s.write(5, 4, 0, "rpc")(0, 3)
		s.close(5, 4)
		require.Empty(t, s.done())
	})
	t.Run("same file id in two trees", func(t *testing.T) {
		s := newSMBTest(t, FileExtraction{})
		s.create(1, "one", 1, 3)
		s.create(2, "two", 1, 3)
		s.read(1, 1, 0, "111")()
		s.read(2, 1, 0, "222")()
		s.close(2, 1)
		s.close(1, 1)
		files := s.done()
		require.Len(t, files, 2)
		require.Equal(t, []string{"two", "222", "one", "111"}, []string{files[0].Filename, string(files[0].Content), files[1].Filename, string(files[1].Content)})
	})
	t.Run("buffer bound", func(t *testing.T) {
		s := newSMBTest(t, FileExtraction{MaxBufferedBytes: 80})
		s.create(1, "f.bin", 7, 40)
		s.read(1, 7, 20, strings.Repeat("x", 20))()
		s.read(1, 7, 0, "head")()
		s.close(1, 7)
		f := s.done()[0]
		require.False(t, f.Complete)
		require.Contains(t, f.Incomplete, "exceeds buffer")
	})
	t.Run("offset out of range", func(t *testing.T) {
		s := newSMBTest(t, FileExtraction{})
		s.create(1, "f.bin", 7, 0)
		s.write(1, 7, 0, "head")(0, 4)
		s.write(1, 7, math.MaxUint64, "tail")(0, 4)
		s.close(1, 7)
		require.Contains(t, s.done()[0].Incomplete, "out of range")
	})
}

// Only bytes the server accepted belong to an uploaded file.
func TestFileExtractionSMB2WritesNeedAcceptance(t *testing.T) {
	var w recordingWriter
	s := newSMBTest(t, FileExtraction{Writer: func(*File) io.Writer { return &w }})
	s.tree(1, `\\srv\disk`, 1)
	s.create(1, "up.bin", 1, 0)
	first := s.write(1, 1, 0, "bad!")
	require.Zero(t, w.Len())
	first(smbAccessDenied, 0)
	require.Zero(t, w.Len())
	second, third := s.write(1, 1, 4, "5678"), s.write(1, 1, 0, "1234")
	second(0, 4)
	third(0, 4)
	s.close(1, 1)
	require.Equal(t, "12345678", w.String())
	require.True(t, w.closed)
	f := s.done()[0]
	require.True(t, f.Complete, f.Incomplete)
	require.Equal(t, "upload", f.Direction)
	require.Equal(t, "192.0.2.1:50000", f.Source)
	require.Equal(t, "192.0.2.2:445", f.Destination)

	for name, answer := range map[string]func(func(uint32, int)){
		"failed":     func(reply func(uint32, int)) { reply(smbAccessDenied, 0) },
		"short":      func(reply func(uint32, int)) { reply(0, 2) },
		"unanswered": func(func(uint32, int)) {},
	} {
		t.Run(name, func(t *testing.T) {
			s := newSMBTest(t, FileExtraction{})
			s.create(1, "up.bin", 1, 0)
			s.write(1, 1, 0, "1234")(0, 4)
			answer(s.write(1, 1, 4, "5678"))
			s.close(1, 1)
			f := s.done()[0]
			require.False(t, f.Complete)
			require.Contains(t, f.Incomplete, "of 8 written bytes were accepted")
		})
	}
}

func TestFileExtractionSMB2Compounds(t *testing.T) {
	const all64, all32 = math.MaxUint64, math.MaxUint32
	related := func(open []byte, mid uint64) []byte {
		return smb2CompoundWire(open, smb2Read(mid+1, all64, all32, smbFID(0xff), 4), smb2Close(mid+2, all64, all32, smbFID(0xff)))
	}
	for _, split := range []bool{false, true} {
		s := newSMBTest(t, FileExtraction{})
		s.request(related(smb2Create(10, smbTestSession, 1, "chain.bin"), 10))
		responses := [][]byte{smbCreateResp(10, 1, 9, 4), smb2ReadResp(11, smbTestSession, 1, []byte("data")), smb2CloseResp(12, smbTestSession, 1, nil)}
		if !split {
			responses = [][]byte{smb2CompoundWire(responses...)}
		}
		for _, r := range responses {
			s.response(r)
		}
		files := s.done()
		require.Len(t, files, 1, "split=%t", split)
		require.True(t, files[0].Complete, files[0].Incomplete)
		require.Equal(t, "data", string(files[0].Content))
		require.Equal(t, "chain.bin", files[0].Filename)
	}
	// A CREATE compounded behind its TREE_CONNECT names no tree of its own.
	for share, want := range map[byte]int{1: 1, smbSharePipe: 0} {
		s := newSMBTest(t, FileExtraction{})
		s.request(smb2CompoundWire(smb2TreeConnect(20, smbTestSession, `\\srv\x`), smb2Create(21, all64, all32, "name")))
		s.response(smb2CompoundWire(smbTreeResp(20, 6, share), smbCreateResp(21, 6, 3, 4)))
		s.read(6, 3, 0, "data")()
		s.close(6, 3)
		files := s.done()
		require.Len(t, files, want)
		if want > 0 {
			require.Equal(t, `\\srv\x\name`, files[0].URI)
		}
	}
}

// Messages the decoder refuses contribute nothing.
func TestFileExtractionSMB2RefusedMessages(t *testing.T) {
	for name, corrupt := range map[string]func(s *smbTest, mid uint64) []byte{
		"data beyond its command": func(s *smbTest, mid uint64) []byte {
			s.request(smb2Read(mid+1, smbTestSession, 1, smbFID(1), 4))
			first := smb2ReadResp(mid, smbTestSession, 1, []byte("abcd"))
			binary.LittleEndian.PutUint32(first[4+smb2HeaderSize+4:], 64)
			return smb2CompoundWire(first, smb2ReadResp(mid+1, smbTestSession, 1, []byte("efgh")))
		},
		"negative 32-bit length": func(_ *smbTest, mid uint64) []byte {
			wire := smb2ReadResp(mid, smbTestSession, 1, []byte("abcd"))
			binary.LittleEndian.PutUint32(wire[4+smb2HeaderSize+4:], 0xfffffff0)
			return wire
		},
		"unaligned next command": func(_ *smbTest, mid uint64) []byte {
			wire := smb2ReadResp(mid, smbTestSession, 1, bytes.Repeat([]byte{1}, 200))
			binary.LittleEndian.PutUint32(wire[4+20:], 97)
			return wire
		},
		"wrong structure size": func(_ *smbTest, mid uint64) []byte {
			wire := smb2ReadResp(mid, smbTestSession, 1, []byte("abcd"))
			wire[4+smb2HeaderSize] = 0
			return wire
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := newSMBTest(t, FileExtraction{})
			s.create(1, "f.bin", 1, 4)
			mid := s.next()
			s.request(smb2Read(mid, smbTestSession, 1, smbFID(1), 4))
			s.response(corrupt(s, mid))
			require.Empty(t, s.done())
			require.NoError(t, s.err())
		})
	}
	t.Run("negative end of file", func(t *testing.T) {
		s := newSMBTest(t, FileExtraction{})
		s.create(1, "f.bin", 1, 1<<63)
		s.read(1, 1, 0, "abcd")()
		s.close(1, 1)
		require.Empty(t, s.done())
	})
}

func (s *smbTest) err() error {
	if e := s.x.a.err.Load(); e != nil {
		return e.err
	}
	return nil
}

func TestFileExtractionSMB2Lifetime(t *testing.T) {
	start := func(t *testing.T) *smbTest {
		s := newSMBTest(t, FileExtraction{})
		s.tree(1, `\\srv\one`, 1)
		s.tree(2, `\\srv\two`, 1)
		s.create(1, "one", 1, 9)
		s.create(2, "two", 2, 9)
		s.read(1, 1, 0, "111")()
		s.read(2, 2, 0, "222")()
		s.write(1, 1, 3, "unanswered")
		return s
	}
	small := func(command uint16, mid uint64, tree uint32) (request, response []byte) {
		body := []byte{4, 0, 0, 0}
		return smb2TCP(append(smb2Hdr(command, 0, mid, smbTestSession, tree), body...)), smb2TCP(append(smb2Hdr(command, 1, mid, smbTestSession, tree), body...))
	}
	t.Run("tree disconnect", func(t *testing.T) {
		s := start(t)
		request, response := small(4, s.next(), 1)
		s.request(request)
		s.response(response)
		require.Len(t, s.files, 1)
		require.Equal(t, "tree disconnected before CLOSE", s.files[0].Incomplete)
		require.EqualValues(t, 1, s.x.trees.Load())
		require.EqualValues(t, 1, s.x.opens.Load())
		require.EqualValues(t, 3, s.x.buffered.Load(), "only the kept content of the other file")
		require.Len(t, s.done(), 2)
	})
	t.Run("logoff", func(t *testing.T) {
		s := start(t)
		request, response := small(2, s.next(), 0)
		s.request(request)
		s.response(response)
		require.Len(t, s.files, 2)
		require.Equal(t, "session logged off before CLOSE", s.files[0].Incomplete)
		require.Zero(t, s.x.trees.Load())
		require.Zero(t, s.x.buffered.Load())
		s.done()
	})
	t.Run("connection end", func(t *testing.T) {
		files := start(t).done()
		require.Len(t, files, 2)
		require.Equal(t, "connection ended before the file did", files[0].Incomplete)
	})
	t.Run("reopened id", func(t *testing.T) {
		s := start(t)
		s.create(1, "again", 1, 3)
		require.Len(t, s.files, 1)
		require.Equal(t, "opened again before CLOSE", s.files[0].Incomplete)
		s.done()
	})
	t.Run("idle", func(t *testing.T) {
		s := start(t)
		s.now = s.now.Add(3 * time.Minute)
		s.read(2, 2, 3, "222")()
		require.Len(t, s.files, 1)
		require.Equal(t, "one", s.files[0].Filename)
		require.Equal(t, "idle timeout before CLOSE", s.files[0].Incomplete)
		s.done()
	})
	t.Run("another connection is ahead in time", func(t *testing.T) {
		s := start(t)
		slow := s.f
		s.f, s.now = s.flow(2), s.now.Add(time.Hour)
		s.create(3, "late", 3, 3)
		s.read(3, 3, 0, "333")()
		s.f.close(TrafficFlowCloseReason_FIN)
		require.Len(t, s.files, 1)
		require.Equal(t, "late", s.files[0].Filename)
		s.f, s.now = slow, s.now.Add(-time.Hour)
		s.read(2, 2, 3, "222222")()
		s.close(2, 2)
		require.Len(t, s.files, 2)
		require.True(t, s.files[1].Complete, s.files[1].Incomplete)
		s.done()
	})
	t.Run("bounded maps", func(t *testing.T) {
		s := newSMBTest(t, FileExtraction{MaxPendingFiles: 3})
		for i := byte(1); i < 10; i++ {
			s.tree(uint32(i), `\\srv\share`, 1)
			s.create(uint32(i), "f", i, 1)
		}
		require.EqualValues(t, 3, s.x.trees.Load())
		require.EqualValues(t, 3, s.x.opens.Load())
		s.close(1, 1)
		s.create(1, "g", 11, 1)
		require.EqualValues(t, 3, s.x.opens.Load())
		s.done()
	})
}
