package ntlm

import (
	"encoding/binary"
	"fmt"

	"github.com/yaklang/shark/internal/codec"
)

const (
	flagUnicode     = 0x00000001
	flagTarget      = 0x00000004
	flagDomain      = 0x00001000
	flagWorkstation = 0x00002000
	flagTargetInfo  = 0x00800000
)

// Message is an NTLMSSP token whose payload fields all lie inside it. The
// fields alias the token; one that is empty or that the flags disable is nil.
type Message struct {
	Type, Flags                        uint32
	Domain, User, Workstation          []byte
	Target, TargetInfo                 []byte
	LMResponse, NTResponse, SessionKey []byte
}

type descriptor struct {
	field *[]byte
	at    int
	flag  uint32 // MS-NLMP ignores the descriptor on receipt without this flag
}

// Parse checks the token and adds its version and target information to
// fields, whose keys all carriers share (MS-NLMP 2.2.1).
func Parse(fields map[string]any, w []byte) (Message, error) {
	if len(w) < 12 || len(w) > 65535 || string(w[:8]) != "NTLMSSP\x00" {
		return Message{}, fmt.Errorf("ntlm: invalid bounded signature/header")
	}
	m := Message{Type: binary.LittleEndian.Uint32(w[8:])}
	header, flagsAt := 0, 0
	var descriptors []descriptor
	switch m.Type {
	case 1:
		header, flagsAt = 32, 12
		descriptors = []descriptor{{&m.Domain, 16, flagDomain}, {&m.Workstation, 24, flagWorkstation}}
	case 2:
		header, flagsAt = 48, 20
		descriptors = []descriptor{{&m.Target, 12, flagTarget}, {&m.TargetInfo, 40, flagTargetInfo}}
	case 3:
		header, flagsAt = 64, 60
		descriptors = []descriptor{{&m.LMResponse, 12, 0}, {&m.NTResponse, 20, 0}, {&m.Domain, 28, 0}, {&m.User, 36, 0}, {&m.Workstation, 44, 0}, {&m.SessionKey, 52, 0}}
	default:
		return Message{}, fmt.Errorf("ntlm: unsupported message type")
	}
	if len(w) < header {
		return Message{}, fmt.Errorf("ntlm: truncated fixed header")
	}
	m.Flags = binary.LittleEndian.Uint32(w[flagsAt:])
	header, ok := version(fields, w, m.Flags, header)
	if !ok {
		return Message{}, fmt.Errorf("ntlm: truncated version")
	}
	for _, d := range descriptors {
		n, offset := uint64(binary.LittleEndian.Uint16(w[d.at:])), uint64(binary.LittleEndian.Uint32(w[d.at+4:]))
		if n == 0 || m.Flags&d.flag != d.flag {
			continue
		}
		if offset < uint64(header) || offset+n > uint64(len(w)) {
			return Message{}, fmt.Errorf("ntlm: security buffer at byte %d outside token", d.at)
		}
		*d.field = w[offset : offset+n]
	}
	targetInfo(fields, m.TargetInfo)
	return m, nil
}

// Text decodes a name. ok is false for names in the OEM code page, which the
// token does not identify; NEGOTIATE only offers Unicode and never uses it.
func (m Message) Text(name []byte) (text string, ok bool, err error) {
	if m.Type == 1 || m.Flags&flagUnicode == 0 {
		return "", false, nil
	}
	text, err = codec.DecodeUTF16(binary.LittleEndian, name)
	return text, true, err
}
