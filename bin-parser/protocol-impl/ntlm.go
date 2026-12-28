package protocol_impl

import (
	"bytes"
	"io"

	"golang.org/x/text/encoding/unicode"

	"github.com/yaklang/shark/bin-parser/parser"
	utils2 "github.com/yaklang/shark/bin-parser/utils"
	"github.com/yaklang/shark/internal/log"
)

type AVPAIR struct {
	AvId  uint16
	AvLen uint16
	Value []byte
}

func ParseAVPAIRs(data []byte) (res []*AVPAIR) {
	reader := bytes.NewReader(data)
	for {
		v := &AVPAIR{}
		err := ParseSubProtocol(reader, v, "AV_PAIR")
		if err != nil {
			panic(err)
		}
		if v.AvId == 0 {
			return
		}
		res = append(res, v)
	}
}

type NegotiateMessage struct {
	Signature         [8]byte
	MessageType       uint32
	NegotiateFlags    uint32
	DomainNameFields  Field
	WorkstationFields Field
	Version           Version
	payload           *[]byte
}

func NewNegotiateMessage() *NegotiateMessage {
	res := &NegotiateMessage{}
	res.setPayload([]byte{})
	return res
}
func (n *NegotiateMessage) setPayload(payload []byte) {
	n.payload = &payload
	n.DomainNameFields.payload = n.payload
	n.DomainNameFields.base = 40
	n.WorkstationFields.payload = n.payload
	n.WorkstationFields.base = 40
}
func (n *NegotiateMessage) NewField(d []byte) Field {
	payload := *n.payload
	offset := len(payload) + 40
	f := Field{
		BufferOffset: uint32(offset),
		Length:       uint16(len(d)),
		MaxLength:    uint16(len(d)),
		payload:      n.payload,
		base:         40,
	}
	payload = append(payload, d...)
	*n.payload = payload
	return f
}
func ParseNegotiateMessage(data []byte) (*NegotiateMessage, error) {
	res := &NegotiateMessage{}
	reader := bytes.NewReader(data)
	err := ParseSubProtocol(reader, res, "NegotiateMessage")
	if err != nil {
		return nil, err
	}
	res.setPayload(data[40:])
	return res, nil
}

type ChallengeMessage struct {
	Signature        [8]byte
	MessageType      uint32
	TargetNameFields Field
	NegotiateFlags   uint32
	ServerChallenge  [8]byte
	Reserved         [8]byte
	TargetInfoFields Field
	Version          Version
	payload          *[]byte
}

func NewChallengeMessage() *ChallengeMessage {
	res := &ChallengeMessage{}
	res.SetPayload([]byte{})
	return res
}
func (n *ChallengeMessage) SetPayload(payload []byte) {
	n.payload = &payload
	n.TargetNameFields.payload = n.payload
	n.TargetNameFields.base = 56
	n.TargetInfoFields.payload = n.payload
	n.TargetInfoFields.base = 56
}
func (n *ChallengeMessage) NewField(d []byte) Field {
	payload := *n.payload
	offset := len(payload) + 56
	f := Field{
		BufferOffset: uint32(offset),
		Length:       uint16(len(d)),
		MaxLength:    uint16(len(d)),
		payload:      n.payload,
		base:         56,
	}
	payload = append(payload, d...)
	*n.payload = payload
	return f
}
func ParseChallengeMessage(data []byte) (*ChallengeMessage, error) {
	res := &ChallengeMessage{}
	reader := bytes.NewReader(data)
	err := ParseSubProtocol(reader, res, "ChallengeMessage")
	if err != nil {
		return nil, err
	}
	res.SetPayload(data[56:])
	return res, nil
}

type AuthenticationMessage struct {
	Signature                       [8]byte
	MessageType                     uint32
	LmChallengeResponseFields       Field
	NtChallengeResponseFields       Field
	DomainNameFields                Field
	UserNameFields                  Field
	WorkstationFields               Field
	EncryptedRandomSessionKeyFields Field
	NegotiateFlags                  [4]byte
	Version                         Version
	MIC                             [16]byte
	payload                         *[]byte
}

func NewAuthenticationMessage() *AuthenticationMessage {
	res := &AuthenticationMessage{}
	res.SetPayload([]byte{})
	return res
}
func (n *AuthenticationMessage) SetPayload(payload []byte) {
	n.payload = &payload
	fields := []*Field{&n.LmChallengeResponseFields, &n.DomainNameFields, &n.UserNameFields, &n.WorkstationFields, &n.NtChallengeResponseFields, &n.EncryptedRandomSessionKeyFields}
	for _, field := range fields {
		field.payload = n.payload
		field.base = 88
	}
}
func (n *AuthenticationMessage) NewField(d []byte) Field {
	payload := *n.payload
	offset := len(payload) + 88
	f := Field{
		BufferOffset: uint32(offset),
		Length:       uint16(len(d)),
		MaxLength:    uint16(len(d)),
		payload:      n.payload,
		base:         88,
	}
	payload = append(payload, d...)
	*n.payload = payload
	return f
}
func ParseAuthenticationMessage(data []byte) (*AuthenticationMessage, error) {
	res := &AuthenticationMessage{}
	reader := bytes.NewReader(data)
	err := ParseSubProtocol(reader, res, "AuthenticationMessage")
	if err != nil {
		return nil, err
	}
	res.SetPayload(data[88:])
	return res, nil
}

type Version struct {
	ProductMajorVersion uint8
	ProductMinorVersion uint8
	ProductBuild        uint16
	Reserved            [3]byte
	NTLMRevisionCurrent uint8
}
type Field struct {
	Length       uint16
	MaxLength    uint16
	BufferOffset uint32
	payload      *[]byte
	base         uint32
}

// Value returns the payload bytes the descriptor refers to. An empty field
// yields an empty slice; a range outside the payload yields nil.
func (f Field) Value() []byte {
	if f.Length == 0 {
		return []byte{}
	}
	if f.payload == nil || f.BufferOffset < f.base {
		return nil
	}
	start := uint64(f.BufferOffset - f.base)
	end := start + uint64(f.Length)
	if end > uint64(len(*f.payload)) {
		return nil
	}
	return (*f.payload)[start:end]
}
func (n *NegotiateMessage) Marshal() ([]byte, error) {
	res, err := GenSubProtocol(n, "NegotiateMessage")
	if err != nil {
		return nil, err
	}
	res = append(res, *n.payload...)
	return res, nil
}
func (n *ChallengeMessage) Marshal() ([]byte, error) {
	res, err := GenSubProtocol(n, "ChallengeMessage")
	if err != nil {
		return nil, err
	}
	res = append(res, *n.payload...)
	return res, nil
}
func (n *AuthenticationMessage) Marshal() ([]byte, error) {
	res, err := GenSubProtocol(n, "AuthenticationMessage")
	if err != nil {
		return nil, err
	}
	res = append(res, *n.payload...)
	return res, nil
}
func ParseSubProtocol(reader io.Reader, v any, key string) error {
	node, err := parser.ParseBinary(reader, "application-layer.ntlm", key)
	if err != nil {
		return err
	}
	err = utils2.NodeToStruct(node, v)
	if err != nil {
		return err
	}
	return nil
}
func GenSubProtocol(data any, key string) ([]byte, error) {
	node, err := parser.GenerateBinary(data, "application-layer.ntlm", key)
	if err != nil {
		return nil, err
	}
	d := utils2.NodeToBytes(node)
	return d, nil
}
func UnicodeEncode(p string) []byte {
	res, err := unicode.UTF16(unicode.LittleEndian, unicode.IgnoreBOM).NewEncoder().Bytes([]byte(p))
	if err != nil {
		log.Errorf("unicode encode error: %v", err)
	}
	return res
}
