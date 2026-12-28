package protocol_impl

import (
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNtlmMessage(t *testing.T) {
	testData := []byte("test")
	negMsg := NewNegotiateMessage()
	testField := negMsg.NewField(testData)
	negMsg.DomainNameFields = testField
	negPayload, err := negMsg.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	negMagRes, err := ParseNegotiateMessage(negPayload)
	if err != nil {
		t.Fatal(err)
	}
	assert.Equal(t, testData, negMagRes.DomainNameFields.Value())

	authMsg := NewAuthenticationMessage()
	authMsg.DomainNameFields = authMsg.NewField(testData)
	authPayload, err := authMsg.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	authMagRes, err := ParseAuthenticationMessage(authPayload)
	if err != nil {
		t.Fatal(err)
	}
	assert.Equal(t, testData, authMagRes.DomainNameFields.Value())

	chMsg := NewChallengeMessage()
	chMsg.TargetNameFields = chMsg.NewField(testData)
	chPayload, err := chMsg.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	chRes, err := ParseChallengeMessage(chPayload)
	assert.Equal(t, testData, chRes.TargetNameFields.Value())
}

func TestNTLMFieldValueBounds(t *testing.T) {
	negotiate, err := NewNegotiateMessage().Marshal()
	require.NoError(t, err)
	challenge, err := NewChallengeMessage().Marshal()
	require.NoError(t, err)
	authenticate, err := NewAuthenticationMessage().Marshal()
	require.NoError(t, err)
	for _, message := range []struct {
		name     string
		wire     []byte
		at, base int
		parse    func([]byte) (Field, error)
	}{
		{"negotiate", negotiate, 16, 40, func(wire []byte) (Field, error) {
			m, err := ParseNegotiateMessage(wire)
			if err != nil {
				return Field{}, err
			}
			return m.DomainNameFields, nil
		}},
		{"challenge", challenge, 12, 56, func(wire []byte) (Field, error) {
			m, err := ParseChallengeMessage(wire)
			if err != nil {
				return Field{}, err
			}
			return m.TargetNameFields, nil
		}},
		{"authenticate", authenticate, 28, 88, func(wire []byte) (Field, error) {
			m, err := ParseAuthenticationMessage(wire)
			if err != nil {
				return Field{}, err
			}
			return m.DomainNameFields, nil
		}},
	} {
		require.Len(t, message.wire, message.base)
		base := uint32(message.base)
		for _, tt := range []struct {
			name   string
			length uint16
			offset uint32
			want   []byte
		}{
			{"whole payload", 4, base, []byte("test")},
			{"payload end", 2, base + 2, []byte("st")},
			{"empty at zero", 0, 0, []byte{}},
			{"inside header", 4, base - 1, nil},
			{"past end", 4, base + 1, nil},
			{"starts past end", 1, base + 5, nil},
			{"largest offset", 4, 0xffffffff, nil},
		} {
			t.Run(message.name+"/"+tt.name, func(t *testing.T) {
				wire := append(append([]byte{}, message.wire...), "test"...)
				binary.LittleEndian.PutUint16(wire[message.at:], tt.length)
				binary.LittleEndian.PutUint32(wire[message.at+4:], tt.offset)
				field, err := message.parse(wire)
				require.NoError(t, err)
				require.Equal(t, tt.length, field.Length)
				require.Equal(t, tt.offset, field.BufferOffset)
				require.Equal(t, tt.want, field.Value())
			})
		}
	}
	require.Nil(t, Field{Length: 1}.Value(), "a field without a message has no payload")
}
