package protocol_impl

import (
	"testing"

	"github.com/stretchr/testify/assert"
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
