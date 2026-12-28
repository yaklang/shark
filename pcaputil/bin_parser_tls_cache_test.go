package pcaputil

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"math/big"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestTLSCertificateCacheOwnership(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"example.org"}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, key)
	require.NoError(t, err)

	var cache tlsCertificateCache
	want := (*tlsCertificateCache)(nil).summary(der)
	wire := bytes.Clone(der)
	for range 3 {
		got := cache.summary(wire)
		require.Equal(t, want, got)
		clear(got["DNS Names"].([]string))
		clear(got)
		clear(wire)
		wire = bytes.Clone(der)
	}
	require.Equal(t, "invalid X.509", cache.summary(der[1:])["Parse Error"])
}
