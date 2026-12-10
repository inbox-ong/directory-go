package pki_test

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/inbox-ong/directory-go/internal/pki"
	"github.com/inbox-ong/directory-go/internal/secrets"
)

func newTestKeyStore(t *testing.T) secrets.KeyStore {
	t.Helper()

	masterKey := make([]byte, 32)
	for i := range masterKey {
		masterKey[i] = byte(i)
	}

	ks, err := secrets.NewLocalKeyStore(t.TempDir(), base64.StdEncoding.EncodeToString(masterKey))
	require.NoError(t, err)
	return ks
}

func TestEnsureRootCA_IsIdempotent(t *testing.T) {
	ctx := context.Background()
	ca := pki.NewCA(newTestKeyStore(t))

	require.NoError(t, ca.EnsureRootCA(ctx, "Teste OpenX"))
	first, err := ca.RootCertPEM(ctx)
	require.NoError(t, err)

	require.NoError(t, ca.EnsureRootCA(ctx, "Teste OpenX"))
	second, err := ca.RootCertPEM(ctx)
	require.NoError(t, err)

	assert.Equal(t, first, second, "chamar EnsureRootCA de novo não deveria regenerar a CA")
}

func TestIssueCertificate_SignedByRootCA(t *testing.T) {
	ctx := context.Background()
	ca := pki.NewCA(newTestKeyStore(t))
	require.NoError(t, ca.EnsureRootCA(ctx, "Teste OpenX"))

	issued, err := ca.IssueCertificate(ctx, "Example Bank", "Example Bank S.A.")
	require.NoError(t, err)
	assert.NotEmpty(t, issued.Serial)
	assert.Contains(t, issued.SubjectDN, "Example Bank")

	rootPEM, err := ca.RootCertPEM(ctx)
	require.NoError(t, err)

	pool := x509.NewCertPool()
	require.True(t, pool.AppendCertsFromPEM([]byte(rootPEM)))

	block, _ := pem.Decode([]byte(issued.CertPEM))
	require.NotNil(t, block)
	cert, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)

	_, err = cert.Verify(x509.VerifyOptions{
		Roots:     pool,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
	})
	assert.NoError(t, err, "certificado emitido deveria validar contra a CA raiz")
}

func TestNormalizeSerial(t *testing.T) {
	assert.Equal(t, "ABC123", pki.NormalizeSerial("00abc123"))
	assert.Equal(t, "0", pki.NormalizeSerial("0000"))
	assert.Equal(t, "0", pki.NormalizeSerial(""))
}
