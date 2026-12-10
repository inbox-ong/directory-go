package httpapi

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// generateTestCertPEM devolve o PEM de um certificado autoassinado
// fresco — RFC 8705 não exige que o certificado usado pra
// sender-constraining seja emitido por nenhuma CA em particular.
func generateTestCertPEM(t *testing.T, commonName string) string {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: commonName},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(time.Hour),
	}

	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)

	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func requestWithClientCertHeader(t *testing.T, certPEM string) *http.Request {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, "/", nil)
	require.NoError(t, err)
	if certPEM != "" {
		req.Header.Set(clientCertHeader, url.QueryEscape(certPEM))
	}
	return req
}

func TestClientCertThumbprint_ValidCertReturnsStableThumbprint(t *testing.T) {
	certPEM := generateTestCertPEM(t, "instituicao-teste")
	req := requestWithClientCertHeader(t, certPEM)

	thumbprint, ok := clientCertThumbprint(req)
	require.True(t, ok)
	assert.NotEmpty(t, thumbprint)

	// mesmo certificado, mesmo thumbprint — determinístico.
	again, ok := clientCertThumbprint(requestWithClientCertHeader(t, certPEM))
	require.True(t, ok)
	assert.Equal(t, thumbprint, again)
}

func TestClientCertThumbprint_DifferentCertsHaveDifferentThumbprints(t *testing.T) {
	first, ok := clientCertThumbprint(requestWithClientCertHeader(t, generateTestCertPEM(t, "a")))
	require.True(t, ok)
	second, ok := clientCertThumbprint(requestWithClientCertHeader(t, generateTestCertPEM(t, "b")))
	require.True(t, ok)
	assert.NotEqual(t, first, second)
}

func TestClientCertThumbprint_NoHeader(t *testing.T) {
	_, ok := clientCertThumbprint(requestWithClientCertHeader(t, ""))
	assert.False(t, ok)
}

func TestClientCertThumbprint_MalformedHeader(t *testing.T) {
	req, err := http.NewRequest(http.MethodGet, "/", nil)
	require.NoError(t, err)
	req.Header.Set(clientCertHeader, "not a valid pem at all")

	_, ok := clientCertThumbprint(req)
	assert.False(t, ok)
}

func TestClientCertThumbprint_InvalidPercentEncoding(t *testing.T) {
	req, err := http.NewRequest(http.MethodGet, "/", nil)
	require.NoError(t, err)
	req.Header.Set(clientCertHeader, "%zz")

	_, ok := clientCertThumbprint(req)
	assert.False(t, ok)
}

func TestEnforceMTLSBinding_NilBoundAlwaysPasses(t *testing.T) {
	req := requestWithClientCertHeader(t, "")
	assert.True(t, enforceMTLSBinding(httptest.NewRecorder(), req, nil))
}

func TestEnforceMTLSBinding_MatchingCertPasses(t *testing.T) {
	certPEM := generateTestCertPEM(t, "vinculada")
	bound, ok := clientCertThumbprint(requestWithClientCertHeader(t, certPEM))
	require.True(t, ok)

	req := requestWithClientCertHeader(t, certPEM)
	assert.True(t, enforceMTLSBinding(httptest.NewRecorder(), req, &bound))
}

func TestEnforceMTLSBinding_MissingCertFails(t *testing.T) {
	bound := "some-thumbprint"
	req := requestWithClientCertHeader(t, "")
	assert.False(t, enforceMTLSBinding(httptest.NewRecorder(), req, &bound))
}

func TestEnforceMTLSBinding_DifferentCertFails(t *testing.T) {
	bound, ok := clientCertThumbprint(requestWithClientCertHeader(t, generateTestCertPEM(t, "original")))
	require.True(t, ok)

	req := requestWithClientCertHeader(t, generateTestCertPEM(t, "outro"))
	assert.False(t, enforceMTLSBinding(httptest.NewRecorder(), req, &bound))
}

func TestRequireClientCertIfMandated_FlagOffNoCert(t *testing.T) {
	s := &Server{requireMTLSBinding: false}
	thumbprint, ok := s.requireClientCertIfMandated(httptest.NewRecorder(), requestWithClientCertHeader(t, ""))
	assert.True(t, ok)
	assert.Nil(t, thumbprint)
}

func TestRequireClientCertIfMandated_FlagOnNoCertRejected(t *testing.T) {
	s := &Server{requireMTLSBinding: true}
	thumbprint, ok := s.requireClientCertIfMandated(httptest.NewRecorder(), requestWithClientCertHeader(t, ""))
	assert.False(t, ok)
	assert.Nil(t, thumbprint)
}

func TestRequireClientCertIfMandated_FlagOnWithCertBinds(t *testing.T) {
	s := &Server{requireMTLSBinding: true}
	certPEM := generateTestCertPEM(t, "nova-instituicao")
	thumbprint, ok := s.requireClientCertIfMandated(httptest.NewRecorder(), requestWithClientCertHeader(t, certPEM))
	require.True(t, ok)
	require.NotNil(t, thumbprint)
	assert.NotEmpty(t, *thumbprint)
}

// TestRequireClientCertIfMandated_FlagOffCertStillBinds confirma que o
// certificado é gravado mesmo com a flag desligada — importante pra
// ligar DIRECTORY_REQUIRE_MTLS_BINDING mais tarde sem invalidar quem já
// vinha apresentando certificado por conta própria (ver plano).
func TestRequireClientCertIfMandated_FlagOffCertStillBinds(t *testing.T) {
	s := &Server{requireMTLSBinding: false}
	certPEM := generateTestCertPEM(t, "opcional")
	thumbprint, ok := s.requireClientCertIfMandated(httptest.NewRecorder(), requestWithClientCertHeader(t, certPEM))
	require.True(t, ok)
	require.NotNil(t, thumbprint)
	assert.NotEmpty(t, *thumbprint)
}
