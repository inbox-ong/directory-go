//go:build integration

package httpapi_test

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/inbox-ong/directory-go/internal/httpapi"
)

const testClientCertHeader = "X-SSL-Client-Cert"

// generateTestClientCertPEM devolve o PEM de um certificado autoassinado
// fresco, simulando o que o nginx repassaria via X-SSL-Client-Cert numa
// conexão mTLS real — RFC 8705 não exige nenhuma CA em particular pra
// sender-constraining.
func generateTestClientCertPEM(t *testing.T, commonName string) string {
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

func escapedCertHeader(certPEM string) string {
	return url.QueryEscape(certPEM)
}

// TestLogin_WithClientCert_BindsSessionToCertificate confirma que uma
// sessão criada apresentando um certificado de cliente passa a exigir o
// mesmo certificado em toda chamada autenticada seguinte — mesmo com
// DIRECTORY_REQUIRE_MTLS_BINDING desligada no testServer compartilhado
// (o vínculo é sempre gravado quando um certificado é apresentado, e
// sempre imposto uma vez gravado, independente da flag).
func TestLogin_WithClientCert_BindsSessionToCertificate(t *testing.T) {
	orgID, _, email := selfRegister(t, uniqueName("mTLS Bind"), nil)

	certPEM := generateTestClientCertPEM(t, "instituicao-mtls")

	resp, body := doRequestWithHeader(t, http.MethodPost, "/login", "", testClientCertHeader, escapedCertHeader(certPEM), map[string]any{
		"email":    email,
		"password": testPassword,
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, "%v", body)
	sessionToken, _ := body["sessionToken"].(string)
	require.NotEmpty(t, sessionToken)

	// mesmo certificado apresentado de novo → continua autenticando
	respOK, _ := doRequestWithHeader(t, http.MethodGet, "/admin/institutions/"+orgID, sessionToken, testClientCertHeader, escapedCertHeader(certPEM), nil)
	require.Equal(t, http.StatusOK, respOK.StatusCode)

	// sem certificado nenhum → rejeitado, mesmo com o Bearer certo
	respNoCert, _ := doRequest(t, http.MethodGet, "/admin/institutions/"+orgID, sessionToken, nil)
	require.Equal(t, http.StatusUnauthorized, respNoCert.StatusCode)

	// certificado diferente do vinculado → rejeitado
	otherCertPEM := generateTestClientCertPEM(t, "outro-certificado")
	respWrongCert, _ := doRequestWithHeader(t, http.MethodGet, "/admin/institutions/"+orgID, sessionToken, testClientCertHeader, escapedCertHeader(otherCertPEM), nil)
	require.Equal(t, http.StatusUnauthorized, respWrongCert.StatusCode)
}

// TestLogin_WithoutClientCert_StaysUnbound confirma que logins sem
// certificado continuam funcionando exatamente como antes — zero
// regressão pras instituições que ainda não têm certificado nenhum.
func TestLogin_WithoutClientCert_StaysUnbound(t *testing.T) {
	orgID, _, email := selfRegister(t, uniqueName("mTLS Unbound"), nil)

	resp, body := doRequest(t, http.MethodPost, "/login", "", map[string]any{
		"email":    email,
		"password": testPassword,
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, "%v", body)
	sessionToken, _ := body["sessionToken"].(string)
	require.NotEmpty(t, sessionToken)

	respOK, _ := doRequest(t, http.MethodGet, "/admin/institutions/"+orgID, sessionToken, nil)
	require.Equal(t, http.StatusOK, respOK.StatusCode)
}

// TestLogin_RequireMTLSBinding_RejectsWithoutCert sobe um servidor
// dedicado com DIRECTORY_REQUIRE_MTLS_BINDING ligada e confirma: login
// sem certificado é recusado (400), login com certificado funciona e já
// sai vinculado.
func TestLogin_RequireMTLSBinding_RejectsWithoutCert(t *testing.T) {
	_, _, email := selfRegister(t, uniqueName("mTLS Mandated"), nil)

	server := httpapi.NewServer(httpapi.ServerConfig{
		Store:                         testStore,
		CA:                            testCA,
		Signer:                        testSigner,
		AdminToken:                    testAdminToken,
		BaseURL:                       "http://directory-go.test",
		AllowPrivateValidationTargets: true,
		RegisterLimiter:               httpapi.NewRateLimiter(nil, "register", 1000),
		LoginLimiter:                  httpapi.NewRateLimiter(nil, "login", 1000),
		PasswordResetLimiter:          httpapi.NewRateLimiter(nil, "password-reset", 1000),
		SessionTTLHours:               168,
		EmailTokenTTLHours:            24,
		Mailer:                        &capturingSender{},
		RequireMTLSBinding:            true,
		Log:                           testLog,
	})
	mandated := httptest.NewServer(server.Router())
	defer mandated.Close()

	loginBody, err := json.Marshal(map[string]any{"email": email, "password": testPassword})
	require.NoError(t, err)

	req, err := http.NewRequest(http.MethodPost, mandated.URL+"/login", bytes.NewReader(loginBody))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, "login sem certificado deveria ser recusado quando a flag está ligada")

	certPEM := generateTestClientCertPEM(t, "login-mandatorio")
	req2, err := http.NewRequest(http.MethodPost, mandated.URL+"/login", bytes.NewReader(loginBody))
	require.NoError(t, err)
	req2.Header.Set("Content-Type", "application/json")
	req2.Header.Set(testClientCertHeader, escapedCertHeader(certPEM))
	resp2, err := http.DefaultClient.Do(req2)
	require.NoError(t, err)
	defer resp2.Body.Close()
	require.Equal(t, http.StatusOK, resp2.StatusCode, "login com certificado deveria funcionar mesmo com a flag ligada")
}
