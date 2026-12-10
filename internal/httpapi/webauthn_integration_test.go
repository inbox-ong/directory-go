//go:build integration

package httpapi_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/inbox-ong/directory-go/internal/httpapi"
)

// Uma cerimônia completa de verdade (registro/login bem-sucedidos) exige
// um autenticador real (Touch ID, chave de segurança) — não dá pra
// simular isso via curl/teste automatizado. Os testes aqui cobrem tudo
// que É verificável sem um: desafio bem formado, rejeição de cerimônia
// inválida/expirada/de outra conta, e-mail desconhecido não vazando
// nada, e o guard de "não configurado".

func TestWebauthnRegisterBegin_ReturnsChallenge(t *testing.T) {
	_, session, _ := selfRegister(t, uniqueName("Passkey Begin"), nil)

	resp, body := doRequest(t, http.MethodPost, "/admin/webauthn/register/begin", session, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, "%v", body)
	require.NotEmpty(t, body["ceremonyToken"])
	publicKey, ok := body["publicKey"].(map[string]any)
	require.True(t, ok, "%v", body)
	require.NotEmpty(t, publicKey["challenge"])
	rp, ok := publicKey["rp"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, testWebauthnRPID, rp["id"])
}

func TestWebauthnRegisterBegin_RequiresSession(t *testing.T) {
	resp, body := doRequest(t, http.MethodPost, "/admin/webauthn/register/begin", testAdminToken, nil)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, "%v", body)
}

func TestWebauthnRegisterFinish_InvalidCeremonyRejected(t *testing.T) {
	_, session, _ := selfRegister(t, uniqueName("Passkey Finish Invalido"), nil)

	resp, body := doRequest(t, http.MethodPost, "/admin/webauthn/register/finish?ceremonyToken=not-a-real-token", session, map[string]any{})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, "%v", body)
}

func TestWebauthnRegisterFinish_ForeignCeremonyRejected(t *testing.T) {
	_, sessionA, _ := selfRegister(t, uniqueName("Passkey Dono A"), nil)
	_, sessionB, _ := selfRegister(t, uniqueName("Passkey Dono B"), nil)

	_, begin := doRequest(t, http.MethodPost, "/admin/webauthn/register/begin", sessionA, nil)
	ceremonyToken := begin["ceremonyToken"].(string)

	// B tenta terminar a cerimônia que A começou.
	resp, body := doRequest(t, http.MethodPost, "/admin/webauthn/register/finish?ceremonyToken="+ceremonyToken, sessionB, map[string]any{})
	require.Equal(t, http.StatusForbidden, resp.StatusCode, "%v", body)
}

func TestWebauthnLoginBegin_UnknownEmailStillReturnsChallenge(t *testing.T) {
	resp, body := doRequest(t, http.MethodPost, "/webauthn/login/begin", "", map[string]any{
		"email": uniqueEmail("no-such-passkey-user"),
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, "%v", body)
	require.NotEmpty(t, body["ceremonyToken"])
	publicKey, ok := body["publicKey"].(map[string]any)
	require.True(t, ok, "%v", body)
	allow, _ := publicKey["allowCredentials"].([]any)
	require.Empty(t, allow, "e-mail desconhecido não deveria expor nenhuma credencial real")
}

func TestWebauthnLoginBegin_KnownEmailNoCredentialsReturnsSameShape(t *testing.T) {
	_, _, email := selfRegister(t, uniqueName("Passkey Sem Cadastro"), nil)

	resp, body := doRequest(t, http.MethodPost, "/webauthn/login/begin", "", map[string]any{"email": email})
	require.Equal(t, http.StatusOK, resp.StatusCode, "%v", body)
	require.NotEmpty(t, body["ceremonyToken"])
	publicKey, ok := body["publicKey"].(map[string]any)
	require.True(t, ok, "%v", body)
	allow, _ := publicKey["allowCredentials"].([]any)
	require.Empty(t, allow, "usuário sem passkey cadastrado também não deveria ter allowCredentials")
}

func TestWebauthnLoginBegin_RequiresEmail(t *testing.T) {
	resp, body := doRequest(t, http.MethodPost, "/webauthn/login/begin", "", map[string]any{})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, "%v", body)
}

func TestWebauthnLoginFinish_InvalidCeremonyRejected(t *testing.T) {
	resp, body := doRequest(t, http.MethodPost, "/webauthn/login/finish?ceremonyToken=not-a-real-token", "", map[string]any{})
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode, "%v", body)
}

func TestWebauthnLoginFinish_UnknownEmailCeremonyRejected(t *testing.T) {
	_, begin := doRequest(t, http.MethodPost, "/webauthn/login/begin", "", map[string]any{
		"email": uniqueEmail("no-such-passkey-user-finish"),
	})
	ceremonyToken := begin["ceremonyToken"].(string)

	resp, body := doRequest(t, http.MethodPost, "/webauthn/login/finish?ceremonyToken="+ceremonyToken, "", map[string]any{})
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode, "%v", body)
}

func TestWebauthnCredentials_EmptyByDefault(t *testing.T) {
	_, session, _ := selfRegister(t, uniqueName("Passkey Lista Vazia"), nil)

	resp, list := doList(t, http.MethodGet, "/admin/webauthn/credentials", session)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Empty(t, list)
}

func TestWebauthnDeleteCredential_NotFoundForMissing(t *testing.T) {
	_, session, _ := selfRegister(t, uniqueName("Passkey Remover Inexistente"), nil)

	resp, body := doRequest(t, http.MethodDelete, "/admin/webauthn/credentials/999999999", session, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode, "%v", body)
}

// TestWebauthnNotConfigured_Returns503 sobe um Server dedicado sem
// Webauthn configurado (Webauthn: nil) — mesmo padrão de servidor
// isolado de TestSelfRegister_RateLimited — pra confirmar que os
// endpoints falham de forma limpa (503), não com um crash.
func TestWebauthnNotConfigured_Returns503(t *testing.T) {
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
		Mailer:                        testMailer,
		// Webauthn deliberadamente ausente (nil) — é exatamente o que
		// este teste verifica.
		Log: testLog,
	})
	notConfigured := httptest.NewServer(server.Router())
	defer notConfigured.Close()

	resp, err := http.Post(notConfigured.URL+"/webauthn/login/begin", "application/json", nil)
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)
}
