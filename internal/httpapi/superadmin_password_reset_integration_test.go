//go:build integration

package httpapi_test

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestPasswordReset_SuperadminFullFlow prova que POST /password-reset
// e /password-reset/confirm servem superadmin também, não só usuário
// de instituição — mesmo mecanismo de token (migration 0016), mesma
// ordem de tentativa que o login unificado do console usa (instituição
// primeiro, depois superadmin).
func TestPasswordReset_SuperadminFullFlow(t *testing.T) {
	email, oldPassword := seedSuperadmin(t)

	respLogin, login := doRequest(t, http.MethodPost, "/superadmin/login", "", map[string]any{
		"email": email, "password": oldPassword,
	})
	require.Equal(t, http.StatusOK, respLogin.StatusCode, "%v", login)
	oldSession := login["sessionToken"].(string)

	resp, _ := doRequest(t, http.MethodPost, "/password-reset", "", map[string]any{"email": email})
	require.Equal(t, http.StatusAccepted, resp.StatusCode)

	resetEmail := testMailer.lastTo(t, email)
	token := extractToken(t, resetEmail.Body)

	newPassword := "brand-new-superadmin-horse"
	resp, body := doRequest(t, http.MethodPost, "/password-reset/confirm", "", map[string]any{
		"token":       token,
		"newPassword": newPassword,
	})
	require.Equal(t, http.StatusNoContent, resp.StatusCode, "%v", body)

	respOld, _ := doRequest(t, http.MethodGet, "/admin/institutions", oldSession, nil)
	require.Equal(t, http.StatusUnauthorized, respOld.StatusCode, "sessão anterior deveria ter sido invalidada")

	respNewLogin, newLogin := doRequest(t, http.MethodPost, "/superadmin/login", "", map[string]any{
		"email": email, "password": newPassword,
	})
	require.Equal(t, http.StatusOK, respNewLogin.StatusCode, "%v", newLogin)
	require.NotEmpty(t, newLogin["sessionToken"])
}

// TestPasswordReset_TriesInstitutionBeforeSuperadmin prova que, se um
// e-mail existir só como superadmin (não como usuário de instituição),
// o fluxo ainda funciona — a tentativa de instituição falha
// silenciosamente e cai pra superadmin, mesma semântica do login
// unificado do console.
func TestPasswordReset_TriesInstitutionBeforeSuperadmin(t *testing.T) {
	email, _ := seedSuperadmin(t)

	resp, _ := doRequest(t, http.MethodPost, "/password-reset", "", map[string]any{"email": email})
	require.Equal(t, http.StatusAccepted, resp.StatusCode)

	resetEmail := testMailer.lastTo(t, email)
	require.NotEmpty(t, extractToken(t, resetEmail.Body))
}
