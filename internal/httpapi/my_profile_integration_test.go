//go:build integration

package httpapi_test

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestMyProfile_Institution(t *testing.T) {
	_, session, email := selfRegister(t, uniqueName("Perfil Instituicao"), nil)

	resp, body := doRequest(t, http.MethodGet, "/me", session, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, "%v", body)
	require.Equal(t, "institution", body["kind"])
	require.Equal(t, email, body["email"])
	require.Equal(t, "admin", body["role"])
}

func TestMyProfile_Superadmin(t *testing.T) {
	email, password := seedSuperadmin(t)
	_, login := doRequest(t, http.MethodPost, "/superadmin/login", "", map[string]any{
		"email": email, "password": password,
	})
	session := login["sessionToken"].(string)

	resp, body := doRequest(t, http.MethodGet, "/me", session, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, "%v", body)
	require.Equal(t, "superadmin", body["kind"])
	require.Equal(t, email, body["email"])
	require.Nil(t, body["role"])
}

func TestMyProfile_FixedTokenHasNoProfile(t *testing.T) {
	resp, body := doRequest(t, http.MethodGet, "/me", testAdminToken, nil)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, "%v", body)
}

func TestChangeMyPassword_Institution(t *testing.T) {
	_, session, email := selfRegister(t, uniqueName("Trocar Senha Instituicao"), nil)

	resp, body := doRequest(t, http.MethodPost, "/me/password", session, map[string]any{
		"currentPassword": testPassword,
		"newPassword":     "another-correct-horse",
	})
	require.Equal(t, http.StatusNoContent, resp.StatusCode, "%v", body)

	// a sessão antiga não vale mais (troca de senha invalida tudo)
	respMe, _ := doRequest(t, http.MethodGet, "/me", session, nil)
	require.Equal(t, http.StatusUnauthorized, respMe.StatusCode)

	// login com a senha nova funciona
	respLogin, login := doRequest(t, http.MethodPost, "/login", "", map[string]any{
		"email": email, "password": "another-correct-horse",
	})
	require.Equal(t, http.StatusOK, respLogin.StatusCode, "%v", login)
}

func TestChangeMyPassword_Superadmin(t *testing.T) {
	email, password := seedSuperadmin(t)
	_, login := doRequest(t, http.MethodPost, "/superadmin/login", "", map[string]any{
		"email": email, "password": password,
	})
	session := login["sessionToken"].(string)

	resp, body := doRequest(t, http.MethodPost, "/me/password", session, map[string]any{
		"currentPassword": password,
		"newPassword":     "another-correct-horse",
	})
	require.Equal(t, http.StatusNoContent, resp.StatusCode, "%v", body)

	respLogin, login2 := doRequest(t, http.MethodPost, "/superadmin/login", "", map[string]any{
		"email": email, "password": "another-correct-horse",
	})
	require.Equal(t, http.StatusOK, respLogin.StatusCode, "%v", login2)
}

func TestChangeMyPassword_WrongCurrentPasswordRejected(t *testing.T) {
	_, session, _ := selfRegister(t, uniqueName("Senha Atual Errada"), nil)

	resp, body := doRequest(t, http.MethodPost, "/me/password", session, map[string]any{
		"currentPassword": "not-the-current-password",
		"newPassword":     "another-correct-horse",
	})
	require.Equal(t, http.StatusUnprocessableEntity, resp.StatusCode, "%v", body)
}

func TestChangeMyPassword_NewPasswordTooShortRejected(t *testing.T) {
	_, session, _ := selfRegister(t, uniqueName("Senha Nova Curta"), nil)

	resp, body := doRequest(t, http.MethodPost, "/me/password", session, map[string]any{
		"currentPassword": testPassword,
		"newPassword":     "short",
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, "%v", body)
}

func TestChangeMyPassword_FixedTokenRejected(t *testing.T) {
	resp, body := doRequest(t, http.MethodPost, "/me/password", testAdminToken, map[string]any{
		"currentPassword": "whatever",
		"newPassword":     "another-correct-horse",
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, "%v", body)
}
