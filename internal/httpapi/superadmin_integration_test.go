//go:build integration

package httpapi_test

import (
	"context"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"
)

// seedSuperadmin insere um superadmin direto via Store (não existe rota
// pública pra criar o primeiro — só o CLI de bootstrap, fora do
// binário de teste) e devolve o e-mail/senha em texto plano pra testar
// o login de verdade.
func seedSuperadmin(t *testing.T) (email, password string) {
	t.Helper()
	email = uniqueEmail("superadmin")
	password = "correct-horse-battery"
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	require.NoError(t, err)
	_, err = testStore.CreateSuperadmin(context.Background(), email, string(hash))
	require.NoError(t, err)
	return email, password
}

func TestSuperadminLogin_ValidCredentials(t *testing.T) {
	email, password := seedSuperadmin(t)

	resp, body := doRequest(t, http.MethodPost, "/superadmin/login", "", map[string]any{
		"email": email, "password": password,
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, "%v", body)
	require.NotEmpty(t, body["sessionToken"])
}

func TestSuperadminLogin_WrongPasswordRejected(t *testing.T) {
	email, _ := seedSuperadmin(t)

	resp, body := doRequest(t, http.MethodPost, "/superadmin/login", "", map[string]any{
		"email": email, "password": "not-the-right-password",
	})
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode, "%v", body)
}

func TestSuperadminLogin_UnknownEmailRejected(t *testing.T) {
	resp, body := doRequest(t, http.MethodPost, "/superadmin/login", "", map[string]any{
		"email": uniqueEmail("nobody"), "password": "whatever-password-here",
	})
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode, "%v", body)
}

// TestSuperadminSession_HasSamePowersAsFixedToken prova que uma sessão
// de superadmin de verdade (login) dá exatamente os mesmos poderes do
// token fixo — mesma checagem isSuperAdmin(r) nos dois casos.
func TestSuperadminSession_HasSamePowersAsFixedToken(t *testing.T) {
	email, password := seedSuperadmin(t)
	resp, login := doRequest(t, http.MethodPost, "/superadmin/login", "", map[string]any{
		"email": email, "password": password,
	})
	require.Equal(t, http.StatusOK, resp.StatusCode)
	session := login["sessionToken"].(string)

	// GET /admin/institutions — só superadmin pode listar todas.
	respList, _ := doRequest(t, http.MethodGet, "/admin/institutions", session, nil)
	require.Equal(t, http.StatusOK, respList.StatusCode)

	// CRUD de conglomerado — também superadmin-only.
	respCreate, conglomerate := doRequest(t, http.MethodPost, "/admin/conglomerates", session, map[string]any{
		"name": uniqueName("Grupo Via Sessão"),
	})
	require.Equal(t, http.StatusCreated, respCreate.StatusCode, "%v", conglomerate)
	conglomerateID := conglomerate["conglomerateId"].(string)

	respDelete, _ := doRequest(t, http.MethodDelete, "/admin/conglomerates/"+conglomerateID, session, nil)
	require.Equal(t, http.StatusNoContent, respDelete.StatusCode)
}

func TestSuperadminLogout_InvalidatesSession(t *testing.T) {
	email, password := seedSuperadmin(t)
	resp, login := doRequest(t, http.MethodPost, "/superadmin/login", "", map[string]any{
		"email": email, "password": password,
	})
	require.Equal(t, http.StatusOK, resp.StatusCode)
	session := login["sessionToken"].(string)

	respLogout, _ := doRequest(t, http.MethodPost, "/superadmin/logout", session, nil)
	require.Equal(t, http.StatusNoContent, respLogout.StatusCode)

	respList, body := doRequest(t, http.MethodGet, "/admin/institutions", session, nil)
	require.Equal(t, http.StatusUnauthorized, respList.StatusCode, "%v", body)
}

// TestSuperadminLogout_DoesNotBreakUserLogout prova que os dois
// modelos de sessão não se cruzam: /superadmin/logout não afeta uma
// sessão de usuário de instituição, e vice-versa (o bug que a rota
// teria se /superadmin/logout reaproveitasse DeleteUserSessionByTokenHash).
func TestSuperadminLogout_DoesNotBreakUserLogout(t *testing.T) {
	_, instSession, _ := selfRegister(t, uniqueName("Nao Deve Ser Afetada"), nil)

	email, password := seedSuperadmin(t)
	resp, login := doRequest(t, http.MethodPost, "/superadmin/login", "", map[string]any{
		"email": email, "password": password,
	})
	require.Equal(t, http.StatusOK, resp.StatusCode)
	superadminSession := login["sessionToken"].(string)

	respLogout, _ := doRequest(t, http.MethodPost, "/superadmin/logout", superadminSession, nil)
	require.Equal(t, http.StatusNoContent, respLogout.StatusCode)

	// a sessão de instituição continua válida
	respMe, _ := doRequest(t, http.MethodGet, "/admin/me", instSession, nil)
	require.Equal(t, http.StatusOK, respMe.StatusCode)
}

func TestCreateSuperadmin_RequiresSuperAdmin(t *testing.T) {
	_, instSession, _ := selfRegister(t, uniqueName("Nao Superadmin"), nil)

	resp, body := doRequest(t, http.MethodPost, "/admin/superadmins", instSession, map[string]any{
		"email": uniqueEmail("new-superadmin"), "password": "correct-horse-battery",
	})
	require.Equal(t, http.StatusForbidden, resp.StatusCode, "%v", body)
}

func TestCreateSuperadmin_ExistingSuperadminCanCreateAnother(t *testing.T) {
	email, password := seedSuperadmin(t)
	resp, login := doRequest(t, http.MethodPost, "/superadmin/login", "", map[string]any{
		"email": email, "password": password,
	})
	require.Equal(t, http.StatusOK, resp.StatusCode)
	session := login["sessionToken"].(string)

	newEmail := uniqueEmail("second-superadmin")
	respCreate, created := doRequest(t, http.MethodPost, "/admin/superadmins", session, map[string]any{
		"email": newEmail, "password": "correct-horse-battery",
	})
	require.Equal(t, http.StatusCreated, respCreate.StatusCode, "%v", created)
	require.Equal(t, newEmail, created["email"])

	// o superadmin recém-criado já loga de verdade
	respLogin2, login2 := doRequest(t, http.MethodPost, "/superadmin/login", "", map[string]any{
		"email": newEmail, "password": "correct-horse-battery",
	})
	require.Equal(t, http.StatusOK, respLogin2.StatusCode, "%v", login2)
}

func TestCreateSuperadmin_FixedTokenCanAlsoCreate(t *testing.T) {
	newEmail := uniqueEmail("via-fixed-token")
	resp, body := doRequest(t, http.MethodPost, "/admin/superadmins", testAdminToken, map[string]any{
		"email": newEmail, "password": "correct-horse-battery",
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, "%v", body)
}

func TestCreateSuperadmin_DuplicateEmailRejected(t *testing.T) {
	email, _ := seedSuperadmin(t)

	resp, body := doRequest(t, http.MethodPost, "/admin/superadmins", testAdminToken, map[string]any{
		"email": email, "password": "correct-horse-battery",
	})
	require.Equal(t, http.StatusConflict, resp.StatusCode, "%v", body)
}

func TestCreateSuperadmin_ShortPasswordRejected(t *testing.T) {
	resp, body := doRequest(t, http.MethodPost, "/admin/superadmins", testAdminToken, map[string]any{
		"email": uniqueEmail("short-pw"), "password": "short",
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, "%v", body)
}
