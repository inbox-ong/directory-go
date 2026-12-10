//go:build integration

package httpapi_test

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestUser_TechnicalPrimaryRoleCanWrite(t *testing.T) {
	orgID, adminSession, _ := selfRegister(t, uniqueName("Technical Contact"), nil)

	respUser, bodyUser := doRequest(t, http.MethodPost, "/admin/institutions/"+orgID+"/users", adminSession, map[string]any{
		"email":    uniqueEmail("techprimary"),
		"password": testPassword,
		"role":     "technical_primary",
	})
	require.Equal(t, http.StatusCreated, respUser.StatusCode, "%v", bodyUser)
	require.Equal(t, "technical_primary", bodyUser["role"])

	techEmail := bodyUser["email"].(string)
	respLogin, bodyLogin := doRequest(t, http.MethodPost, "/login", "", map[string]any{"email": techEmail, "password": testPassword})
	require.Equal(t, http.StatusOK, respLogin.StatusCode, "%v", bodyLogin)
	techSession := bodyLogin["sessionToken"].(string)

	// technical_primary consegue escrever (é admin-equivalente)
	resp, body := doRequest(t, http.MethodPost, "/admin/institutions/"+orgID+"/domain-claims", techSession, map[string]any{"domain": "accounts-data"})
	require.Equal(t, http.StatusCreated, resp.StatusCode, "%v", body)
}

func TestUser_InvalidRoleRejected(t *testing.T) {
	orgID, adminSession, _ := selfRegister(t, uniqueName("Invalid Role"), nil)

	resp, body := doRequest(t, http.MethodPost, "/admin/institutions/"+orgID+"/users", adminSession, map[string]any{
		"email":    uniqueEmail("badrole"),
		"password": testPassword,
		"role":     "superuser",
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, "%v", body)
}

// TestUser_LastWriteCapableCountsAcrossRoles confirma que
// CountAdminsByInstitution conta qualquer role write-capable (admin,
// technical_primary, technical_secondary), não só role='admin' — um
// technical_primary sozinho também não pode ser removido, e ele conta
// como suficiente pra permitir remover o admin original.
func TestUser_LastWriteCapableCountsAcrossRoles(t *testing.T) {
	orgID, adminSession, _ := selfRegister(t, uniqueName("Last Writer"), nil)

	respList, list := doList(t, http.MethodGet, "/admin/institutions/"+orgID+"/users", adminSession)
	require.Equal(t, http.StatusOK, respList.StatusCode)
	require.Len(t, list, 1)
	originalAdminID := int64(list[0]["id"].(float64))

	respUser, bodyUser := doRequest(t, http.MethodPost, "/admin/institutions/"+orgID+"/users", adminSession, map[string]any{
		"email":    uniqueEmail("techprimary2"),
		"password": testPassword,
		"role":     "technical_primary",
	})
	require.Equal(t, http.StatusCreated, respUser.StatusCode, "%v", bodyUser)
	techUserID := int64(bodyUser["id"].(float64))

	// com o technical_primary presente, o admin original PODE ser
	// removido — a instituição não fica órfã de quem escreve.
	respDeleteAdmin, bodyDeleteAdmin := doRequest(t, http.MethodDelete, fmt.Sprintf("/admin/institutions/%s/users/%d", orgID, originalAdminID), adminSession, nil)
	require.Equal(t, http.StatusNoContent, respDeleteAdmin.StatusCode, "%v", bodyDeleteAdmin)

	// login como technical_primary pra continuar operando
	techEmail := bodyUser["email"].(string)
	respLogin, bodyLogin := doRequest(t, http.MethodPost, "/login", "", map[string]any{"email": techEmail, "password": testPassword})
	require.Equal(t, http.StatusOK, respLogin.StatusCode, "%v", bodyLogin)
	techSession := bodyLogin["sessionToken"].(string)

	// agora ele é o último write-capable — não pode se autorremover
	resp, body := doRequest(t, http.MethodDelete, fmt.Sprintf("/admin/institutions/%s/users/%d", orgID, techUserID), techSession, nil)
	require.Equal(t, http.StatusUnprocessableEntity, resp.StatusCode, "%v", body)
}

func TestNotificationContact_CreateListDelete(t *testing.T) {
	orgID, session, _ := selfRegister(t, uniqueName("Notification Contact"), nil)

	resp, body := doRequest(t, http.MethodPost, "/admin/institutions/"+orgID+"/notification-contacts", session, map[string]any{
		"name":  "Equipe de Operações",
		"email": "ops@example.com",
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, "%v", body)
	contactID := int64(body["id"].(float64))

	respList, list := doList(t, http.MethodGet, "/admin/institutions/"+orgID+"/notification-contacts", session)
	require.Equal(t, http.StatusOK, respList.StatusCode)
	require.Len(t, list, 1)

	respDelete, _ := doRequest(t, http.MethodDelete, fmt.Sprintf("/admin/institutions/%s/notification-contacts/%d", orgID, contactID), session, nil)
	require.Equal(t, http.StatusNoContent, respDelete.StatusCode)

	respList2, list2 := doList(t, http.MethodGet, "/admin/institutions/"+orgID+"/notification-contacts", session)
	require.Equal(t, http.StatusOK, respList2.StatusCode)
	require.Len(t, list2, 0)
}

func TestNotificationContact_NameAndEmailRequired(t *testing.T) {
	orgID, session, _ := selfRegister(t, uniqueName("Notification Contact Required"), nil)

	resp, body := doRequest(t, http.MethodPost, "/admin/institutions/"+orgID+"/notification-contacts", session, map[string]any{"name": "", "email": ""})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, "%v", body)
}

func TestNotificationContact_ViewerCannotCreate(t *testing.T) {
	orgID, adminSession, _ := selfRegister(t, uniqueName("Notification Contact Viewer"), nil)

	respUser, bodyUser := doRequest(t, http.MethodPost, "/admin/institutions/"+orgID+"/users", adminSession, map[string]any{
		"email":    uniqueEmail("viewer2"),
		"password": testPassword,
		"role":     "viewer",
	})
	require.Equal(t, http.StatusCreated, respUser.StatusCode, "%v", bodyUser)

	viewerEmail := bodyUser["email"].(string)
	respLogin, bodyLogin := doRequest(t, http.MethodPost, "/login", "", map[string]any{"email": viewerEmail, "password": testPassword})
	require.Equal(t, http.StatusOK, respLogin.StatusCode, "%v", bodyLogin)
	viewerSession := bodyLogin["sessionToken"].(string)

	resp, body := doRequest(t, http.MethodPost, "/admin/institutions/"+orgID+"/notification-contacts", viewerSession, map[string]any{
		"name": "x", "email": "x@example.com",
	})
	require.Equal(t, http.StatusForbidden, resp.StatusCode, "%v", body)
}
