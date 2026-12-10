//go:build integration

package httpapi_test

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDomainClaim_CreateListRevoke(t *testing.T) {
	orgID, session, _ := selfRegister(t, uniqueName("Domain Claims"), nil)

	resp, body := doRequest(t, http.MethodPost, "/admin/institutions/"+orgID+"/domain-claims", session, map[string]any{"domain": "accounts-data"})
	require.Equal(t, http.StatusCreated, resp.StatusCode, "%v", body)
	require.Equal(t, "accounts-data", body["domain"])
	require.Equal(t, "ACTIVE", body["status"])
	claimID := int64(body["id"].(float64))

	respList, list := doList(t, http.MethodGet, "/admin/institutions/"+orgID+"/domain-claims", session)
	require.Equal(t, http.StatusOK, respList.StatusCode)
	require.Len(t, list, 1)

	// duplicar domínio ativo é rejeitado
	respDup, bodyDup := doRequest(t, http.MethodPost, "/admin/institutions/"+orgID+"/domain-claims", session, map[string]any{"domain": "accounts-data"})
	require.Equal(t, http.StatusConflict, respDup.StatusCode, "%v", bodyDup)

	// listagem pública mostra o claim ativo
	respPublic, listPublic := doList(t, http.MethodGet, "/organisations/"+orgID+"/domain-claims", "")
	require.Equal(t, http.StatusOK, respPublic.StatusCode)
	require.Len(t, listPublic, 1)

	// revogar
	respRevoke, bodyRevoke := doRequest(t, http.MethodPost, fmt.Sprintf("/admin/institutions/%s/domain-claims/%d/revoke", orgID, claimID), session, nil)
	require.Equal(t, http.StatusOK, respRevoke.StatusCode, "%v", bodyRevoke)
	require.Equal(t, "REVOKED", bodyRevoke["status"])

	// não aparece mais na listagem pública (só ACTIVE)
	respPublic2, listPublic2 := doList(t, http.MethodGet, "/organisations/"+orgID+"/domain-claims", "")
	require.Equal(t, http.StatusOK, respPublic2.StatusCode)
	require.Len(t, listPublic2, 0)

	// depois de revogado, dá pra registrar o mesmo domínio de novo
	respAgain, bodyAgain := doRequest(t, http.MethodPost, "/admin/institutions/"+orgID+"/domain-claims", session, map[string]any{"domain": "accounts-data"})
	require.Equal(t, http.StatusCreated, respAgain.StatusCode, "%v", bodyAgain)
}

func TestDomainClaim_ViewerCannotCreateOrRevoke(t *testing.T) {
	orgID, adminSession, _ := selfRegister(t, uniqueName("Domain Claims Viewer"), nil)

	respUser, bodyUser := doRequest(t, http.MethodPost, "/admin/institutions/"+orgID+"/users", adminSession, map[string]any{
		"email":    uniqueEmail("viewer"),
		"password": testPassword,
		"role":     "viewer",
	})
	require.Equal(t, http.StatusCreated, respUser.StatusCode, "%v", bodyUser)

	viewerEmail := bodyUser["email"].(string)
	respLogin, bodyLogin := doRequest(t, http.MethodPost, "/login", "", map[string]any{"email": viewerEmail, "password": testPassword})
	require.Equal(t, http.StatusOK, respLogin.StatusCode, "%v", bodyLogin)
	viewerSession := bodyLogin["sessionToken"].(string)

	resp, body := doRequest(t, http.MethodPost, "/admin/institutions/"+orgID+"/domain-claims", viewerSession, map[string]any{"domain": "accounts-data"})
	require.Equal(t, http.StatusForbidden, resp.StatusCode, "%v", body)
}

func TestDomainClaim_DomainRequired(t *testing.T) {
	orgID, session, _ := selfRegister(t, uniqueName("Domain Claims Required"), nil)

	resp, body := doRequest(t, http.MethodPost, "/admin/institutions/"+orgID+"/domain-claims", session, map[string]any{"domain": ""})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, "%v", body)
}

func TestDomainClaim_CrossInstitutionRevokeForbidden(t *testing.T) {
	orgA, sessionA, _ := selfRegister(t, uniqueName("Domain Claims A"), nil)
	orgB, sessionB, _ := selfRegister(t, uniqueName("Domain Claims B"), nil)

	resp, body := doRequest(t, http.MethodPost, "/admin/institutions/"+orgA+"/domain-claims", sessionA, map[string]any{"domain": "payments-initiation"})
	require.Equal(t, http.StatusCreated, resp.StatusCode, "%v", body)
	claimID := int64(body["id"].(float64))

	// B tenta revogar um claim de A através da própria URL de B — nem
	// resolve (claim pertence a outra instituição).
	respRevoke, _ := doRequest(t, http.MethodPost, fmt.Sprintf("/admin/institutions/%s/domain-claims/%d/revoke", orgB, claimID), sessionB, nil)
	require.Equal(t, http.StatusNotFound, respRevoke.StatusCode)
}
