//go:build integration

package httpapi_test

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
)

func createConglomerate(t *testing.T, name string) string {
	t.Helper()
	resp, body := doRequest(t, http.MethodPost, "/admin/conglomerates", testAdminToken, map[string]any{"name": name})
	require.Equal(t, http.StatusCreated, resp.StatusCode, "%v", body)
	id, _ := body["conglomerateId"].(string)
	require.NotEmpty(t, id)
	t.Cleanup(func() {
		delResp, _ := doRequest(t, http.MethodDelete, "/admin/conglomerates/"+id, testAdminToken, nil)
		require.Equal(t, http.StatusNoContent, delResp.StatusCode)
	})
	return id
}

func TestConglomerate_CreateGetUpdate(t *testing.T) {
	name := uniqueName("Conglomerado Teste")
	id := createConglomerate(t, name)

	resp, body := doRequest(t, http.MethodGet, "/admin/conglomerates/"+id, testAdminToken, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, name, body["name"])

	newName := uniqueName("Conglomerado Renomeado")
	resp, body = doRequest(t, http.MethodPut, "/admin/conglomerates/"+id, testAdminToken, map[string]any{"name": newName})
	require.Equal(t, http.StatusOK, resp.StatusCode, "%v", body)
	require.Equal(t, newName, body["name"])
}

func TestConglomerate_OnlySuperAdminCanCreate(t *testing.T) {
	_, session, _ := selfRegister(t, uniqueName("Nao Superadmin"), nil)

	resp, body := doRequest(t, http.MethodPost, "/admin/conglomerates", session, map[string]any{"name": "x"})
	require.Equal(t, http.StatusForbidden, resp.StatusCode, "%v", body)
}

func TestConglomerate_NameRequired(t *testing.T) {
	resp, body := doRequest(t, http.MethodPost, "/admin/conglomerates", testAdminToken, map[string]any{"name": ""})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, "%v", body)
}

func TestConglomerate_AssociateInstitutionAndPublicListing(t *testing.T) {
	conglomerateID := createConglomerate(t, uniqueName("Grupo Financeiro"))
	orgID, _, _ := selfRegister(t, uniqueName("Banco Do Grupo"), nil)

	resp, body := doRequest(t, http.MethodPut, "/admin/institutions/"+orgID, testAdminToken, map[string]any{
		"organisationName": "Banco Do Grupo",
		"conglomerateId":   conglomerateID,
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, "%v", body)
	require.Equal(t, conglomerateID, body["ConglomerateId"], "conglomerateId gravado via PUT precisa vir de volta na resposta")

	respGet, bodyGet := doRequest(t, http.MethodGet, "/admin/institutions/"+orgID, testAdminToken, nil)
	require.Equal(t, http.StatusOK, respGet.StatusCode)
	require.Equal(t, conglomerateID, bodyGet["ConglomerateId"], "GET precisa devolver o conglomerateId atual também")

	// listagem pública mostra a instituição associada
	respPublic, bodyPublic := doRequest(t, http.MethodGet, "/conglomerates/"+conglomerateID, "", nil)
	require.Equal(t, http.StatusOK, respPublic.StatusCode)
	institutions, ok := bodyPublic["institutions"].([]any)
	require.True(t, ok)
	require.Len(t, institutions, 1)
	first, ok := institutions[0].(map[string]any)
	require.True(t, ok)
	require.Equal(t, orgID, first["organisationId"])

	// desassociar (string vazia) remove da listagem
	resp, body = doRequest(t, http.MethodPut, "/admin/institutions/"+orgID, testAdminToken, map[string]any{
		"organisationName": "Banco Do Grupo",
		"conglomerateId":   "",
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, "%v", body)
	require.Nil(t, body["ConglomerateId"], "string vazia precisa desassociar e devolver null")

	respPublic2, bodyPublic2 := doRequest(t, http.MethodGet, "/conglomerates/"+conglomerateID, "", nil)
	require.Equal(t, http.StatusOK, respPublic2.StatusCode)
	institutionsAfter, _ := bodyPublic2["institutions"].([]any)
	require.Len(t, institutionsAfter, 0)
}

func TestConglomerate_InvalidConglomerateIDRejected(t *testing.T) {
	orgID, _, _ := selfRegister(t, uniqueName("Instituicao Solo"), nil)

	resp, body := doRequest(t, http.MethodPut, "/admin/institutions/"+orgID, testAdminToken, map[string]any{
		"organisationName": "Instituicao Solo",
		"conglomerateId":   "00000000-0000-0000-0000-000000000000",
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, "%v", body)
}

func TestConglomerate_ListPublicAndAdmin(t *testing.T) {
	name := uniqueName("Conglomerado Listagem")
	createConglomerate(t, name)

	respPublic, listPublic := doList(t, http.MethodGet, "/conglomerates", "")
	require.Equal(t, http.StatusOK, respPublic.StatusCode)
	require.NotEmpty(t, listPublic)

	respAdmin, listAdmin := doList(t, http.MethodGet, "/admin/conglomerates", testAdminToken)
	require.Equal(t, http.StatusOK, respAdmin.StatusCode)
	require.NotEmpty(t, listAdmin)
}
