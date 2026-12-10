//go:build integration

package httpapi_test

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestGetMe_ResolvesOwnInstitutionAfterFreshLogin(t *testing.T) {
	orgID, _, email := selfRegister(t, uniqueName("Get Me"), nil)

	respLogin, bodyLogin := doRequest(t, http.MethodPost, "/login", "", map[string]any{"email": email, "password": testPassword})
	require.Equal(t, http.StatusOK, respLogin.StatusCode, "%v", bodyLogin)
	freshSession := bodyLogin["sessionToken"].(string)

	resp, body := doRequest(t, http.MethodGet, "/admin/me", freshSession, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, "%v", body)
	require.Equal(t, orgID, body["OrganisationId"])
}

func TestGetMe_WorksWithServiceCredential(t *testing.T) {
	orgID, session, _ := selfRegister(t, uniqueName("Get Me Service Cred"), nil)

	respCred, bodyCred := doRequest(t, http.MethodPost, "/admin/institutions/"+orgID+"/service-credential", session, nil)
	require.Equal(t, http.StatusCreated, respCred.StatusCode, "%v", bodyCred)
	credential := bodyCred["credential"].(string)

	resp, body := doRequest(t, http.MethodGet, "/admin/me", credential, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, "%v", body)
	require.Equal(t, orgID, body["OrganisationId"])
}

func TestGetMe_RejectsSuperAdminToken(t *testing.T) {
	resp, body := doRequest(t, http.MethodGet, "/admin/me", testAdminToken, nil)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, "%v", body)
}
