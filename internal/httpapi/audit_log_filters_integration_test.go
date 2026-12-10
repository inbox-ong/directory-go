//go:build integration

package httpapi_test

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestAuditLog_FilterByAction(t *testing.T) {
	orgID, session, _ := selfRegister(t, uniqueName("Audit Filter Action"), nil)

	respCert, cert := doRequest(t, http.MethodPost, "/admin/institutions/"+orgID+"/certificates", session, nil)
	require.Equal(t, http.StatusCreated, respCert.StatusCode, "%v", cert)

	respList, entries := doList(t, http.MethodGet, "/admin/audit-log?institutionId="+orgID+"&action=certificate.issued", testAdminToken)
	require.Equal(t, http.StatusOK, respList.StatusCode)
	require.NotEmpty(t, entries)
	for _, e := range entries {
		require.Equal(t, "certificate.issued", e["action"])
	}
}

func TestAuditLog_FilterByActor(t *testing.T) {
	orgID, session, email := selfRegister(t, uniqueName("Audit Filter Actor"), nil)

	respCert, cert := doRequest(t, http.MethodPost, "/admin/institutions/"+orgID+"/certificates", session, nil)
	require.Equal(t, http.StatusCreated, respCert.StatusCode, "%v", cert)

	respList, entries := doList(t, http.MethodGet, "/admin/audit-log?institutionId="+orgID+"&actor=user:"+email, testAdminToken)
	require.Equal(t, http.StatusOK, respList.StatusCode)
	require.NotEmpty(t, entries)
	for _, e := range entries {
		require.Equal(t, "user:"+email, e["actor"])
	}
}

func TestAuditLog_FilterByActorAndActionCombined(t *testing.T) {
	orgID, session, email := selfRegister(t, uniqueName("Audit Filter Combined"), nil)

	respCert, cert := doRequest(t, http.MethodPost, "/admin/institutions/"+orgID+"/certificates", session, nil)
	require.Equal(t, http.StatusCreated, respCert.StatusCode, "%v", cert)

	// actor certo, ação errada — não deveria achar nada
	respNone, entriesNone := doList(t, http.MethodGet, "/admin/audit-log?institutionId="+orgID+"&actor=user:"+email+"&action=institution.deleted", testAdminToken)
	require.Equal(t, http.StatusOK, respNone.StatusCode)
	require.Empty(t, entriesNone)

	// actor e ação certos — deveria achar
	respSome, entriesSome := doList(t, http.MethodGet, "/admin/audit-log?institutionId="+orgID+"&actor=user:"+email+"&action=certificate.issued", testAdminToken)
	require.Equal(t, http.StatusOK, respSome.StatusCode)
	require.NotEmpty(t, entriesSome)
}
