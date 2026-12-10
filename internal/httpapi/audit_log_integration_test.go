//go:build integration

package httpapi_test

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestAuditLog_RequiresSuperAdmin(t *testing.T) {
	_, session, _ := selfRegister(t, uniqueName("Audit Not Superadmin"), nil)

	resp, body := doRequest(t, http.MethodGet, "/admin/audit-log", session, nil)
	require.Equal(t, http.StatusForbidden, resp.StatusCode, "%v", body)
}

func TestAuditLog_RecordsInstitutionLifecycle(t *testing.T) {
	orgID, session, _ := selfRegister(t, uniqueName("Audit Lifecycle"), nil)

	// certificado emitido — já tinha auditoria antes desta rodada, prova
	// que o retrofit não quebrou o que já existia.
	respCert, cert := doRequest(t, http.MethodPost, "/admin/institutions/"+orgID+"/certificates", session, nil)
	require.Equal(t, http.StatusCreated, respCert.StatusCode, "%v", cert)

	respList, entries := doList(t, http.MethodGet, "/admin/audit-log?institutionId="+orgID, testAdminToken)
	require.Equal(t, http.StatusOK, respList.StatusCode)
	require.NotEmpty(t, entries)

	var sawCertificateIssued bool
	for _, e := range entries {
		if e["action"] == "certificate.issued" {
			sawCertificateIssued = true
			require.Equal(t, orgID, e["organisationId"])
			details, ok := e["details"].(map[string]any)
			require.True(t, ok)
			require.NotEmpty(t, details["serial"])
		}
	}
	require.True(t, sawCertificateIssued, "esperava achar certificate.issued no audit log filtrado por instituição")
}

func TestAuditLog_DeletionSurvivesInstitutionRemoval(t *testing.T) {
	// Não usa selfRegister — ele registra um cleanup automático que
	// tentaria excluir de novo no fim do teste e falharia (a instituição
	// já foi excluída de propósito, é o próprio objeto deste teste).
	orgName := uniqueName("Audit Survives Deletion")
	resp, reg := doRequest(t, http.MethodPost, "/register", "", map[string]any{
		"organisationName": orgName,
		"adminEmail":       uniqueEmail("admin"),
		"adminPassword":    testPassword,
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, "%v", reg)
	orgID := reg["organisationId"].(string)

	respDelete, _ := doRequest(t, http.MethodDelete, "/admin/institutions/"+orgID, testAdminToken, nil)
	require.Equal(t, http.StatusNoContent, respDelete.StatusCode)

	// Lista geral (sem filtro, já que institution_id virou NULL) e
	// procura pelo organisationId salvo em details.
	respList, entries := doList(t, http.MethodGet, "/admin/audit-log", testAdminToken)
	require.Equal(t, http.StatusOK, respList.StatusCode)

	var found bool
	for _, e := range entries {
		if e["action"] != "institution.deleted" {
			continue
		}
		details, ok := e["details"].(map[string]any)
		if !ok {
			continue
		}
		if details["organisationId"] == orgID {
			found = true
			require.Equal(t, orgName, details["organisationName"])
			require.Nil(t, e["organisationId"], "institution_id devia ter virado NULL — instituição já não existe mais")
		}
	}
	require.True(t, found, "esperava achar institution.deleted mesmo depois da instituição sumir")
}

func TestAuditLog_CursorPaginationDoesNotRepeatEntries(t *testing.T) {
	orgID, session, _ := selfRegister(t, uniqueName("Audit Pagination"), nil)

	// gera vários registros pra ter o que paginar
	for i := 0; i < 3; i++ {
		resp, body := doRequest(t, http.MethodPost, "/admin/institutions/"+orgID+"/domain-claims", session, map[string]any{
			"domain": fmt.Sprintf("pagination-domain-%d", i),
		})
		require.Equal(t, http.StatusCreated, resp.StatusCode, "%v", body)
	}

	respPage1, page1 := doList(t, http.MethodGet, "/admin/audit-log?institutionId="+orgID, testAdminToken)
	require.Equal(t, http.StatusOK, respPage1.StatusCode)
	require.GreaterOrEqual(t, len(page1), 3)

	lastID := int64(page1[len(page1)-1]["id"].(float64))
	respPage2, page2 := doList(t, http.MethodGet, fmt.Sprintf("/admin/audit-log?institutionId=%s&before=%d", orgID, lastID), testAdminToken)
	require.Equal(t, http.StatusOK, respPage2.StatusCode)

	for _, e2 := range page2 {
		id2 := int64(e2["id"].(float64))
		require.Less(t, id2, lastID, "página seguinte não devia repetir nem ultrapassar o cursor")
	}
}
