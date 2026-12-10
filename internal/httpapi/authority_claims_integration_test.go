//go:build integration

package httpapi_test

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestAuthorityClaim_CreateListRevoke(t *testing.T) {
	orgID, session, _ := selfRegister(t, uniqueName("Authority Claims"), nil)

	resp, body := doRequest(t, http.MethodPost, "/admin/institutions/"+orgID+"/authority-claims", session, map[string]any{"function": "initiator"})
	require.Equal(t, http.StatusCreated, resp.StatusCode, "%v", body)
	require.Equal(t, "initiator", body["function"])
	require.Equal(t, "ACTIVE", body["status"])
	require.Nil(t, body["domainClaimId"])
	claimID := int64(body["id"].(float64))

	respList, list := doList(t, http.MethodGet, "/admin/institutions/"+orgID+"/authority-claims", session)
	require.Equal(t, http.StatusOK, respList.StatusCode)
	require.Len(t, list, 1)

	respPublic, listPublic := doList(t, http.MethodGet, "/organisations/"+orgID+"/authority-claims", "")
	require.Equal(t, http.StatusOK, respPublic.StatusCode)
	require.Len(t, listPublic, 1)

	respRevoke, bodyRevoke := doRequest(t, http.MethodPost, fmt.Sprintf("/admin/institutions/%s/authority-claims/%d/revoke", orgID, claimID), session, nil)
	require.Equal(t, http.StatusOK, respRevoke.StatusCode, "%v", bodyRevoke)
	require.Equal(t, "REVOKED", bodyRevoke["status"])

	respPublic2, listPublic2 := doList(t, http.MethodGet, "/organisations/"+orgID+"/authority-claims", "")
	require.Equal(t, http.StatusOK, respPublic2.StatusCode)
	require.Len(t, listPublic2, 0)
}

func TestAuthorityClaim_LinkedToDomainClaim(t *testing.T) {
	orgID, session, _ := selfRegister(t, uniqueName("Authority Claims Linked"), nil)

	respDomain, bodyDomain := doRequest(t, http.MethodPost, "/admin/institutions/"+orgID+"/domain-claims", session, map[string]any{"domain": "payments-initiation"})
	require.Equal(t, http.StatusCreated, respDomain.StatusCode, "%v", bodyDomain)
	domainClaimID := bodyDomain["id"].(float64)

	resp, body := doRequest(t, http.MethodPost, "/admin/institutions/"+orgID+"/authority-claims", session, map[string]any{
		"function":      "initiator",
		"domainClaimId": domainClaimID,
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, "%v", body)
	require.Equal(t, domainClaimID, body["domainClaimId"])
}

func TestAuthorityClaim_RejectsDomainClaimFromAnotherInstitution(t *testing.T) {
	orgA, sessionA, _ := selfRegister(t, uniqueName("Authority Claims Cross A"), nil)
	orgB, sessionB, _ := selfRegister(t, uniqueName("Authority Claims Cross B"), nil)

	respDomain, bodyDomain := doRequest(t, http.MethodPost, "/admin/institutions/"+orgA+"/domain-claims", sessionA, map[string]any{"domain": "accounts-data"})
	require.Equal(t, http.StatusCreated, respDomain.StatusCode, "%v", bodyDomain)
	domainClaimID := bodyDomain["id"].(float64)

	resp, body := doRequest(t, http.MethodPost, "/admin/institutions/"+orgB+"/authority-claims", sessionB, map[string]any{
		"function":      "initiator",
		"domainClaimId": domainClaimID,
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, "%v", body)
}

func TestAuthorityClaim_FunctionRequired(t *testing.T) {
	orgID, session, _ := selfRegister(t, uniqueName("Authority Claims Required"), nil)

	resp, body := doRequest(t, http.MethodPost, "/admin/institutions/"+orgID+"/authority-claims", session, map[string]any{"function": ""})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, "%v", body)
}

func TestAuthorityClaim_LinkedToSoftwareStatement(t *testing.T) {
	orgID, session, _ := selfRegister(t, uniqueName("Authority Claims Software"), map[string]any{
		"redirectUris": []string{"https://software-claims.example.com/callback"},
		"roles":        []string{"TPP"},
	})

	respStmt, bodyStmt := doRequest(t, http.MethodPost, "/admin/institutions/"+orgID+"/software-statements", session, nil)
	require.Equal(t, http.StatusCreated, respStmt.StatusCode, "%v", bodyStmt)

	respList, list := doList(t, http.MethodGet, "/organisations/"+orgID+"/softwarestatements", "")
	require.Equal(t, http.StatusOK, respList.StatusCode)
	require.Len(t, list, 1)
	statementID := list[0]["Id"].(float64)

	resp, body := doRequest(t, http.MethodPost, "/admin/institutions/"+orgID+"/authority-claims", session, map[string]any{
		"function":            "initiator",
		"softwareStatementId": statementID,
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, "%v", body)
	require.Equal(t, statementID, body["softwareStatementId"])
}

func TestAuthorityClaim_RejectsSoftwareStatementFromAnotherInstitution(t *testing.T) {
	orgA, sessionA, _ := selfRegister(t, uniqueName("Authority Claims Software Cross A"), map[string]any{
		"redirectUris": []string{"https://software-claims-a.example.com/callback"},
		"roles":        []string{"TPP"},
	})
	orgB, sessionB, _ := selfRegister(t, uniqueName("Authority Claims Software Cross B"), nil)

	respStmt, bodyStmt := doRequest(t, http.MethodPost, "/admin/institutions/"+orgA+"/software-statements", sessionA, nil)
	require.Equal(t, http.StatusCreated, respStmt.StatusCode, "%v", bodyStmt)

	respList, list := doList(t, http.MethodGet, "/organisations/"+orgA+"/softwarestatements", "")
	require.Equal(t, http.StatusOK, respList.StatusCode)
	require.Len(t, list, 1)
	statementID := list[0]["Id"].(float64)

	resp, body := doRequest(t, http.MethodPost, "/admin/institutions/"+orgB+"/authority-claims", sessionB, map[string]any{
		"function":            "initiator",
		"softwareStatementId": statementID,
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, "%v", body)
}
