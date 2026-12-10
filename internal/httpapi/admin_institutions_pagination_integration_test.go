//go:build integration

package httpapi_test

import (
	"fmt"
	"net/http"
	"net/url"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestAdminListInstitutions_SearchByName(t *testing.T) {
	name := uniqueName("Busca Pelo Nome Unica")
	_, created := doRequest(t, http.MethodPost, "/admin/institutions", testAdminToken, map[string]any{
		"organisationName": name,
	})
	orgID := created["OrganisationId"].(string)
	t.Cleanup(func() { deleteInstitution(t, orgID) })

	resp, body, items := doListPage(t, http.MethodGet, "/admin/institutions?q="+url.QueryEscape(name), testAdminToken)
	require.Equal(t, http.StatusOK, resp.StatusCode, "%v", body)
	require.Len(t, items, 1)
	require.Equal(t, orgID, items[0]["OrganisationId"])
	require.Equal(t, float64(1), body["total"])
}

func TestAdminListInstitutions_SearchByOrganisationID(t *testing.T) {
	_, created := doRequest(t, http.MethodPost, "/admin/institutions", testAdminToken, map[string]any{
		"organisationName": uniqueName("Busca Pelo Id"),
	})
	orgID := created["OrganisationId"].(string)
	t.Cleanup(func() { deleteInstitution(t, orgID) })

	resp, _, items := doListPage(t, http.MethodGet, "/admin/institutions?q="+orgID, testAdminToken)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Len(t, items, 1)
	require.Equal(t, orgID, items[0]["OrganisationId"])
}

func TestAdminListInstitutions_EmptySearchReturnsAll(t *testing.T) {
	_, created := doRequest(t, http.MethodPost, "/admin/institutions", testAdminToken, map[string]any{
		"organisationName": uniqueName("Presente Na Busca Vazia"),
	})
	orgID := created["OrganisationId"].(string)
	t.Cleanup(func() { deleteInstitution(t, orgID) })

	_, body, items := doListPage(t, http.MethodGet, "/admin/institutions", testAdminToken)
	total, ok := body["total"].(float64)
	require.True(t, ok)
	require.GreaterOrEqual(t, total, float64(1))
	require.GreaterOrEqual(t, len(items), 1)
}

func TestAdminListInstitutions_Pagination(t *testing.T) {
	prefix := uniqueName("Paginacao")
	for i := 0; i < 3; i++ {
		_, created := doRequest(t, http.MethodPost, "/admin/institutions", testAdminToken, map[string]any{
			"organisationName": fmt.Sprintf("%s %d", prefix, i),
		})
		orgID := created["OrganisationId"].(string)
		t.Cleanup(func() { deleteInstitution(t, orgID) })
	}

	q := url.QueryEscape(prefix)
	resp, body, page1 := doListPage(t, http.MethodGet, fmt.Sprintf("/admin/institutions?q=%s&page=1&perPage=2", q), testAdminToken)
	require.Equal(t, http.StatusOK, resp.StatusCode, "%v", body)
	require.Len(t, page1, 2)
	require.Equal(t, float64(3), body["total"])
	require.Equal(t, float64(1), body["page"])
	require.Equal(t, float64(2), body["perPage"])

	resp, body, page2 := doListPage(t, http.MethodGet, fmt.Sprintf("/admin/institutions?q=%s&page=2&perPage=2", q), testAdminToken)
	require.Equal(t, http.StatusOK, resp.StatusCode, "%v", body)
	require.Len(t, page2, 1)

	seen := map[string]bool{}
	for _, i := range append(page1, page2...) {
		seen[i["OrganisationId"].(string)] = true
	}
	require.Len(t, seen, 3, "as duas páginas juntas não deveriam repetir nem faltar instituições")
}
