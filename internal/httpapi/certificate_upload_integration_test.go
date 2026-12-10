//go:build integration

package httpapi_test

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func generateTestX509CertPEM(t *testing.T, commonName string) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: commonName, Organization: []string{"External CA Inc"}},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestCertificateUpload_Success(t *testing.T) {
	orgID, session, _ := selfRegister(t, uniqueName("Cert Upload"), nil)
	certPEM := generateTestX509CertPEM(t, "external-bank")

	resp, body := doRequest(t, http.MethodPost, "/admin/institutions/"+orgID+"/certificates/upload", session, map[string]any{"certPem": certPEM})
	require.Equal(t, http.StatusCreated, resp.StatusCode, "%v", body)
	require.Equal(t, "uploaded", body["Origin"])
	require.Equal(t, "ACTIVE", body["Status"])
	require.NotEmpty(t, body["SerialNumber"])
	// nenhuma chave privada é devolvida — diferente do fluxo de emissão
	require.Nil(t, body["keyPem"])
	require.Nil(t, body["KeyPEM"])

	// aparece na listagem pública com origin correto
	respPublic, listPublic := doList(t, http.MethodGet, "/organisations/"+orgID+"/certificates", "")
	require.Equal(t, http.StatusOK, respPublic.StatusCode)
	require.Len(t, listPublic, 1)
	require.Equal(t, "uploaded", listPublic[0]["Origin"])
}

func TestCertificateUpload_InvalidPEMRejected(t *testing.T) {
	orgID, session, _ := selfRegister(t, uniqueName("Cert Upload Invalid"), nil)

	resp, body := doRequest(t, http.MethodPost, "/admin/institutions/"+orgID+"/certificates/upload", session, map[string]any{"certPem": "not a cert"})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, "%v", body)
}

func TestCertificateUpload_EmptyPEMRejected(t *testing.T) {
	orgID, session, _ := selfRegister(t, uniqueName("Cert Upload Empty"), nil)

	resp, body := doRequest(t, http.MethodPost, "/admin/institutions/"+orgID+"/certificates/upload", session, map[string]any{"certPem": ""})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, "%v", body)
}

func TestCertificateUpload_ViewerForbidden(t *testing.T) {
	orgID, adminSession, _ := selfRegister(t, uniqueName("Cert Upload Viewer"), nil)

	respUser, bodyUser := doRequest(t, http.MethodPost, "/admin/institutions/"+orgID+"/users", adminSession, map[string]any{
		"email": uniqueEmail("certviewer"), "password": testPassword, "role": "viewer",
	})
	require.Equal(t, http.StatusCreated, respUser.StatusCode, "%v", bodyUser)
	viewerEmail := bodyUser["email"].(string)
	respLogin, bodyLogin := doRequest(t, http.MethodPost, "/login", "", map[string]any{"email": viewerEmail, "password": testPassword})
	require.Equal(t, http.StatusOK, respLogin.StatusCode, "%v", bodyLogin)
	viewerSession := bodyLogin["sessionToken"].(string)

	certPEM := generateTestX509CertPEM(t, "external-bank-2")
	resp, body := doRequest(t, http.MethodPost, "/admin/institutions/"+orgID+"/certificates/upload", viewerSession, map[string]any{"certPem": certPEM})
	require.Equal(t, http.StatusForbidden, resp.StatusCode, "%v", body)
}

func TestCertificateUpload_RevocationWorksLikeIssued(t *testing.T) {
	orgID, session, _ := selfRegister(t, uniqueName("Cert Upload Revoke"), nil)
	certPEM := generateTestX509CertPEM(t, "external-bank-3")

	resp, body := doRequest(t, http.MethodPost, "/admin/institutions/"+orgID+"/certificates/upload", session, map[string]any{"certPem": certPEM})
	require.Equal(t, http.StatusCreated, resp.StatusCode, "%v", body)
	serial := body["SerialNumber"].(string)

	respRevoke, bodyRevoke := doRequest(t, http.MethodPost, fmt.Sprintf("/admin/institutions/%s/certificates/%s/revoke", orgID, serial), session, nil)
	require.Equal(t, http.StatusOK, respRevoke.StatusCode, "%v", bodyRevoke)
	require.Equal(t, "REVOKED", bodyRevoke["Status"])
	require.Equal(t, "uploaded", bodyRevoke["Origin"])
}

func TestCertificateIssue_OriginIsDirectoryCA(t *testing.T) {
	orgID, session, _ := selfRegister(t, uniqueName("Cert Issue Origin"), nil)

	resp, _ := doRequest(t, http.MethodPost, "/admin/institutions/"+orgID+"/certificates", session, nil)
	require.Equal(t, http.StatusCreated, resp.StatusCode)

	respList, list := doList(t, http.MethodGet, "/organisations/"+orgID+"/certificates", "")
	require.Equal(t, http.StatusOK, respList.StatusCode)
	require.Len(t, list, 1)
	require.Equal(t, "directory_ca", list[0]["Origin"])
}

func TestCertificateIssue_PurposeDefaultsToTransport(t *testing.T) {
	orgID, session, _ := selfRegister(t, uniqueName("Cert Purpose Default"), nil)

	resp, body := doRequest(t, http.MethodPost, "/admin/institutions/"+orgID+"/certificates", session, nil)
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	require.Equal(t, "transport", body["purpose"])

	respList, list := doList(t, http.MethodGet, "/organisations/"+orgID+"/certificates", "")
	require.Equal(t, http.StatusOK, respList.StatusCode)
	require.Len(t, list, 1)
	require.Equal(t, "transport", list[0]["Purpose"])
}

func TestCertificateIssue_SigningPurposeRoundTrips(t *testing.T) {
	orgID, session, _ := selfRegister(t, uniqueName("Cert Purpose Signing"), nil)

	resp, body := doRequest(t, http.MethodPost, "/admin/institutions/"+orgID+"/certificates", session, map[string]any{"purpose": "signing"})
	require.Equal(t, http.StatusCreated, resp.StatusCode, "%v", body)
	require.Equal(t, "signing", body["purpose"])

	respList, list := doList(t, http.MethodGet, "/organisations/"+orgID+"/certificates", "")
	require.Equal(t, http.StatusOK, respList.StatusCode)
	require.Len(t, list, 1)
	require.Equal(t, "signing", list[0]["Purpose"])
}

func TestCertificateIssue_InvalidPurposeRejected(t *testing.T) {
	orgID, session, _ := selfRegister(t, uniqueName("Cert Purpose Invalid"), nil)

	resp, body := doRequest(t, http.MethodPost, "/admin/institutions/"+orgID+"/certificates", session, map[string]any{"purpose": "wrapping"})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, "%v", body)
}

func TestCertificateUpload_SigningPurposeRoundTrips(t *testing.T) {
	orgID, session, _ := selfRegister(t, uniqueName("Cert Upload Purpose"), nil)
	certPEM := generateTestX509CertPEM(t, "external-bank-signing")

	resp, body := doRequest(t, http.MethodPost, "/admin/institutions/"+orgID+"/certificates/upload", session, map[string]any{"certPem": certPEM, "purpose": "signing"})
	require.Equal(t, http.StatusCreated, resp.StatusCode, "%v", body)
	require.Equal(t, "signing", body["Purpose"])
}
