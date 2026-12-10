//go:build integration

package httpapi_test

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// webhookReceiver captura entregas de webhook num servidor HTTP real,
// junto do header de assinatura, pra confirmar o HMAC de verdade.
type webhookReceiver struct {
	server *httptest.Server
	mu     sync.Mutex
	bodies [][]byte
	sigs   []string
}

func newWebhookReceiver(t *testing.T) *webhookReceiver {
	t.Helper()
	rec := &webhookReceiver{}
	rec.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		rec.mu.Lock()
		rec.bodies = append(rec.bodies, body)
		rec.sigs = append(rec.sigs, r.Header.Get("X-Directory-Signature"))
		rec.mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(rec.server.Close)
	return rec
}

func (r *webhookReceiver) waitForDelivery(t *testing.T) ([]byte, string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		r.mu.Lock()
		if len(r.bodies) > 0 {
			body, sig := r.bodies[0], r.sigs[0]
			r.mu.Unlock()
			return body, sig
		}
		r.mu.Unlock()
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("timeout esperando entrega de webhook")
	return nil, ""
}

func TestWebhook_CreateAndDeliverOnCertificateIssued(t *testing.T) {
	orgID, session, _ := selfRegister(t, uniqueName("Webhook Delivery"), nil)
	receiver := newWebhookReceiver(t)

	resp, body := doRequest(t, http.MethodPost, "/admin/institutions/"+orgID+"/webhooks", session, map[string]any{
		"targetUrl":  receiver.server.URL,
		"eventTypes": []string{"certificate.issued"},
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, "%v", body)
	secret, _ := body["secret"].(string)
	require.NotEmpty(t, secret)

	respCert, _ := doRequest(t, http.MethodPost, "/admin/institutions/"+orgID+"/certificates", session, nil)
	require.Equal(t, http.StatusCreated, respCert.StatusCode)

	deliveredBody, signature := receiver.waitForDelivery(t)

	var envelope map[string]any
	require.NoError(t, json.Unmarshal(deliveredBody, &envelope))
	require.Equal(t, "certificate.issued", envelope["eventType"])

	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(deliveredBody)
	expected := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	require.Equal(t, expected, signature)
}

func TestWebhook_NotDeliveredForUnsubscribedEventType(t *testing.T) {
	orgID, session, _ := selfRegister(t, uniqueName("Webhook Filter"), nil)
	receiver := newWebhookReceiver(t)

	resp, body := doRequest(t, http.MethodPost, "/admin/institutions/"+orgID+"/webhooks", session, map[string]any{
		"targetUrl":  receiver.server.URL,
		"eventTypes": []string{"certificate.revoked"},
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, "%v", body)

	// dispara certificate.issued, mas a assinatura só quer certificate.revoked
	respCert, _ := doRequest(t, http.MethodPost, "/admin/institutions/"+orgID+"/certificates", session, nil)
	require.Equal(t, http.StatusCreated, respCert.StatusCode)

	time.Sleep(200 * time.Millisecond)
	receiver.mu.Lock()
	count := len(receiver.bodies)
	receiver.mu.Unlock()
	require.Equal(t, 0, count, "não deveria ter recebido entrega — evento errado")
}

func TestWebhook_CreateListDelete(t *testing.T) {
	orgID, session, _ := selfRegister(t, uniqueName("Webhook CRUD"), nil)

	resp, body := doRequest(t, http.MethodPost, "/admin/institutions/"+orgID+"/webhooks", session, map[string]any{
		"targetUrl":  "https://example.com/hook",
		"eventTypes": []string{"institution.activated"},
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, "%v", body)
	webhookID := body["webhookId"].(string)
	require.NotEmpty(t, body["secret"])

	respList, list := doList(t, http.MethodGet, "/admin/institutions/"+orgID+"/webhooks", session)
	require.Equal(t, http.StatusOK, respList.StatusCode)
	require.Len(t, list, 1)
	require.Nil(t, list[0]["secret"], "listagem nunca devolve o segredo de novo")

	respDelete, _ := doRequest(t, http.MethodDelete, "/admin/institutions/"+orgID+"/webhooks/"+webhookID, session, nil)
	require.Equal(t, http.StatusNoContent, respDelete.StatusCode)

	respList2, list2 := doList(t, http.MethodGet, "/admin/institutions/"+orgID+"/webhooks", session)
	require.Equal(t, http.StatusOK, respList2.StatusCode)
	require.Len(t, list2, 0)
}

func TestWebhook_InvalidEventTypeRejected(t *testing.T) {
	orgID, session, _ := selfRegister(t, uniqueName("Webhook Invalid Event"), nil)

	resp, body := doRequest(t, http.MethodPost, "/admin/institutions/"+orgID+"/webhooks", session, map[string]any{
		"targetUrl":  "https://example.com/hook",
		"eventTypes": []string{"something.made-up"},
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, "%v", body)
}

func TestWebhook_TargetURLAndEventTypesRequired(t *testing.T) {
	orgID, session, _ := selfRegister(t, uniqueName("Webhook Required"), nil)

	resp1, _ := doRequest(t, http.MethodPost, "/admin/institutions/"+orgID+"/webhooks", session, map[string]any{
		"targetUrl":  "",
		"eventTypes": []string{"certificate.issued"},
	})
	require.Equal(t, http.StatusBadRequest, resp1.StatusCode)

	resp2, _ := doRequest(t, http.MethodPost, "/admin/institutions/"+orgID+"/webhooks", session, map[string]any{
		"targetUrl":  "https://example.com/hook",
		"eventTypes": []string{},
	})
	require.Equal(t, http.StatusBadRequest, resp2.StatusCode)
}

func TestWebhook_CrossInstitutionDeleteNotFound(t *testing.T) {
	orgA, sessionA, _ := selfRegister(t, uniqueName("Webhook Cross A"), nil)
	orgB, sessionB, _ := selfRegister(t, uniqueName("Webhook Cross B"), nil)

	resp, body := doRequest(t, http.MethodPost, "/admin/institutions/"+orgA+"/webhooks", sessionA, map[string]any{
		"targetUrl":  "https://example.com/hook",
		"eventTypes": []string{"certificate.issued"},
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, "%v", body)
	webhookID := body["webhookId"].(string)

	respDelete, _ := doRequest(t, http.MethodDelete, fmt.Sprintf("/admin/institutions/%s/webhooks/%s", orgB, webhookID), sessionB, nil)
	require.Equal(t, http.StatusNotFound, respDelete.StatusCode)
}
