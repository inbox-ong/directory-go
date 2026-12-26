package httpapi

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"time"
)

// Tipos de evento suportados nesta rodada — os três pontos do ciclo de
// vida de uma instituição que já fazem sentido monitorar
// operacionalmente. Novos tipos são só uma entrada nova aqui.
const (
	EventInstitutionActivated = "institution.activated"
	EventCertificateIssued    = "certificate.issued"
	EventCertificateRevoked   = "certificate.revoked"
)

var validWebhookEventTypes = map[string]bool{
	EventInstitutionActivated: true,
	EventCertificateIssued:    true,
	EventCertificateRevoked:   true,
}

type webhookEnvelope struct {
	EventType  string `json:"eventType"`
	OccurredAt string `json:"occurredAt"`
	Data       any    `json:"data"`
}

// dispatchEvent notifica toda assinatura ativa da instituição pra este
// eventType — melhor-esforço: uma tentativa por assinatura, timeout
// curto, roda em goroutine própria (nunca atrasa nem falha a resposta
// HTTP do handler que disparou o evento). Sem fila de reenvio nem log
// de tentativas nesta rodada — ver nota no plano de implementação.
func (s *Server) dispatchEvent(ctx context.Context, institutionID int64, eventType string, data any) {
	subs, err := s.store.ListActiveWebhookSubscriptionsForEvent(ctx, institutionID, eventType)
	if err != nil {
		s.log.Error("listando assinaturas de webhook pra disparo", "eventType", eventType, "error", err)
		return
	}
	if len(subs) == 0 {
		return
	}

	body, err := json.Marshal(webhookEnvelope{
		EventType:  eventType,
		OccurredAt: time.Now().UTC().Format(time.RFC3339),
		Data:       data,
	})
	if err != nil {
		s.log.Error("serializando payload de webhook", "eventType", eventType, "error", err)
		return
	}

	for _, sub := range subs {
		go s.deliverWebhook(sub.TargetURL, sub.Secret, sub.WebhookID, body)
	}
}

func (s *Server) deliverWebhook(targetURL, secret, webhookID string, body []byte) {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	signature := hex.EncodeToString(mac.Sum(nil))

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(body))
	if err != nil {
		s.log.Error("montando entrega de webhook", "webhookId", webhookID, "error", err)
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Directory-Signature", "sha256="+signature)

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		s.log.Error("entregando webhook", "webhookId", webhookID, "target", targetURL, "error", err)
		return
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode >= 300 {
		s.log.Error("webhook recusado pelo destino", "webhookId", webhookID, "target", targetURL, "status", resp.StatusCode)
	}
}
