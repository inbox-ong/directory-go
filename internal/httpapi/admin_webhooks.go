package httpapi

import (
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/inbox-ong/directory-go/internal/domain"
	"github.com/inbox-ong/directory-go/internal/i18n"
)

type webhookRequest struct {
	TargetURL  string   `json:"targetUrl"`
	EventTypes []string `json:"eventTypes"`
}

// webhookCreatedDTO é a única resposta em que o segredo aparece —
// show-once, mesmo padrão de toda credencial do serviço (a diferença é
// só que este é gravado em texto puro, ver domain.WebhookSubscription).
type webhookCreatedDTO struct {
	WebhookID  string   `json:"webhookId"`
	TargetURL  string   `json:"targetUrl"`
	EventTypes []string `json:"eventTypes"`
	Secret     string   `json:"secret"`
	Status     string   `json:"status"`
	CreatedAt  *string  `json:"createdAt"`
}

type webhookDTO struct {
	WebhookID  string   `json:"webhookId"`
	TargetURL  string   `json:"targetUrl"`
	EventTypes []string `json:"eventTypes"`
	Status     string   `json:"status"`
	CreatedAt  *string  `json:"createdAt"`
}

func webhookDTOFrom(w domain.WebhookSubscription) webhookDTO {
	return webhookDTO{
		WebhookID:  w.WebhookID,
		TargetURL:  w.TargetURL,
		EventTypes: w.EventTypes,
		Status:     string(w.Status),
		CreatedAt:  timeOrNil(w.CreatedAt),
	}
}

// POST /admin/institutions/{institutionID}/webhooks
func (s *Server) handleCreateWebhook(w http.ResponseWriter, r *http.Request) {
	inst, ok := s.findInstitutionByID(w, r, "institutionID")
	if !ok {
		return
	}
	if !requireCanWrite(w, r) {
		return
	}

	var req webhookRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.TargetURL == "" {
		writeError(w, r, http.StatusBadRequest, "INVALID_PARAMETER", i18n.MsgWebhookTargetURLRequired)
		return
	}
	if len(req.EventTypes) == 0 {
		writeError(w, r, http.StatusBadRequest, "INVALID_PARAMETER", i18n.MsgWebhookEventTypesRequired)
		return
	}
	for _, et := range req.EventTypes {
		if !validWebhookEventTypes[et] {
			writeError(w, r, http.StatusBadRequest, "INVALID_PARAMETER", i18n.MsgWebhookInvalidEventType)
			return
		}
	}

	secret, _, err := generateCredential()
	if err != nil {
		s.log.Error("gerando segredo de webhook", "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailCreateWebhook)
		return
	}

	created, err := s.store.CreateWebhookSubscription(r.Context(), uuid.NewString(), inst.ID, req.TargetURL, req.EventTypes, secret)
	if err != nil {
		s.log.Error("criando assinatura de webhook", "institution", inst.OrganisationID, "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailCreateWebhook)
		return
	}

	s.audit(r.Context(), actorDescription(r), "webhook.created", &inst.ID, map[string]any{
		"organisationId": inst.OrganisationID,
		"webhookId":      created.WebhookID,
		"targetUrl":      created.TargetURL,
	})
	writeJSON(w, http.StatusCreated, webhookCreatedDTO{
		WebhookID:  created.WebhookID,
		TargetURL:  created.TargetURL,
		EventTypes: created.EventTypes,
		Secret:     secret,
		Status:     string(created.Status),
		CreatedAt:  timeOrNil(created.CreatedAt),
	})
}

// GET /admin/institutions/{institutionID}/webhooks
func (s *Server) handleListWebhooks(w http.ResponseWriter, r *http.Request) {
	inst, ok := s.findInstitutionByID(w, r, "institutionID")
	if !ok {
		return
	}

	subs, err := s.store.ListWebhookSubscriptionsByInstitution(r.Context(), inst.ID)
	if err != nil {
		s.log.Error("listando webhooks", "institution", inst.OrganisationID, "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailListWebhooks)
		return
	}

	out := make([]webhookDTO, 0, len(subs))
	for _, sub := range subs {
		out = append(out, webhookDTOFrom(sub))
	}
	writeJSON(w, http.StatusOK, out)
}

// DELETE /admin/institutions/{institutionID}/webhooks/{webhookID}
func (s *Server) handleDeleteWebhook(w http.ResponseWriter, r *http.Request) {
	inst, ok := s.findInstitutionByID(w, r, "institutionID")
	if !ok {
		return
	}
	if !requireCanWrite(w, r) {
		return
	}

	webhookID := chi.URLParam(r, "webhookID")
	sub, err := s.store.GetWebhookSubscriptionByPublicID(r.Context(), webhookID)
	if err != nil {
		if isNotFound(err) {
			writeError(w, r, http.StatusNotFound, "NOT_FOUND", i18n.MsgWebhookNotFound)
			return
		}
		s.log.Error("buscando webhook", "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailDeleteWebhook)
		return
	}
	if sub.InstitutionID != inst.ID {
		writeError(w, r, http.StatusNotFound, "NOT_FOUND", i18n.MsgWebhookNotFound)
		return
	}

	if err := s.store.DeleteWebhookSubscription(r.Context(), sub.ID); err != nil {
		s.log.Error("removendo webhook", "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailDeleteWebhook)
		return
	}

	s.audit(r.Context(), actorDescription(r), "webhook.deleted", &inst.ID, map[string]any{
		"organisationId": inst.OrganisationID,
		"webhookId":      webhookID,
		"targetUrl":      sub.TargetURL,
	})
	w.WriteHeader(http.StatusNoContent)
}
