package httpapi

import (
	"net/http"

	"github.com/inbox-ong/directory-go/internal/domain"
	"github.com/inbox-ong/directory-go/internal/i18n"
)

type notificationContactRequest struct {
	Name  string `json:"name"`
	Email string `json:"email"`
}

type notificationContactDTO struct {
	ID        int64   `json:"id"`
	Name      string  `json:"name"`
	Email     string  `json:"email"`
	CreatedAt *string `json:"createdAt"`
}

func notificationContactDTOFrom(c domain.NotificationContact) notificationContactDTO {
	return notificationContactDTO{
		ID:        c.ID,
		Name:      c.Name,
		Email:     c.Email,
		CreatedAt: timeOrNil(c.CreatedAt),
	}
}

// POST /admin/institutions/{institutionID}/notification-contacts
func (s *Server) handleCreateNotificationContact(w http.ResponseWriter, r *http.Request) {
	inst, ok := s.findInstitutionByID(w, r, "institutionID")
	if !ok {
		return
	}
	if !requireCanWrite(w, r) {
		return
	}

	var req notificationContactRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.Name == "" {
		writeError(w, r, http.StatusBadRequest, "INVALID_PARAMETER", i18n.MsgNotificationContactNameRequired)
		return
	}
	if req.Email == "" {
		writeError(w, r, http.StatusBadRequest, "INVALID_PARAMETER", i18n.MsgNotificationContactEmailRequired)
		return
	}

	created, err := s.store.CreateNotificationContact(r.Context(), inst.ID, req.Name, req.Email)
	if err != nil {
		s.log.Error("criando contato de notificação", "institution", inst.OrganisationID, "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailCreateNotificationContact)
		return
	}

	s.audit(r.Context(), actorDescription(r), "notification_contact.created", &inst.ID, map[string]any{
		"organisationId": inst.OrganisationID,
		"email":          created.Email,
	})
	writeJSON(w, http.StatusCreated, notificationContactDTOFrom(created))
}

// GET /admin/institutions/{institutionID}/notification-contacts
func (s *Server) handleListNotificationContacts(w http.ResponseWriter, r *http.Request) {
	inst, ok := s.findInstitutionByID(w, r, "institutionID")
	if !ok {
		return
	}

	contacts, err := s.store.ListNotificationContactsByInstitution(r.Context(), inst.ID)
	if err != nil {
		s.log.Error("listando contatos de notificação", "institution", inst.OrganisationID, "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailListNotificationContacts)
		return
	}

	out := make([]notificationContactDTO, 0, len(contacts))
	for _, c := range contacts {
		out = append(out, notificationContactDTOFrom(c))
	}
	writeJSON(w, http.StatusOK, out)
}

// DELETE /admin/institutions/{institutionID}/notification-contacts/{contactID}
func (s *Server) handleDeleteNotificationContact(w http.ResponseWriter, r *http.Request) {
	inst, ok := s.findInstitutionByID(w, r, "institutionID")
	if !ok {
		return
	}
	if !requireCanWrite(w, r) {
		return
	}

	contactID, ok := parseInt64Param(w, r, "contactID")
	if !ok {
		return
	}

	contact, err := s.store.GetNotificationContactByID(r.Context(), contactID)
	if err != nil {
		if isNotFound(err) {
			writeError(w, r, http.StatusNotFound, "NOT_FOUND", i18n.MsgNotificationContactNotFound)
			return
		}
		s.log.Error("buscando contato de notificação", "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailDeleteNotificationContact)
		return
	}
	if contact.InstitutionID != inst.ID {
		writeError(w, r, http.StatusNotFound, "NOT_FOUND", i18n.MsgNotificationContactNotFound)
		return
	}

	if err := s.store.DeleteNotificationContact(r.Context(), contactID); err != nil {
		s.log.Error("removendo contato de notificação", "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailDeleteNotificationContact)
		return
	}

	s.audit(r.Context(), actorDescription(r), "notification_contact.deleted", &inst.ID, map[string]any{
		"organisationId": inst.OrganisationID,
		"email":          contact.Email,
	})
	w.WriteHeader(http.StatusNoContent)
}
