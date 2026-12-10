package httpapi

import (
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/inbox-ong/directory-go/internal/domain"
	"github.com/inbox-ong/directory-go/internal/i18n"
)

type conglomerateRequest struct {
	Name string `json:"name"`
}

type conglomerateDTO struct {
	ConglomerateID string  `json:"conglomerateId"`
	Name           string  `json:"name"`
	CreatedAt      *string `json:"createdAt"`
	UpdatedAt      *string `json:"updatedAt"`
}

func toConglomerateDTO(c domain.Conglomerate) conglomerateDTO {
	return conglomerateDTO{
		ConglomerateID: c.ConglomerateID,
		Name:           c.Name,
		CreatedAt:      timeOrNil(c.CreatedAt),
		UpdatedAt:      timeOrNil(c.UpdatedAt),
	}
}

// POST /admin/conglomerates — só superadmin: conglomerado é uma
// entidade acima de instituição individual, não algo que uma
// instituição cria pra si mesma.
func (s *Server) handleCreateConglomerate(w http.ResponseWriter, r *http.Request) {
	if !isSuperAdmin(r) {
		writeError(w, r, http.StatusForbidden, "FORBIDDEN", i18n.MsgOnlyAdminCanCreateDirectly)
		return
	}

	var req conglomerateRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.Name == "" {
		writeError(w, r, http.StatusBadRequest, "INVALID_PARAMETER", i18n.MsgConglomerateNameRequired)
		return
	}

	created, err := s.store.CreateConglomerate(r.Context(), domain.Conglomerate{
		ConglomerateID: uuid.NewString(),
		Name:           req.Name,
	})
	if err != nil {
		s.log.Error("criando conglomerado", "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailCreateConglomerate)
		return
	}

	s.audit(r.Context(), actorDescription(r), "conglomerate.created", nil, map[string]any{
		"conglomerateId": created.ConglomerateID,
		"name":           created.Name,
	})
	writeJSON(w, http.StatusCreated, toConglomerateDTO(created))
}

// GET /admin/conglomerates
func (s *Server) handleListConglomerates(w http.ResponseWriter, r *http.Request) {
	if !isSuperAdmin(r) {
		writeError(w, r, http.StatusForbidden, "FORBIDDEN", i18n.MsgOnlyAdminCanListAll)
		return
	}

	conglomerates, err := s.store.ListConglomerates(r.Context())
	if err != nil {
		s.log.Error("listando conglomerados", "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailListConglomerates)
		return
	}

	out := make([]conglomerateDTO, 0, len(conglomerates))
	for _, c := range conglomerates {
		out = append(out, toConglomerateDTO(c))
	}
	writeJSON(w, http.StatusOK, out)
}

// GET /admin/conglomerates/{conglomerateID}
func (s *Server) handleAdminGetConglomerate(w http.ResponseWriter, r *http.Request) {
	c, ok := s.findConglomerateByID(w, r, "conglomerateID")
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, toConglomerateDTO(c))
}

// PUT /admin/conglomerates/{conglomerateID}
func (s *Server) handleUpdateConglomerate(w http.ResponseWriter, r *http.Request) {
	if !isSuperAdmin(r) {
		writeError(w, r, http.StatusForbidden, "FORBIDDEN", i18n.MsgOnlyAdminCanCreateDirectly)
		return
	}
	existing, ok := s.findConglomerateByID(w, r, "conglomerateID")
	if !ok {
		return
	}

	var req conglomerateRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.Name == "" {
		writeError(w, r, http.StatusBadRequest, "INVALID_PARAMETER", i18n.MsgConglomerateNameRequired)
		return
	}

	updated, err := s.store.UpdateConglomerate(r.Context(), existing.ID, req.Name)
	if err != nil {
		s.log.Error("atualizando conglomerado", "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailUpdateConglomerate)
		return
	}

	s.audit(r.Context(), actorDescription(r), "conglomerate.updated", nil, map[string]any{
		"conglomerateId": updated.ConglomerateID,
		"name":           updated.Name,
	})

	writeJSON(w, http.StatusOK, toConglomerateDTO(updated))
}

// DELETE /admin/conglomerates/{conglomerateID}
func (s *Server) handleDeleteConglomerate(w http.ResponseWriter, r *http.Request) {
	if !isSuperAdmin(r) {
		writeError(w, r, http.StatusForbidden, "FORBIDDEN", i18n.MsgOnlyAdminCanCreateDirectly)
		return
	}
	c, ok := s.findConglomerateByID(w, r, "conglomerateID")
	if !ok {
		return
	}

	if err := s.store.DeleteConglomerate(r.Context(), c.ID); err != nil {
		s.log.Error("removendo conglomerado", "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailDeleteConglomerate)
		return
	}

	s.audit(r.Context(), actorDescription(r), "conglomerate.deleted", nil, map[string]any{
		"conglomerateId": c.ConglomerateID,
		"name":           c.Name,
	})

	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) findConglomerateByID(w http.ResponseWriter, r *http.Request, param string) (domain.Conglomerate, bool) {
	publicID := chi.URLParam(r, param)

	c, err := s.store.GetConglomerateByPublicID(r.Context(), publicID)
	if err != nil {
		if isNotFound(err) {
			writeError(w, r, http.StatusNotFound, "NOT_FOUND", i18n.MsgConglomerateNotFound)
			return domain.Conglomerate{}, false
		}
		s.log.Error("buscando conglomerado", "conglomerateId", publicID, "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailQueryConglomerate)
		return domain.Conglomerate{}, false
	}
	return c, true
}

// GET /conglomerates — público, transparência de agrupamento (mesmo
// espírito de /organisations): qualquer um pode conferir quais
// instituições pertencem a qual conglomerado.
func (s *Server) handleListConglomeratesPublic(w http.ResponseWriter, r *http.Request) {
	conglomerates, err := s.store.ListConglomerates(r.Context())
	if err != nil {
		s.log.Error("listando conglomerados (público)", "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailListConglomerates)
		return
	}

	out := make([]conglomerateDTO, 0, len(conglomerates))
	for _, c := range conglomerates {
		out = append(out, toConglomerateDTO(c))
	}
	writeJSON(w, http.StatusOK, out)
}

type conglomerateInstitutionSummary struct {
	OrganisationID   string `json:"organisationId"`
	OrganisationName string `json:"organisationName"`
	Status           string `json:"status"`
}

type conglomerateDetailDTO struct {
	conglomerateDTO
	Institutions []conglomerateInstitutionSummary `json:"institutions"`
}

// GET /conglomerates/{conglomerateID} — público.
func (s *Server) handleGetConglomeratePublic(w http.ResponseWriter, r *http.Request) {
	publicID := chi.URLParam(r, "conglomerateID")

	c, err := s.store.GetConglomerateByPublicID(r.Context(), publicID)
	if err != nil {
		if isNotFound(err) {
			writeError(w, r, http.StatusNotFound, "NOT_FOUND", i18n.MsgConglomerateNotFound)
			return
		}
		s.log.Error("buscando conglomerado (público)", "conglomerateId", publicID, "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailQueryConglomerate)
		return
	}

	institutions, err := s.store.ListInstitutionsByConglomerate(r.Context(), c.ID)
	if err != nil {
		s.log.Error("listando instituições do conglomerado", "conglomerateId", publicID, "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailQueryConglomerate)
		return
	}

	summaries := make([]conglomerateInstitutionSummary, 0, len(institutions))
	for _, inst := range institutions {
		summaries = append(summaries, conglomerateInstitutionSummary{
			OrganisationID:   inst.OrganisationID,
			OrganisationName: inst.OrganisationName,
			Status:           string(inst.Status),
		})
	}

	writeJSON(w, http.StatusOK, conglomerateDetailDTO{
		conglomerateDTO: toConglomerateDTO(c),
		Institutions:    summaries,
	})
}
