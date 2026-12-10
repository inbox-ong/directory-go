package httpapi

import (
	"context"
	"net/http"
	"strconv"

	"github.com/inbox-ong/directory-go/internal/domain"
	"github.com/inbox-ong/directory-go/internal/i18n"
)

type auditLogEntryDTO struct {
	ID             int64          `json:"id"`
	Actor          string         `json:"actor"`
	Action         string         `json:"action"`
	OrganisationID *string        `json:"organisationId"`
	Details        map[string]any `json:"details"`
	CreatedAt      *string        `json:"createdAt"`
}

// toAuditLogEntryDTO resolve o organisationId público a partir do id
// interno gravado no registro — nil quando a ação não era escopada a
// uma instituição, ou quando a instituição já foi excluída depois
// (institution_id vira NULL nesse caso, ver migration 0015).
func (s *Server) toAuditLogEntryDTO(ctx context.Context, entry domain.AuditLogEntry) auditLogEntryDTO {
	var organisationID *string
	if entry.InstitutionID != nil {
		if inst, err := s.store.GetInstitutionByID(ctx, *entry.InstitutionID); err == nil {
			organisationID = &inst.OrganisationID
		}
	}
	return auditLogEntryDTO{
		ID:             entry.ID,
		Actor:          entry.Actor,
		Action:         entry.Action,
		OrganisationID: organisationID,
		Details:        entry.Details,
		CreatedAt:      timeOrNil(entry.CreatedAt),
	}
}

const auditLogPageSize = 50

// GET /admin/audit-log — superadmin-only. Paginado por cursor
// (?before=<id>, omitido ou 0 pega a página mais recente) em vez de
// offset, pra não perder/duplicar linhas se novos registros chegarem
// entre uma página e a próxima. ?institutionId= filtra por uma
// instituição específica (o id público, resolvido aqui pro interno);
// ?actor= e ?action= filtram por igualdade exata, combináveis entre
// si e com institutionId/before.
func (s *Server) handleListAuditLog(w http.ResponseWriter, r *http.Request) {
	if !isSuperAdmin(r) {
		writeError(w, r, http.StatusForbidden, "FORBIDDEN", i18n.MsgOnlyAdminCanListAll)
		return
	}

	before, _ := strconv.ParseInt(r.URL.Query().Get("before"), 10, 64)
	actor := r.URL.Query().Get("actor")
	action := r.URL.Query().Get("action")

	var (
		entries []domain.AuditLogEntry
		err     error
	)
	if orgID := r.URL.Query().Get("institutionId"); orgID != "" {
		inst, findErr := s.store.GetInstitutionByOrganisationID(r.Context(), orgID)
		if findErr != nil {
			if isNotFound(findErr) {
				writeError(w, r, http.StatusNotFound, "NOT_FOUND", i18n.MsgInstitutionNotFound)
				return
			}
			s.log.Error("buscando instituição pro filtro de auditoria", "error", findErr)
			writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailQueryInstitution)
			return
		}
		entries, err = s.store.ListAuditLogByInstitution(r.Context(), inst.ID, actor, action, before, auditLogPageSize)
	} else {
		entries, err = s.store.ListAuditLog(r.Context(), actor, action, before, auditLogPageSize)
	}
	if err != nil {
		s.log.Error("listando log de auditoria", "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailListAuditLog)
		return
	}

	out := make([]auditLogEntryDTO, 0, len(entries))
	for _, e := range entries {
		out = append(out, s.toAuditLogEntryDTO(r.Context(), e))
	}
	writeJSON(w, http.StatusOK, out)
}
