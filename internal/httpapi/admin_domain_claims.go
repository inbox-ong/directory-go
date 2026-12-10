package httpapi

import (
	"net/http"
	"time"

	"github.com/inbox-ong/directory-go/internal/domain"
	"github.com/inbox-ong/directory-go/internal/i18n"
)

type domainClaimRequest struct {
	Domain string `json:"domain"`
}

type domainClaimDTO struct {
	ID        int64   `json:"id"`
	Domain    string  `json:"domain"`
	Status    string  `json:"status"`
	CreatedAt *string `json:"createdAt"`
	RevokedAt *string `json:"revokedAt"`
}

func domainClaimDTOFrom(c domain.DomainClaim) domainClaimDTO {
	var revoked *string
	if c.RevokedAt != nil {
		v := c.RevokedAt.UTC().Format(time.RFC3339)
		revoked = &v
	}
	return domainClaimDTO{
		ID:        c.ID,
		Domain:    c.Domain,
		Status:    string(c.Status),
		CreatedAt: timeOrNil(c.CreatedAt),
		RevokedAt: revoked,
	}
}

// POST /admin/institutions/{institutionID}/domain-claims
func (s *Server) handleCreateDomainClaim(w http.ResponseWriter, r *http.Request) {
	inst, ok := s.findInstitutionByID(w, r, "institutionID")
	if !ok {
		return
	}
	if !requireCanWrite(w, r) {
		return
	}

	var req domainClaimRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.Domain == "" {
		writeError(w, r, http.StatusBadRequest, "INVALID_PARAMETER", i18n.MsgDomainClaimDomainRequired)
		return
	}

	active, err := s.store.ListActiveDomainClaimsByInstitution(r.Context(), inst.ID)
	if err != nil {
		s.log.Error("checando domain claims ativos", "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailCreateDomainClaim)
		return
	}
	for _, c := range active {
		if c.Domain == req.Domain {
			writeError(w, r, http.StatusConflict, "INVALID_PARAMETER", i18n.MsgDomainClaimAlreadyActive)
			return
		}
	}

	created, err := s.store.CreateDomainClaim(r.Context(), inst.ID, req.Domain)
	if err != nil {
		s.log.Error("criando domain claim", "institution", inst.OrganisationID, "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailCreateDomainClaim)
		return
	}

	s.audit(r.Context(), actorDescription(r), "domain_claim.created", &inst.ID, map[string]any{
		"organisationId": inst.OrganisationID,
		"domain":         req.Domain,
	})
	writeJSON(w, http.StatusCreated, domainClaimDTOFrom(created))
}

// GET /admin/institutions/{institutionID}/domain-claims
func (s *Server) handleListDomainClaims(w http.ResponseWriter, r *http.Request) {
	inst, ok := s.findInstitutionByID(w, r, "institutionID")
	if !ok {
		return
	}

	claims, err := s.store.ListDomainClaimsByInstitution(r.Context(), inst.ID)
	if err != nil {
		s.log.Error("listando domain claims", "institution", inst.OrganisationID, "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailListDomainClaims)
		return
	}

	out := make([]domainClaimDTO, 0, len(claims))
	for _, c := range claims {
		out = append(out, domainClaimDTOFrom(c))
	}
	writeJSON(w, http.StatusOK, out)
}

// POST /admin/institutions/{institutionID}/domain-claims/{claimID}/revoke
func (s *Server) handleRevokeDomainClaim(w http.ResponseWriter, r *http.Request) {
	inst, ok := s.findInstitutionByID(w, r, "institutionID")
	if !ok {
		return
	}
	if !requireCanWrite(w, r) {
		return
	}

	claimID, ok := parseInt64Param(w, r, "claimID")
	if !ok {
		return
	}

	claim, err := s.store.GetDomainClaimByID(r.Context(), claimID)
	if err != nil {
		if isNotFound(err) {
			writeError(w, r, http.StatusNotFound, "NOT_FOUND", i18n.MsgDomainClaimNotFound)
			return
		}
		s.log.Error("buscando domain claim", "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailRevokeDomainClaim)
		return
	}
	if claim.InstitutionID != inst.ID {
		writeError(w, r, http.StatusNotFound, "NOT_FOUND", i18n.MsgDomainClaimNotFound)
		return
	}

	revoked, err := s.store.RevokeDomainClaim(r.Context(), claimID)
	if err != nil {
		s.log.Error("revogando domain claim", "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailRevokeDomainClaim)
		return
	}

	s.audit(r.Context(), actorDescription(r), "domain_claim.revoked", &inst.ID, map[string]any{
		"organisationId": inst.OrganisationID,
		"domain":         revoked.Domain,
	})
	writeJSON(w, http.StatusOK, domainClaimDTOFrom(revoked))
}
