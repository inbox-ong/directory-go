package httpapi

import (
	"net/http"
	"time"

	"github.com/inbox-ong/directory-go/internal/domain"
	"github.com/inbox-ong/directory-go/internal/i18n"
)

type authorityClaimRequest struct {
	Function            string `json:"function"`
	DomainClaimID       *int64 `json:"domainClaimId"`
	SoftwareStatementID *int64 `json:"softwareStatementId"`
}

type authorityClaimDTO struct {
	ID                  int64   `json:"id"`
	Function            string  `json:"function"`
	Status              string  `json:"status"`
	DomainClaimID       *int64  `json:"domainClaimId"`
	SoftwareStatementID *int64  `json:"softwareStatementId"`
	CreatedAt           *string `json:"createdAt"`
	RevokedAt           *string `json:"revokedAt"`
}

func authorityClaimDTOFrom(c domain.AuthorityClaim) authorityClaimDTO {
	var revoked *string
	if c.RevokedAt != nil {
		v := c.RevokedAt.UTC().Format(time.RFC3339)
		revoked = &v
	}
	return authorityClaimDTO{
		ID:                  c.ID,
		Function:            c.Function,
		Status:              string(c.Status),
		DomainClaimID:       c.DomainClaimID,
		SoftwareStatementID: c.SoftwareStatementID,
		CreatedAt:           timeOrNil(c.CreatedAt),
		RevokedAt:           revoked,
	}
}

// POST /admin/institutions/{institutionID}/authority-claims
func (s *Server) handleCreateAuthorityClaim(w http.ResponseWriter, r *http.Request) {
	inst, ok := s.findInstitutionByID(w, r, "institutionID")
	if !ok {
		return
	}
	if !requireCanWrite(w, r) {
		return
	}

	var req authorityClaimRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.Function == "" {
		writeError(w, r, http.StatusBadRequest, "INVALID_PARAMETER", i18n.MsgAuthorityClaimFunctionRequired)
		return
	}

	if req.DomainClaimID != nil {
		claim, err := s.store.GetDomainClaimByID(r.Context(), *req.DomainClaimID)
		if err != nil || claim.InstitutionID != inst.ID {
			writeError(w, r, http.StatusBadRequest, "INVALID_PARAMETER", i18n.MsgInvalidDomainClaimID)
			return
		}
	}
	if req.SoftwareStatementID != nil {
		statement, err := s.store.GetSoftwareStatementByID(r.Context(), *req.SoftwareStatementID)
		if err != nil || statement.InstitutionID != inst.ID {
			writeError(w, r, http.StatusBadRequest, "INVALID_PARAMETER", i18n.MsgInvalidSoftwareStatementID)
			return
		}
	}

	created, err := s.store.CreateAuthorityClaim(r.Context(), inst.ID, req.DomainClaimID, req.SoftwareStatementID, req.Function)
	if err != nil {
		s.log.Error("criando authority claim", "institution", inst.OrganisationID, "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailCreateAuthorityClaim)
		return
	}

	s.audit(r.Context(), actorDescription(r), "authority_claim.created", &inst.ID, map[string]any{
		"organisationId": inst.OrganisationID,
		"function":       req.Function,
	})
	writeJSON(w, http.StatusCreated, authorityClaimDTOFrom(created))
}

// GET /admin/institutions/{institutionID}/authority-claims
func (s *Server) handleListAuthorityClaims(w http.ResponseWriter, r *http.Request) {
	inst, ok := s.findInstitutionByID(w, r, "institutionID")
	if !ok {
		return
	}

	claims, err := s.store.ListAuthorityClaimsByInstitution(r.Context(), inst.ID)
	if err != nil {
		s.log.Error("listando authority claims", "institution", inst.OrganisationID, "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailListAuthorityClaims)
		return
	}

	out := make([]authorityClaimDTO, 0, len(claims))
	for _, c := range claims {
		out = append(out, authorityClaimDTOFrom(c))
	}
	writeJSON(w, http.StatusOK, out)
}

// POST /admin/institutions/{institutionID}/authority-claims/{claimID}/revoke
func (s *Server) handleRevokeAuthorityClaim(w http.ResponseWriter, r *http.Request) {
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

	claim, err := s.store.GetAuthorityClaimByID(r.Context(), claimID)
	if err != nil {
		if isNotFound(err) {
			writeError(w, r, http.StatusNotFound, "NOT_FOUND", i18n.MsgAuthorityClaimNotFound)
			return
		}
		s.log.Error("buscando authority claim", "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailRevokeAuthorityClaim)
		return
	}
	if claim.InstitutionID != inst.ID {
		writeError(w, r, http.StatusNotFound, "NOT_FOUND", i18n.MsgAuthorityClaimNotFound)
		return
	}

	revoked, err := s.store.RevokeAuthorityClaim(r.Context(), claimID)
	if err != nil {
		s.log.Error("revogando authority claim", "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailRevokeAuthorityClaim)
		return
	}

	s.audit(r.Context(), actorDescription(r), "authority_claim.revoked", &inst.ID, map[string]any{
		"organisationId": inst.OrganisationID,
		"function":       revoked.Function,
	})
	writeJSON(w, http.StatusOK, authorityClaimDTOFrom(revoked))
}
