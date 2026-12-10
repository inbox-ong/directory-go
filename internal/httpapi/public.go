package httpapi

import (
	"errors"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"github.com/inbox-ong/directory-go/internal/domain"
	"github.com/inbox-ong/directory-go/internal/i18n"
)

// GET /participants — usado pelos participantes pra descobrir o
// ecossistema; só Active aparece aqui (uma instituição
// Pending não deve ser descoberta pelo ecossistema até ser validada, algo
// que entra na Fase 2 deste projeto).
func (s *Server) handleParticipants(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	institutions, err := s.store.ListInstitutions(ctx, true)
	if err != nil {
		s.log.Error("listando instituições ativas", "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailQueryDirectory)
		return
	}

	out := make([]ParticipantDTO, 0, len(institutions))
	for _, inst := range institutions {
		servers, err := s.loadAuthorisationServerDTOs(ctx, inst.ID, inst.OrganisationID)
		if err != nil {
			s.log.Error("carregando authorisation servers", "institution", inst.OrganisationID, "error", err)
			writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailQueryDirectory)
			return
		}
		out = append(out, toParticipantDTO(inst, servers))
	}

	writeJSON(w, http.StatusOK, out)
}

// GET /organisations — formato achatado (sem hierarquia), espelha o
// contrato padrão de um Directory of Participants de mercado.
func (s *Server) handleListOrganisations(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	institutions, err := s.store.ListInstitutions(ctx, false)
	if err != nil {
		s.log.Error("listando instituições", "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailQueryDirectory)
		return
	}

	out := make([]OrganisationDTO, 0, len(institutions))
	for _, inst := range institutions {
		out = append(out, toOrganisationDTO(inst))
	}

	writeJSON(w, http.StatusOK, out)
}

// GET /organisations/{organisationID}
func (s *Server) handleGetOrganisation(w http.ResponseWriter, r *http.Request) {
	inst, ok := s.findInstitutionByPathParam(w, r, "organisationID")
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, toOrganisationDTO(inst))
}

// GET /organisations/{organisationID}/authorisationservers
func (s *Server) handleListAuthorisationServers(w http.ResponseWriter, r *http.Request) {
	inst, ok := s.findInstitutionByPathParam(w, r, "organisationID")
	if !ok {
		return
	}

	servers, err := s.loadAuthorisationServerDTOs(r.Context(), inst.ID, inst.OrganisationID)
	if err != nil {
		s.log.Error("carregando authorisation servers", "institution", inst.OrganisationID, "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailListAuthServers)
		return
	}

	writeJSON(w, http.StatusOK, servers)
}

// GET /organisations/{organisationID}/certificates — leitura pública, só o
// public_cert (nunca a chave privada, que nem fica persistida).
func (s *Server) handleListCertificates(w http.ResponseWriter, r *http.Request) {
	inst, ok := s.findInstitutionByPathParam(w, r, "organisationID")
	if !ok {
		return
	}

	certs, err := s.store.ListOrganisationCertificatesByInstitution(r.Context(), inst.ID)
	if err != nil {
		s.log.Error("listando certificados", "institution", inst.OrganisationID, "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailQueryCertificates)
		return
	}

	out := make([]CertificateDTO, 0, len(certs))
	for _, c := range certs {
		out = append(out, toCertificateDTO(c))
	}
	writeJSON(w, http.StatusOK, out)
}

// GET /organisations/{organisationID}/domain-claims — leitura pública,
// só os claims ACTIVE (revogados não interessam a quem só quer saber o
// que a instituição alega operar agora).
func (s *Server) handleListDomainClaimsPublic(w http.ResponseWriter, r *http.Request) {
	inst, ok := s.findInstitutionByPathParam(w, r, "organisationID")
	if !ok {
		return
	}

	claims, err := s.store.ListActiveDomainClaimsByInstitution(r.Context(), inst.ID)
	if err != nil {
		s.log.Error("listando domain claims (público)", "institution", inst.OrganisationID, "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailListDomainClaims)
		return
	}

	out := make([]domainClaimDTO, 0, len(claims))
	for _, c := range claims {
		out = append(out, domainClaimDTOFrom(c))
	}
	writeJSON(w, http.StatusOK, out)
}

// GET /organisations/{organisationID}/authority-claims — leitura
// pública, só os claims ACTIVE.
func (s *Server) handleListAuthorityClaimsPublic(w http.ResponseWriter, r *http.Request) {
	inst, ok := s.findInstitutionByPathParam(w, r, "organisationID")
	if !ok {
		return
	}

	claims, err := s.store.ListActiveAuthorityClaimsByInstitution(r.Context(), inst.ID)
	if err != nil {
		s.log.Error("listando authority claims (público)", "institution", inst.OrganisationID, "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailListAuthorityClaims)
		return
	}

	out := make([]authorityClaimDTO, 0, len(claims))
	for _, c := range claims {
		out = append(out, authorityClaimDTOFrom(c))
	}
	writeJSON(w, http.StatusOK, out)
}

// GET /organisations/{organisationID}/softwarestatements — leitura
// pública, exclui o JWT em si por padrão (só metadados) já que o
// statement é show-once no momento da emissão.
func (s *Server) handleListSoftwareStatements(w http.ResponseWriter, r *http.Request) {
	inst, ok := s.findInstitutionByPathParam(w, r, "organisationID")
	if !ok {
		return
	}

	statements, err := s.store.ListSoftwareStatementsByInstitution(r.Context(), inst.ID)
	if err != nil {
		s.log.Error("listando software statements", "institution", inst.OrganisationID, "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailQuerySoftwareStatements)
		return
	}

	out := make([]SoftwareStatementDTO, 0, len(statements))
	for _, st := range statements {
		out = append(out, toSoftwareStatementDTO(st))
	}
	writeJSON(w, http.StatusOK, out)
}

// GET /ca-certificate
func (s *Server) handleCACertificate(w http.ResponseWriter, r *http.Request) {
	certPEM, err := s.ca.RootCertPEM(r.Context())
	if err != nil {
		s.log.Error("buscando certificado da CA", "error", err)
		http.Error(w, "CA raiz ainda não foi gerada", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(certPEM))
}

// GET /jwks.json
func (s *Server) handleJWKS(w http.ResponseWriter, r *http.Request) {
	jwks, err := s.signer.PublicJWKSet(r.Context())
	if err != nil {
		s.log.Error("montando JWKS", "error", err)
		http.Error(w, "chave de assinatura ainda não foi gerada", http.StatusNotFound)
		return
	}
	writeJSON(w, http.StatusOK, jwks)
}

// findInstitutionByPathParam resolve {organisationID} (o UUID público, não
// o id interno do banco) e já escreve a resposta 404 se não encontrar —
// devolve ok=false nesse caso, pra quem chamou só sair.
func (s *Server) findInstitutionByPathParam(w http.ResponseWriter, r *http.Request, param string) (domain.Institution, bool) {
	orgID := chi.URLParam(r, param)

	inst, err := s.store.GetInstitutionByOrganisationID(r.Context(), orgID)
	if err != nil {
		if isNotFound(err) {
			writeError(w, r, http.StatusNotFound, "NOT_FOUND", i18n.MsgInstitutionNotFound)
			return domain.Institution{}, false
		}
		s.log.Error("buscando instituição", "organisationId", orgID, "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailQueryDirectory)
		return domain.Institution{}, false
	}

	return inst, true
}

func isNotFound(err error) bool {
	return errors.Is(err, pgx.ErrNoRows)
}
