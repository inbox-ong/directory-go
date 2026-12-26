package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/inbox-ong/directory-go/internal/domain"
	"github.com/inbox-ong/directory-go/internal/i18n"
)

type institutionRequest struct {
	// OrganisationID é opcional — se ausente, um UUID novo é gerado
	// (comportamento normal). Informar explicitamente serve pra migração
	// de dados de outro Diretório: participantes que guardam esse
	// organisationId como referência quebrariam se o id mudasse.
	OrganisationID        *string  `json:"organisationId"`
	OrganisationName      string   `json:"organisationName"`
	Ispb                  *string  `json:"ispb"`
	Status                *string  `json:"status"`
	LegalEntityName       *string  `json:"legalEntityName"`
	CountryOfRegistration *string  `json:"countryOfRegistration"`
	CompanyRegister       *string  `json:"companyRegister"`
	RegistrationNumber    *string  `json:"registrationNumber"`
	RegistrationID        *string  `json:"registrationId"`
	RegisteredName        *string  `json:"registeredName"`
	AddressLine1          *string  `json:"addressLine1"`
	AddressLine2          *string  `json:"addressLine2"`
	City                  *string  `json:"city"`
	Postcode              *string  `json:"postcode"`
	Country               *string  `json:"country"`
	ParentOrgReference    *string  `json:"parentOrganisationReference"`
	RedirectURIs          []string `json:"redirectUris"`
	Roles                 []string `json:"roles"`
	JwksURI               *string  `json:"jwksUri"`
	// ConglomerateID é o id público (UUID) de um Conglomerate já
	// existente — string vazia explicitamente desassocia a instituição
	// de qualquer conglomerado; nil (campo ausente) não altera o
	// vínculo atual.
	ConglomerateID *string `json:"conglomerateId"`
}

// POST /admin/institutions — cadastro direto de uma instituição já
// Active, feito por quem administra o Diretório. Instituições que se
// cadastram sozinhas usam POST /register (sem auth, cria em Pending) —
// por isso só o token de admin global pode chamar esta rota.
func (s *Server) handleCreateInstitution(w http.ResponseWriter, r *http.Request) {
	if !isSuperAdmin(r) {
		writeError(w, r, http.StatusForbidden, "FORBIDDEN", i18n.MsgOnlyAdminCanCreateDirectly)
		return
	}

	var req institutionRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.OrganisationName == "" {
		writeError(w, r, http.StatusBadRequest, "INVALID_PARAMETER", i18n.MsgOrganisationNameRequired)
		return
	}

	status := domain.StatusActive
	if req.Status != nil {
		status = domain.InstitutionStatus(*req.Status)
	}

	organisationID := uuid.NewString()
	if req.OrganisationID != nil && *req.OrganisationID != "" {
		if _, err := uuid.Parse(*req.OrganisationID); err != nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_PARAMETER", i18n.MsgOrganisationIDMustBeUUID)
			return
		}
		organisationID = *req.OrganisationID
	}

	inst := domain.Institution{
		OrganisationID:        organisationID,
		OrganisationName:      req.OrganisationName,
		Status:                status,
		Ispb:                  req.Ispb,
		LegalEntityName:       req.LegalEntityName,
		CountryOfRegistration: req.CountryOfRegistration,
		CompanyRegister:       req.CompanyRegister,
		RegistrationNumber:    req.RegistrationNumber,
		RegistrationID:        req.RegistrationID,
		RegisteredName:        req.RegisteredName,
		AddressLine1:          req.AddressLine1,
		AddressLine2:          req.AddressLine2,
		City:                  req.City,
		Postcode:              req.Postcode,
		Country:               req.Country,
		ParentOrgReference:    req.ParentOrgReference,
		RedirectURIs:          req.RedirectURIs,
		Roles:                 req.Roles,
		JwksURI:               req.JwksURI,
	}

	created, err := s.store.CreateInstitution(r.Context(), inst)
	if err != nil {
		s.log.Error("criando instituição", "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailCreateInstitution)
		return
	}

	s.audit(r.Context(), actorDescription(r), "institution.created", &created.ID, map[string]any{
		"organisationId":   created.OrganisationID,
		"organisationName": created.OrganisationName,
	})

	writeJSON(w, http.StatusCreated, toOrganisationDTO(created))
}

// GET /admin/me — devolve a instituição do próprio chamador, resolvida
// pelo token (sessão de usuário ou credencial de serviço) sem precisar
// saber o organisationId de antemão. Existe porque POST /login só
// devolve o sessionToken, não o organisationId — sem isto, um cliente
// (como o console web) que loga de novo depois de já ter uma sessão
// perdida não tem como descobrir qual é a própria instituição pra
// montar as URLs de /admin/institutions/{id}/... Não faz sentido pro
// token global de admin (não representa uma instituição específica).
func (s *Server) handleGetMe(w http.ResponseWriter, r *http.Request) {
	if isSuperAdmin(r) {
		writeError(w, r, http.StatusBadRequest, "INVALID_PARAMETER", i18n.MsgSuperAdminHasNoOwnInstitution)
		return
	}

	institutionID, ok := scopedInstitutionID(r)
	if !ok {
		writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", i18n.MsgInvalidToken)
		return
	}

	inst, err := s.store.GetInstitutionByID(r.Context(), institutionID)
	if err != nil {
		s.log.Error("buscando própria instituição", "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailQueryInstitution)
		return
	}

	writeJSON(w, http.StatusOK, toOrganisationDTO(inst))
}

const (
	defaultInstitutionsPerPage = 25
	maxInstitutionsPerPage     = 100
)

type institutionsPageResponse struct {
	Items   []OrganisationDTO `json:"items"`
	Total   int64             `json:"total"`
	Page    int               `json:"page"`
	PerPage int               `json:"perPage"`
}

// GET /admin/institutions — inclui Pending/Inactive/Withdrawn, diferente
// de /participants (que é só Active). Só o token de admin global pode
// enumerar todas as instituições — uma credencial escopada não precisa
// disso pra se auto-gerenciar, e listar tudo vazaria dados de outros
// participantes pra qualquer um que se auto-cadastrasse. ?q= busca por
// nome ou organisationId; ?page=/?perPage= paginam (única consumidora
// confirmada é a lista de instituições do console de superadmin, então
// a mudança de array solto pra {items,total,page,perPage} é segura).
func (s *Server) handleAdminListInstitutions(w http.ResponseWriter, r *http.Request) {
	if !isSuperAdmin(r) {
		writeError(w, r, http.StatusForbidden, "FORBIDDEN", i18n.MsgOnlyAdminCanListAll)
		return
	}

	search := r.URL.Query().Get("q")
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	if page < 1 {
		page = 1
	}
	perPage, _ := strconv.Atoi(r.URL.Query().Get("perPage"))
	if perPage < 1 {
		perPage = defaultInstitutionsPerPage
	}
	if perPage > maxInstitutionsPerPage {
		perPage = maxInstitutionsPerPage
	}

	institutions, err := s.store.ListInstitutionsPage(r.Context(), search, int32(perPage), int32((page-1)*perPage))
	if err != nil {
		s.log.Error("listando instituições (admin)", "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailListInstitutions)
		return
	}
	total, err := s.store.CountInstitutions(r.Context(), search)
	if err != nil {
		s.log.Error("contando instituições (admin)", "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailListInstitutions)
		return
	}

	out := make([]OrganisationDTO, 0, len(institutions))
	for _, inst := range institutions {
		out = append(out, toOrganisationDTO(inst))
	}
	writeJSON(w, http.StatusOK, institutionsPageResponse{Items: out, Total: total, Page: page, PerPage: perPage})
}

// GET /admin/institutions/{institutionID}
func (s *Server) handleAdminGetInstitution(w http.ResponseWriter, r *http.Request) {
	inst, ok := s.findInstitutionByID(w, r, "institutionID")
	if !ok {
		return
	}
	dto := toOrganisationDTO(inst)
	dto.ConglomerateID = s.resolveConglomeratePublicID(r.Context(), inst.ConglomerateID)
	writeJSON(w, http.StatusOK, dto)
}

// resolveConglomeratePublicID traduz o id interno de conglomerado da
// instituição pro id público (UUID) que o cliente já usa em toda outra
// interação com conglomerados — nil se a instituição não tiver um.
func (s *Server) resolveConglomeratePublicID(ctx context.Context, internalID *int64) *string {
	if internalID == nil {
		return nil
	}
	cg, err := s.store.GetConglomerateByID(ctx, *internalID)
	if err != nil {
		s.log.Error("resolvendo conglomerado da instituição", "error", err)
		return nil
	}
	return &cg.ConglomerateID
}

// PUT /admin/institutions/{institutionID}
func (s *Server) handleUpdateInstitution(w http.ResponseWriter, r *http.Request) {
	existing, ok := s.findInstitutionByID(w, r, "institutionID")
	if !ok {
		return
	}
	if !requireCanWrite(w, r) {
		return
	}

	var req institutionRequest
	if !decodeJSON(w, r, &req) {
		return
	}

	status := existing.Status
	if req.Status != nil {
		status = domain.InstitutionStatus(*req.Status)
	}

	updated := existing
	updated.OrganisationName = req.OrganisationName
	updated.Status = status
	updated.Ispb = req.Ispb
	updated.LegalEntityName = req.LegalEntityName
	updated.CountryOfRegistration = req.CountryOfRegistration
	updated.CompanyRegister = req.CompanyRegister
	updated.RegistrationNumber = req.RegistrationNumber
	updated.RegistrationID = req.RegistrationID
	updated.RegisteredName = req.RegisteredName
	updated.AddressLine1 = req.AddressLine1
	updated.AddressLine2 = req.AddressLine2
	updated.City = req.City
	updated.Postcode = req.Postcode
	updated.Country = req.Country
	updated.ParentOrgReference = req.ParentOrgReference
	updated.RedirectURIs = req.RedirectURIs
	updated.Roles = req.Roles
	updated.JwksURI = req.JwksURI

	saved, err := s.store.UpdateInstitution(r.Context(), updated)
	if err != nil {
		s.log.Error("atualizando instituição", "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailUpdateInstitution)
		return
	}

	if req.ConglomerateID != nil {
		var conglomerateInternalID *int64
		if *req.ConglomerateID != "" {
			cg, err := s.store.GetConglomerateByPublicID(r.Context(), *req.ConglomerateID)
			if err != nil {
				if isNotFound(err) {
					writeError(w, r, http.StatusBadRequest, "INVALID_PARAMETER", i18n.MsgInvalidConglomerateID)
					return
				}
				s.log.Error("buscando conglomerado pra associar", "error", err)
				writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailQueryConglomerate)
				return
			}
			conglomerateInternalID = &cg.ID
		}
		saved, err = s.store.SetInstitutionConglomerate(r.Context(), saved.ID, conglomerateInternalID)
		if err != nil {
			s.log.Error("associando conglomerado", "error", err)
			writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailUpdateInstitution)
			return
		}
	}

	s.audit(r.Context(), actorDescription(r), "institution.updated", &saved.ID, map[string]any{
		"organisationId":   saved.OrganisationID,
		"organisationName": saved.OrganisationName,
		"statusBefore":     string(existing.Status),
		"statusAfter":      string(saved.Status),
	})

	dto := toOrganisationDTO(saved)
	dto.ConglomerateID = s.resolveConglomeratePublicID(r.Context(), saved.ConglomerateID)
	writeJSON(w, http.StatusOK, dto)
}

// DELETE /admin/institutions/{institutionID}
func (s *Server) handleDeleteInstitution(w http.ResponseWriter, r *http.Request) {
	inst, ok := s.findInstitutionByID(w, r, "institutionID")
	if !ok {
		return
	}
	if !requireCanWrite(w, r) {
		return
	}

	if err := s.store.DeleteInstitution(r.Context(), inst.ID); err != nil {
		s.log.Error("removendo instituição", "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailDeleteInstitution)
		return
	}

	// institutionID nil de propósito — a instituição já não existe mais
	// no momento em que este registro é gravado (ON DELETE SET NULL na
	// FK trataria disso de qualquer forma), então nem tenta referenciar
	// um id que não vai resolver a nada. organisationId/organisationName
	// ficam preservados em details.
	s.audit(r.Context(), actorDescription(r), "institution.deleted", nil, map[string]any{
		"organisationId":   inst.OrganisationID,
		"organisationName": inst.OrganisationName,
	})

	w.WriteHeader(http.StatusNoContent)
}

// ---- Helpers compartilhados pelos handlers admin ----

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	defer func() { _ = r.Body.Close() }()
	if err := json.NewDecoder(r.Body).Decode(dst); err != nil {
		writeError(w, r, http.StatusBadRequest, "INVALID_BODY", i18n.MsgMalformedJSON, err.Error())
		return false
	}
	return true
}

// findInstitutionByID resolve {institutionID} como o organisationId
// (UUID) — o único identificador que o cliente da API de fato recebe nas
// respostas (o id interno do banco nunca é exposto) — e já aplica o
// escopo (token de admin global vê qualquer uma; credencial de
// instituição só a própria). É o ponto central por onde toda rota
// administrativa que toca uma instituição (ou algo pendurado nela) passa,
// então a checagem de escopo feita aqui cobre praticamente tudo — ver
// admin_hierarchy.go pros equivalentes de authorisation server/api
// resource/discovery endpoint.
func (s *Server) findInstitutionByID(w http.ResponseWriter, r *http.Request, param string) (domain.Institution, bool) {
	orgID := chi.URLParam(r, param)

	inst, err := s.store.GetInstitutionByOrganisationID(r.Context(), orgID)
	if err != nil {
		if isNotFound(err) {
			writeError(w, r, http.StatusNotFound, "NOT_FOUND", i18n.MsgInstitutionNotFound)
			return domain.Institution{}, false
		}
		s.log.Error("buscando instituição", "organisationId", orgID, "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailQueryInstitution)
		return domain.Institution{}, false
	}

	if !requireOwnInstitution(w, r, inst.ID) {
		return domain.Institution{}, false
	}

	return inst, true
}
