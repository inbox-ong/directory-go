package httpapi

import (
	"context"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/inbox-ong/directory-go/internal/domain"
	"github.com/inbox-ong/directory-go/internal/i18n"
)

// ---- AuthorisationServer ----

type authorisationServerRequest struct {
	CustomerFriendlyName        string  `json:"customerFriendlyName"`
	CustomerFriendlyDescription *string `json:"customerFriendlyDescription"`
	CustomerFriendlyLogoURI     *string `json:"customerFriendlyLogoUri"`
	DeveloperPortalURI          *string `json:"developerPortalUri"`
	TermsOfServiceURI           *string `json:"termsOfServiceUri"`
	Issuer                      *string `json:"issuer"`
	OpenIDDiscoveryDocument     *string `json:"openIdDiscoveryDocument"`
	PayloadSigningCertLocation  *string `json:"payloadSigningCertLocationUri"`
	// DcrRegistrationURI é o endpoint de DCR (RFC 7591) desta
	// authorisation server — campo explícito (não inferido de nenhum
	// path), usado pela validação funcional do auto-cadastro.
	DcrRegistrationURI        *string `json:"dcrRegistrationUri"`
	Status                    string  `json:"status"`
	AutoRegistrationSupported bool    `json:"autoRegistrationSupported"`
	SupportsRedirect          bool    `json:"supportsRedirect"`
	SupportsDCR               bool    `json:"supportsDcr"`
	SupportsCiba              bool    `json:"supportsCiba"`
}

// POST /admin/institutions/{institutionID}/authorisation-servers
func (s *Server) handleCreateAuthorisationServer(w http.ResponseWriter, r *http.Request) {
	inst, ok := s.findInstitutionByID(w, r, "institutionID")
	if !ok {
		return
	}
	if !requireCanWrite(w, r) {
		return
	}

	var req authorisationServerRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.CustomerFriendlyName == "" {
		writeError(w, r, http.StatusBadRequest, "INVALID_PARAMETER", i18n.MsgCustomerFriendlyNameRequired)
		return
	}
	if req.Status == "" {
		req.Status = "Active"
	}

	as := domain.AuthorisationServer{
		AuthorisationServerID:       uuid.NewString(),
		InstitutionID:               inst.ID,
		CustomerFriendlyName:        req.CustomerFriendlyName,
		CustomerFriendlyDescription: req.CustomerFriendlyDescription,
		CustomerFriendlyLogoURI:     req.CustomerFriendlyLogoURI,
		DeveloperPortalURI:          req.DeveloperPortalURI,
		TermsOfServiceURI:           req.TermsOfServiceURI,
		Issuer:                      req.Issuer,
		OpenIDDiscoveryDocument:     req.OpenIDDiscoveryDocument,
		PayloadSigningCertLocation:  req.PayloadSigningCertLocation,
		DcrRegistrationURI:          req.DcrRegistrationURI,
		Status:                      req.Status,
		AutoRegistrationSupported:   req.AutoRegistrationSupported,
		SupportsRedirect:            req.SupportsRedirect,
		SupportsDCR:                 req.SupportsDCR,
		SupportsCiba:                req.SupportsCiba,
	}

	created, err := s.store.CreateAuthorisationServer(r.Context(), as)
	if err != nil {
		s.log.Error("criando authorisation server", "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailCreateAuthServer)
		return
	}

	s.audit(r.Context(), actorDescription(r), "authorisation_server.created", &inst.ID, map[string]any{
		"authorisationServerId": created.AuthorisationServerID,
		"customerFriendlyName":  created.CustomerFriendlyName,
	})

	resources, err := s.loadApiResourceDTOs(r.Context(), created.ID)
	if err != nil {
		s.log.Error("carregando api resources recém criado", "error", err)
	}
	writeJSON(w, http.StatusCreated, toAuthorisationServerDTO(created, inst.OrganisationID, resources))
}

// PUT /admin/authorisation-servers/{authServerID}
func (s *Server) handleUpdateAuthorisationServer(w http.ResponseWriter, r *http.Request) {
	as, ok := s.findAuthServerByID(w, r, "authServerID")
	if !ok {
		return
	}
	if !requireCanWrite(w, r) {
		return
	}

	var req authorisationServerRequest
	if !decodeJSON(w, r, &req) {
		return
	}

	as.CustomerFriendlyName = req.CustomerFriendlyName
	as.CustomerFriendlyDescription = req.CustomerFriendlyDescription
	as.CustomerFriendlyLogoURI = req.CustomerFriendlyLogoURI
	as.DeveloperPortalURI = req.DeveloperPortalURI
	as.TermsOfServiceURI = req.TermsOfServiceURI
	as.Issuer = req.Issuer
	as.OpenIDDiscoveryDocument = req.OpenIDDiscoveryDocument
	as.PayloadSigningCertLocation = req.PayloadSigningCertLocation
	as.DcrRegistrationURI = req.DcrRegistrationURI
	as.Status = req.Status
	as.AutoRegistrationSupported = req.AutoRegistrationSupported
	as.SupportsRedirect = req.SupportsRedirect
	as.SupportsDCR = req.SupportsDCR
	as.SupportsCiba = req.SupportsCiba

	saved, err := s.store.UpdateAuthorisationServer(r.Context(), as)
	if err != nil {
		s.log.Error("atualizando authorisation server", "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailUpdateAuthServer)
		return
	}

	inst, err := s.store.GetInstitutionByID(r.Context(), saved.InstitutionID)
	if err != nil {
		s.log.Error("buscando instituição do authorisation server", "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailUpdateAuthServer)
		return
	}

	s.audit(r.Context(), actorDescription(r), "authorisation_server.updated", &saved.InstitutionID, map[string]any{
		"authorisationServerId": saved.AuthorisationServerID,
		"customerFriendlyName":  saved.CustomerFriendlyName,
	})

	resources, _ := s.loadApiResourceDTOs(r.Context(), saved.ID)
	writeJSON(w, http.StatusOK, toAuthorisationServerDTO(saved, inst.OrganisationID, resources))
}

// DELETE /admin/authorisation-servers/{authServerID}
func (s *Server) handleDeleteAuthorisationServer(w http.ResponseWriter, r *http.Request) {
	as, ok := s.findAuthServerByID(w, r, "authServerID")
	if !ok {
		return
	}
	if !requireCanWrite(w, r) {
		return
	}
	if err := s.store.DeleteAuthorisationServer(r.Context(), as.ID); err != nil {
		s.log.Error("removendo authorisation server", "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailDeleteAuthServer)
		return
	}
	s.audit(r.Context(), actorDescription(r), "authorisation_server.deleted", &as.InstitutionID, map[string]any{
		"authorisationServerId": as.AuthorisationServerID,
		"customerFriendlyName":  as.CustomerFriendlyName,
	})
	w.WriteHeader(http.StatusNoContent)
}

// ---- ApiResource ----

type apiResourceRequest struct {
	ApiFamilyType           string  `json:"apiFamilyType"`
	ApiVersion              string  `json:"apiVersion"`
	FamilyComplete          bool    `json:"familyComplete"`
	ApiCertificationURI     *string `json:"apiCertificationUri"`
	CertificationStatus     string  `json:"certificationStatus"`
	CertificationStartDate  *string `json:"certificationStartDate"`
	CertificationExpiration *string `json:"certificationExpirationDate"`
	Status                  string  `json:"status"`
}

// POST /admin/authorisation-servers/{authServerID}/api-resources
func (s *Server) handleCreateApiResource(w http.ResponseWriter, r *http.Request) {
	as, ok := s.findAuthServerByID(w, r, "authServerID")
	if !ok {
		return
	}
	if !requireCanWrite(w, r) {
		return
	}

	var req apiResourceRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.ApiFamilyType == "" || req.ApiVersion == "" {
		writeError(w, r, http.StatusBadRequest, "INVALID_PARAMETER", i18n.MsgApiFamilyTypeAndVersionRequired)
		return
	}
	if req.CertificationStatus == "" {
		req.CertificationStatus = "Self-Certified"
	}
	if req.Status == "" {
		req.Status = "Active"
	}

	res := domain.ApiResource{
		ApiResourceID:           uuid.NewString(),
		AuthorisationServerID:   as.ID,
		ApiFamilyType:           req.ApiFamilyType,
		ApiVersion:              req.ApiVersion,
		FamilyComplete:          req.FamilyComplete,
		ApiCertificationURI:     req.ApiCertificationURI,
		CertificationStatus:     req.CertificationStatus,
		CertificationStartDate:  req.CertificationStartDate,
		CertificationExpiration: req.CertificationExpiration,
		Status:                  req.Status,
	}

	created, err := s.store.CreateApiResource(r.Context(), res)
	if err != nil {
		s.log.Error("criando api resource", "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailCreateApiResource)
		return
	}

	s.audit(r.Context(), actorDescription(r), "api_resource.created", s.auditInstitutionIDForApiResource(r.Context(), created.ID), map[string]any{
		"apiResourceId": created.ApiResourceID,
		"apiFamilyType": created.ApiFamilyType,
	})

	writeJSON(w, http.StatusCreated, toApiResourceDTO(created, nil))
}

// PUT /admin/api-resources/{apiResourceID}
func (s *Server) handleUpdateApiResource(w http.ResponseWriter, r *http.Request) {
	res, ok := s.findApiResourceByID(w, r, "apiResourceID")
	if !ok {
		return
	}
	if !requireCanWrite(w, r) {
		return
	}

	var req apiResourceRequest
	if !decodeJSON(w, r, &req) {
		return
	}

	res.ApiFamilyType = req.ApiFamilyType
	res.ApiVersion = req.ApiVersion
	res.FamilyComplete = req.FamilyComplete
	res.ApiCertificationURI = req.ApiCertificationURI
	res.CertificationStatus = req.CertificationStatus
	res.CertificationStartDate = req.CertificationStartDate
	res.CertificationExpiration = req.CertificationExpiration
	res.Status = req.Status

	saved, err := s.store.UpdateApiResource(r.Context(), res)
	if err != nil {
		s.log.Error("atualizando api resource", "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailUpdateApiResource)
		return
	}

	s.audit(r.Context(), actorDescription(r), "api_resource.updated", s.auditInstitutionIDForApiResource(r.Context(), saved.ID), map[string]any{
		"apiResourceId": saved.ApiResourceID,
		"apiFamilyType": saved.ApiFamilyType,
	})

	endpoints, _ := s.store.ListApiDiscoveryEndpointsByApiResource(r.Context(), saved.ID)
	writeJSON(w, http.StatusOK, toApiResourceDTO(saved, endpoints))
}

// DELETE /admin/api-resources/{apiResourceID}
func (s *Server) handleDeleteApiResource(w http.ResponseWriter, r *http.Request) {
	res, ok := s.findApiResourceByID(w, r, "apiResourceID")
	if !ok {
		return
	}
	if !requireCanWrite(w, r) {
		return
	}
	// Resolve antes de excluir — depois de excluído não há mais como
	// subir de api resource pra authorisation server pra instituição.
	institutionID := s.auditInstitutionIDForApiResource(r.Context(), res.ID)
	if err := s.store.DeleteApiResource(r.Context(), res.ID); err != nil {
		s.log.Error("removendo api resource", "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailDeleteApiResource)
		return
	}
	s.audit(r.Context(), actorDescription(r), "api_resource.deleted", institutionID, map[string]any{
		"apiResourceId": res.ApiResourceID,
		"apiFamilyType": res.ApiFamilyType,
	})
	w.WriteHeader(http.StatusNoContent)
}

// ---- ApiDiscoveryEndpoint ----

type discoveryEndpointRequest struct {
	ApiEndpoint string `json:"apiEndpoint"`
}

// POST /admin/api-resources/{apiResourceID}/discovery-endpoints
func (s *Server) handleCreateDiscoveryEndpoint(w http.ResponseWriter, r *http.Request) {
	res, ok := s.findApiResourceByID(w, r, "apiResourceID")
	if !ok {
		return
	}
	if !requireCanWrite(w, r) {
		return
	}

	var req discoveryEndpointRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.ApiEndpoint == "" {
		writeError(w, r, http.StatusBadRequest, "INVALID_PARAMETER", i18n.MsgApiEndpointRequired)
		return
	}

	created, err := s.store.CreateApiDiscoveryEndpoint(r.Context(), domain.ApiDiscoveryEndpoint{
		ApiDiscoveryID: uuid.NewString(),
		ApiResourceID:  res.ID,
		ApiEndpoint:    req.ApiEndpoint,
	})
	if err != nil {
		s.log.Error("criando discovery endpoint", "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailCreateDiscoveryEndpoint)
		return
	}

	s.audit(r.Context(), actorDescription(r), "discovery_endpoint.created", s.auditInstitutionIDForApiResource(r.Context(), res.ID), map[string]any{
		"apiDiscoveryId": created.ApiDiscoveryID,
		"apiEndpoint":    created.ApiEndpoint,
	})

	writeJSON(w, http.StatusCreated, toApiDiscoveryEndpointDTO(created))
}

// PUT /admin/discovery-endpoints/{endpointID}
func (s *Server) handleUpdateDiscoveryEndpoint(w http.ResponseWriter, r *http.Request) {
	existing, ok := s.findDiscoveryEndpointByID(w, r, "endpointID")
	if !ok {
		return
	}
	if !requireCanWrite(w, r) {
		return
	}

	var req discoveryEndpointRequest
	if !decodeJSON(w, r, &req) {
		return
	}

	updated, err := s.store.UpdateApiDiscoveryEndpoint(r.Context(), existing.ID, req.ApiEndpoint)
	if err != nil {
		if isNotFound(err) {
			writeError(w, r, http.StatusNotFound, "NOT_FOUND", i18n.MsgDiscoveryEndpointNotFound)
			return
		}
		s.log.Error("atualizando discovery endpoint", "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailUpdateDiscoveryEndpoint)
		return
	}

	s.audit(r.Context(), actorDescription(r), "discovery_endpoint.updated", s.auditInstitutionIDForApiResource(r.Context(), existing.ApiResourceID), map[string]any{
		"apiDiscoveryId": updated.ApiDiscoveryID,
		"apiEndpoint":    updated.ApiEndpoint,
	})

	writeJSON(w, http.StatusOK, toApiDiscoveryEndpointDTO(updated))
}

// DELETE /admin/discovery-endpoints/{endpointID}
func (s *Server) handleDeleteDiscoveryEndpoint(w http.ResponseWriter, r *http.Request) {
	existing, ok := s.findDiscoveryEndpointByID(w, r, "endpointID")
	if !ok {
		return
	}
	if !requireCanWrite(w, r) {
		return
	}
	institutionID := s.auditInstitutionIDForApiResource(r.Context(), existing.ApiResourceID)
	if err := s.store.DeleteApiDiscoveryEndpoint(r.Context(), existing.ID); err != nil {
		s.log.Error("removendo discovery endpoint", "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailDeleteDiscoveryEndpoint)
		return
	}
	s.audit(r.Context(), actorDescription(r), "discovery_endpoint.deleted", institutionID, map[string]any{
		"apiDiscoveryId": existing.ApiDiscoveryID,
		"apiEndpoint":    existing.ApiEndpoint,
	})
	w.WriteHeader(http.StatusNoContent)
}

// ---- Helpers ----

// findDiscoveryEndpointByID resolve {endpointID} como o apiDiscoveryId
// (UUID) devolvido nas respostas — não o id interno do banco. Escopo
// checado subindo dois níveis (endpoint -> api resource -> authorisation
// server) até achar a instituição dona.
func (s *Server) findDiscoveryEndpointByID(w http.ResponseWriter, r *http.Request, param string) (domain.ApiDiscoveryEndpoint, bool) {
	publicID := chi.URLParam(r, param)
	ep, err := s.store.GetApiDiscoveryEndpointByPublicID(r.Context(), publicID)
	if err != nil {
		if isNotFound(err) {
			writeError(w, r, http.StatusNotFound, "NOT_FOUND", i18n.MsgDiscoveryEndpointNotFound)
			return domain.ApiDiscoveryEndpoint{}, false
		}
		s.log.Error("buscando discovery endpoint", "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailQueryDiscoveryEndpoint)
		return domain.ApiDiscoveryEndpoint{}, false
	}

	if !isSuperAdmin(r) {
		institutionID, err := s.institutionIDForApiResource(r.Context(), ep.ApiResourceID)
		if err != nil {
			s.log.Error("resolvendo instituição do discovery endpoint", "error", err)
			writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailQueryDiscoveryEndpoint)
			return domain.ApiDiscoveryEndpoint{}, false
		}
		if !requireOwnInstitution(w, r, institutionID) {
			return domain.ApiDiscoveryEndpoint{}, false
		}
	}

	return ep, true
}

// findAuthServerByID resolve {authServerID} como o authorisationServerId
// (UUID) devolvido nas respostas — não o id interno do banco (mesmo
// raciocínio de findInstitutionByID em admin_institutions.go).
func (s *Server) findAuthServerByID(w http.ResponseWriter, r *http.Request, param string) (domain.AuthorisationServer, bool) {
	publicID := chi.URLParam(r, param)
	as, err := s.store.GetAuthorisationServerByPublicID(r.Context(), publicID)
	if err != nil {
		if isNotFound(err) {
			writeError(w, r, http.StatusNotFound, "NOT_FOUND", i18n.MsgAuthServerNotFound)
			return domain.AuthorisationServer{}, false
		}
		s.log.Error("buscando authorisation server", "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailQueryAuthServer)
		return domain.AuthorisationServer{}, false
	}

	if !requireOwnInstitution(w, r, as.InstitutionID) {
		return domain.AuthorisationServer{}, false
	}

	return as, true
}

// findApiResourceByID resolve {apiResourceID} como o apiResourceId (UUID)
// devolvido nas respostas — não o id interno do banco.
func (s *Server) findApiResourceByID(w http.ResponseWriter, r *http.Request, param string) (domain.ApiResource, bool) {
	publicID := chi.URLParam(r, param)
	res, err := s.store.GetApiResourceByPublicID(r.Context(), publicID)
	if err != nil {
		if isNotFound(err) {
			writeError(w, r, http.StatusNotFound, "NOT_FOUND", i18n.MsgApiResourceNotFound)
			return domain.ApiResource{}, false
		}
		s.log.Error("buscando api resource", "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailQueryApiResource)
		return domain.ApiResource{}, false
	}

	if !isSuperAdmin(r) {
		as, err := s.store.GetAuthorisationServerByID(r.Context(), res.AuthorisationServerID)
		if err != nil {
			s.log.Error("resolvendo instituição do api resource", "error", err)
			writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailQueryApiResource)
			return domain.ApiResource{}, false
		}
		if !requireOwnInstitution(w, r, as.InstitutionID) {
			return domain.ApiResource{}, false
		}
	}

	return res, true
}

// institutionIDForApiResource resolve, a partir do id interno de um api
// resource, a instituição dona (via a authorisation server pai) — usado
// só pra checagem de escopo em findDiscoveryEndpointByID.
func (s *Server) institutionIDForApiResource(ctx context.Context, apiResourceID int64) (int64, error) {
	res, err := s.store.GetApiResourceByID(ctx, apiResourceID)
	if err != nil {
		return 0, err
	}
	as, err := s.store.GetAuthorisationServerByID(ctx, res.AuthorisationServerID)
	if err != nil {
		return 0, err
	}
	return as.InstitutionID, nil
}

// auditInstitutionIDForApiResource é a mesma resolução de
// institutionIDForApiResource, só que devolvendo nil (em vez de 0, que
// violaria a FK de audit_log) quando a resolução falha — usado nos
// pontos que só precisam do id pra popular s.audit, onde um erro aqui
// já não bloqueia a resposta principal, só fica sem o institution_id.
func (s *Server) auditInstitutionIDForApiResource(ctx context.Context, apiResourceID int64) *int64 {
	institutionID, err := s.institutionIDForApiResource(ctx, apiResourceID)
	if err != nil {
		s.log.Error("resolvendo instituição pra auditoria", "error", err)
		return nil
	}
	return &institutionID
}
