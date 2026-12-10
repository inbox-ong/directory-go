package storage

import (
	"context"

	"github.com/inbox-ong/directory-go/internal/domain"
	"github.com/inbox-ong/directory-go/internal/storage/postgres"
)

// ---- AuthorisationServer ----

func authServerFromRow(row postgres.AuthorisationServer) domain.AuthorisationServer {
	return domain.AuthorisationServer{
		ID:                          row.ID,
		AuthorisationServerID:       row.AuthorisationServerID,
		InstitutionID:               row.InstitutionID,
		CustomerFriendlyName:        row.CustomerFriendlyName,
		CustomerFriendlyDescription: fromText(row.CustomerFriendlyDescription),
		CustomerFriendlyLogoURI:     fromText(row.CustomerFriendlyLogoUri),
		DeveloperPortalURI:          fromText(row.DeveloperPortalUri),
		TermsOfServiceURI:           fromText(row.TermsOfServiceUri),
		Issuer:                      fromText(row.Issuer),
		OpenIDDiscoveryDocument:     fromText(row.OpenIDDiscoveryDocument),
		PayloadSigningCertLocation:  fromText(row.PayloadSigningCertLocation),
		DcrRegistrationURI:          fromText(row.DcrRegistrationUri),
		Status:                      row.Status,
		AutoRegistrationSupported:   row.AutoRegistrationSupported,
		SupportsRedirect:            row.SupportsRedirect,
		SupportsDCR:                 row.SupportsDcr,
		SupportsCiba:                row.SupportsCiba,
		CreatedAt:                   fromTimestamptz(row.CreatedAt),
		UpdatedAt:                   fromTimestamptz(row.UpdatedAt),
	}
}

func (s *Store) CreateAuthorisationServer(ctx context.Context, in domain.AuthorisationServer) (domain.AuthorisationServer, error) {
	row, err := s.queries.CreateAuthorisationServer(ctx, postgres.CreateAuthorisationServerParams{
		AuthorisationServerID:       in.AuthorisationServerID,
		InstitutionID:               in.InstitutionID,
		CustomerFriendlyName:        in.CustomerFriendlyName,
		CustomerFriendlyDescription: toText(in.CustomerFriendlyDescription),
		CustomerFriendlyLogoUri:     toText(in.CustomerFriendlyLogoURI),
		DeveloperPortalUri:          toText(in.DeveloperPortalURI),
		TermsOfServiceUri:           toText(in.TermsOfServiceURI),
		Issuer:                      toText(in.Issuer),
		OpenIDDiscoveryDocument:     toText(in.OpenIDDiscoveryDocument),
		PayloadSigningCertLocation:  toText(in.PayloadSigningCertLocation),
		DcrRegistrationUri:          toText(in.DcrRegistrationURI),
		Status:                      in.Status,
		AutoRegistrationSupported:   in.AutoRegistrationSupported,
		SupportsRedirect:            in.SupportsRedirect,
		SupportsDcr:                 in.SupportsDCR,
		SupportsCiba:                in.SupportsCiba,
	})
	if err != nil {
		return domain.AuthorisationServer{}, err
	}
	return authServerFromRow(row), nil
}

func (s *Store) GetAuthorisationServerByID(ctx context.Context, id int64) (domain.AuthorisationServer, error) {
	row, err := s.queries.GetAuthorisationServerByID(ctx, id)
	if err != nil {
		return domain.AuthorisationServer{}, err
	}
	return authServerFromRow(row), nil
}

// GetAuthorisationServerByPublicID resolve pelo authorisationServerId (UUID)
// — o identificador que o cliente da API realmente recebe nas respostas,
// diferente do id interno do banco.
func (s *Store) GetAuthorisationServerByPublicID(ctx context.Context, publicID string) (domain.AuthorisationServer, error) {
	row, err := s.queries.GetAuthorisationServerByPublicID(ctx, publicID)
	if err != nil {
		return domain.AuthorisationServer{}, err
	}
	return authServerFromRow(row), nil
}

func (s *Store) ListAuthorisationServersByInstitution(ctx context.Context, institutionID int64) ([]domain.AuthorisationServer, error) {
	rows, err := s.queries.ListAuthorisationServersByInstitution(ctx, institutionID)
	if err != nil {
		return nil, err
	}
	out := make([]domain.AuthorisationServer, len(rows))
	for i, r := range rows {
		out[i] = authServerFromRow(r)
	}
	return out, nil
}

func (s *Store) UpdateAuthorisationServer(ctx context.Context, in domain.AuthorisationServer) (domain.AuthorisationServer, error) {
	row, err := s.queries.UpdateAuthorisationServer(ctx, postgres.UpdateAuthorisationServerParams{
		ID:                          in.ID,
		CustomerFriendlyName:        in.CustomerFriendlyName,
		CustomerFriendlyDescription: toText(in.CustomerFriendlyDescription),
		CustomerFriendlyLogoUri:     toText(in.CustomerFriendlyLogoURI),
		DeveloperPortalUri:          toText(in.DeveloperPortalURI),
		TermsOfServiceUri:           toText(in.TermsOfServiceURI),
		Issuer:                      toText(in.Issuer),
		OpenIDDiscoveryDocument:     toText(in.OpenIDDiscoveryDocument),
		PayloadSigningCertLocation:  toText(in.PayloadSigningCertLocation),
		DcrRegistrationUri:          toText(in.DcrRegistrationURI),
		Status:                      in.Status,
		AutoRegistrationSupported:   in.AutoRegistrationSupported,
		SupportsRedirect:            in.SupportsRedirect,
		SupportsDcr:                 in.SupportsDCR,
		SupportsCiba:                in.SupportsCiba,
	})
	if err != nil {
		return domain.AuthorisationServer{}, err
	}
	return authServerFromRow(row), nil
}

func (s *Store) DeleteAuthorisationServer(ctx context.Context, id int64) error {
	return s.queries.DeleteAuthorisationServer(ctx, id)
}

// ---- ApiResource ----

func apiResourceFromRow(row postgres.ApiResource) domain.ApiResource {
	return domain.ApiResource{
		ID:                      row.ID,
		ApiResourceID:           row.ApiResourceID,
		AuthorisationServerID:   row.AuthorisationServerID,
		ApiFamilyType:           row.ApiFamilyType,
		ApiVersion:              row.ApiVersion,
		FamilyComplete:          row.FamilyComplete,
		ApiCertificationURI:     fromText(row.ApiCertificationUri),
		CertificationStatus:     row.CertificationStatus,
		CertificationStartDate:  fromText(row.CertificationStartDate),
		CertificationExpiration: fromText(row.CertificationExpirationDate),
		Status:                  row.Status,
		CreatedAt:               fromTimestamptz(row.CreatedAt),
		UpdatedAt:               fromTimestamptz(row.UpdatedAt),
	}
}

func (s *Store) CreateApiResource(ctx context.Context, in domain.ApiResource) (domain.ApiResource, error) {
	row, err := s.queries.CreateApiResource(ctx, postgres.CreateApiResourceParams{
		ApiResourceID:               in.ApiResourceID,
		AuthorisationServerID:       in.AuthorisationServerID,
		ApiFamilyType:               in.ApiFamilyType,
		ApiVersion:                  in.ApiVersion,
		FamilyComplete:              in.FamilyComplete,
		ApiCertificationUri:         toText(in.ApiCertificationURI),
		CertificationStatus:         in.CertificationStatus,
		CertificationStartDate:      toText(in.CertificationStartDate),
		CertificationExpirationDate: toText(in.CertificationExpiration),
		Status:                      in.Status,
	})
	if err != nil {
		return domain.ApiResource{}, err
	}
	return apiResourceFromRow(row), nil
}

func (s *Store) GetApiResourceByID(ctx context.Context, id int64) (domain.ApiResource, error) {
	row, err := s.queries.GetApiResourceByID(ctx, id)
	if err != nil {
		return domain.ApiResource{}, err
	}
	return apiResourceFromRow(row), nil
}

// GetApiResourceByPublicID resolve pelo apiResourceId (UUID) devolvido nas
// respostas — não o id interno do banco.
func (s *Store) GetApiResourceByPublicID(ctx context.Context, publicID string) (domain.ApiResource, error) {
	row, err := s.queries.GetApiResourceByPublicID(ctx, publicID)
	if err != nil {
		return domain.ApiResource{}, err
	}
	return apiResourceFromRow(row), nil
}

func (s *Store) ListApiResourcesByAuthorisationServer(ctx context.Context, authServerID int64) ([]domain.ApiResource, error) {
	rows, err := s.queries.ListApiResourcesByAuthorisationServer(ctx, authServerID)
	if err != nil {
		return nil, err
	}
	out := make([]domain.ApiResource, len(rows))
	for i, r := range rows {
		out[i] = apiResourceFromRow(r)
	}
	return out, nil
}

// ListApiResourcesByFamilyForInstitution — usado pela validação funcional
// (Fase 2) e por quem precisa achar o endpoint de "consents" de uma
// instituição sem percorrer toda a hierarquia manualmente.
func (s *Store) ListApiResourcesByFamilyForInstitution(ctx context.Context, institutionID int64, family string) ([]domain.ApiResource, error) {
	rows, err := s.queries.ListApiResourcesByFamilyForInstitution(ctx, postgres.ListApiResourcesByFamilyForInstitutionParams{
		InstitutionID: institutionID,
		ApiFamilyType: family,
	})
	if err != nil {
		return nil, err
	}
	out := make([]domain.ApiResource, len(rows))
	for i, r := range rows {
		out[i] = apiResourceFromRow(r)
	}
	return out, nil
}

func (s *Store) UpdateApiResource(ctx context.Context, in domain.ApiResource) (domain.ApiResource, error) {
	row, err := s.queries.UpdateApiResource(ctx, postgres.UpdateApiResourceParams{
		ID:                          in.ID,
		ApiFamilyType:               in.ApiFamilyType,
		ApiVersion:                  in.ApiVersion,
		FamilyComplete:              in.FamilyComplete,
		ApiCertificationUri:         toText(in.ApiCertificationURI),
		CertificationStatus:         in.CertificationStatus,
		CertificationStartDate:      toText(in.CertificationStartDate),
		CertificationExpirationDate: toText(in.CertificationExpiration),
		Status:                      in.Status,
	})
	if err != nil {
		return domain.ApiResource{}, err
	}
	return apiResourceFromRow(row), nil
}

func (s *Store) DeleteApiResource(ctx context.Context, id int64) error {
	return s.queries.DeleteApiResource(ctx, id)
}

// ---- ApiDiscoveryEndpoint ----

func discoveryEndpointFromRow(row postgres.ApiDiscoveryEndpoint) domain.ApiDiscoveryEndpoint {
	return domain.ApiDiscoveryEndpoint{
		ID:             row.ID,
		ApiDiscoveryID: row.ApiDiscoveryID,
		ApiResourceID:  row.ApiResourceID,
		ApiEndpoint:    row.ApiEndpoint,
		CreatedAt:      fromTimestamptz(row.CreatedAt),
	}
}

func (s *Store) CreateApiDiscoveryEndpoint(ctx context.Context, in domain.ApiDiscoveryEndpoint) (domain.ApiDiscoveryEndpoint, error) {
	row, err := s.queries.CreateApiDiscoveryEndpoint(ctx, postgres.CreateApiDiscoveryEndpointParams{
		ApiDiscoveryID: in.ApiDiscoveryID,
		ApiResourceID:  in.ApiResourceID,
		ApiEndpoint:    in.ApiEndpoint,
	})
	if err != nil {
		return domain.ApiDiscoveryEndpoint{}, err
	}
	return discoveryEndpointFromRow(row), nil
}

// GetApiDiscoveryEndpointByPublicID resolve pelo apiDiscoveryId (UUID)
// devolvido nas respostas — não o id interno do banco.
func (s *Store) GetApiDiscoveryEndpointByPublicID(ctx context.Context, publicID string) (domain.ApiDiscoveryEndpoint, error) {
	row, err := s.queries.GetApiDiscoveryEndpointByPublicID(ctx, publicID)
	if err != nil {
		return domain.ApiDiscoveryEndpoint{}, err
	}
	return discoveryEndpointFromRow(row), nil
}

func (s *Store) ListApiDiscoveryEndpointsByApiResource(ctx context.Context, apiResourceID int64) ([]domain.ApiDiscoveryEndpoint, error) {
	rows, err := s.queries.ListApiDiscoveryEndpointsByApiResource(ctx, apiResourceID)
	if err != nil {
		return nil, err
	}
	out := make([]domain.ApiDiscoveryEndpoint, len(rows))
	for i, r := range rows {
		out[i] = discoveryEndpointFromRow(r)
	}
	return out, nil
}

func (s *Store) UpdateApiDiscoveryEndpoint(ctx context.Context, id int64, endpoint string) (domain.ApiDiscoveryEndpoint, error) {
	row, err := s.queries.UpdateApiDiscoveryEndpoint(ctx, postgres.UpdateApiDiscoveryEndpointParams{
		ID:          id,
		ApiEndpoint: endpoint,
	})
	if err != nil {
		return domain.ApiDiscoveryEndpoint{}, err
	}
	return discoveryEndpointFromRow(row), nil
}

func (s *Store) DeleteApiDiscoveryEndpoint(ctx context.Context, id int64) error {
	return s.queries.DeleteApiDiscoveryEndpoint(ctx, id)
}
