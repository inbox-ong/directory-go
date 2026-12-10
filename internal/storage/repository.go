// Package storage é a fronteira entre o domínio (internal/domain) e o
// Postgres (internal/storage/postgres, gerado pelo sqlc) — converte nos
// dois sentidos, então o resto do serviço nunca importa pgtype/sqlc
// diretamente.
package storage

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/inbox-ong/directory-go/internal/domain"
	"github.com/inbox-ong/directory-go/internal/storage/postgres"
)

type Store struct {
	pool    *pgxpool.Pool
	queries *postgres.Queries
}

func NewStore(ctx context.Context, databaseURL string) (*Store, error) {
	pool, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		return nil, fmt.Errorf("conectando ao Postgres: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		return nil, fmt.Errorf("ping no Postgres: %w", err)
	}

	return &Store{pool: pool, queries: postgres.New(pool)}, nil
}

func (s *Store) Close() {
	s.pool.Close()
}

// Ping confere que o Postgres está de fato alcançável — usado pelo
// healthcheck (GET /) pra devolver 503 em vez de um 200 que mentiria
// sobre o serviço estar realmente pronto.
func (s *Store) Ping(ctx context.Context) error {
	return s.pool.Ping(ctx)
}

// ---- Institution ----

func institutionFromRow(row postgres.Institution) domain.Institution {
	return domain.Institution{
		ID:                                    row.ID,
		OrganisationID:                        row.OrganisationID,
		Ispb:                                  fromText(row.Ispb),
		OrganisationName:                      row.OrganisationName,
		Status:                                domain.InstitutionStatus(row.Status),
		LegalEntityName:                       fromText(row.LegalEntityName),
		CountryOfRegistration:                 fromText(row.CountryOfRegistration),
		CompanyRegister:                       fromText(row.CompanyRegister),
		RegistrationNumber:                    fromText(row.RegistrationNumber),
		RegistrationID:                        fromText(row.RegistrationID),
		RegisteredName:                        fromText(row.RegisteredName),
		AddressLine1:                          fromText(row.AddressLine1),
		AddressLine2:                          fromText(row.AddressLine2),
		City:                                  fromText(row.City),
		Postcode:                              fromText(row.Postcode),
		Country:                               fromText(row.Country),
		ParentOrgReference:                    fromText(row.ParentOrgReference),
		RedirectURIs:                          fromJSONArray(row.RedirectUris),
		Roles:                                 fromJSONArray(row.Roles),
		JwksURI:                               fromText(row.JwksUri),
		AdminCredentialHash:                   fromText(row.AdminCredentialHash),
		ServiceCredentialCertThumbprintSHA256: fromText(row.ServiceCredentialCertThumbprintSha256),
		ConglomerateID:                        fromInt8(row.ConglomerateID),
		CreatedOn:                             fromTimestamptz(row.CreatedOn),
		CreatedAt:                             fromTimestamptz(row.CreatedAt),
		UpdatedAt:                             fromTimestamptz(row.UpdatedAt),
	}
}

func (s *Store) CreateInstitution(ctx context.Context, in domain.Institution) (domain.Institution, error) {
	row, err := s.queries.CreateInstitution(ctx, postgres.CreateInstitutionParams{
		OrganisationID:        in.OrganisationID,
		Ispb:                  toText(in.Ispb),
		OrganisationName:      in.OrganisationName,
		Status:                string(in.Status),
		LegalEntityName:       toText(in.LegalEntityName),
		CountryOfRegistration: toText(in.CountryOfRegistration),
		CompanyRegister:       toText(in.CompanyRegister),
		RegistrationNumber:    toText(in.RegistrationNumber),
		RegistrationID:        toText(in.RegistrationID),
		RegisteredName:        toText(in.RegisteredName),
		AddressLine1:          toText(in.AddressLine1),
		AddressLine2:          toText(in.AddressLine2),
		City:                  toText(in.City),
		Postcode:              toText(in.Postcode),
		Country:               toText(in.Country),
		ParentOrgReference:    toText(in.ParentOrgReference),
		RedirectUris:          toJSONArray(in.RedirectURIs),
		Roles:                 toJSONArray(in.Roles),
		JwksUri:               toText(in.JwksURI),
		AdminCredentialHash:   toText(in.AdminCredentialHash),
	})
	if err != nil {
		return domain.Institution{}, err
	}
	return institutionFromRow(row), nil
}

func (s *Store) GetInstitutionByID(ctx context.Context, id int64) (domain.Institution, error) {
	row, err := s.queries.GetInstitutionByID(ctx, id)
	if err != nil {
		return domain.Institution{}, err
	}
	return institutionFromRow(row), nil
}

func (s *Store) GetInstitutionByOrganisationID(ctx context.Context, organisationID string) (domain.Institution, error) {
	row, err := s.queries.GetInstitutionByOrganisationID(ctx, organisationID)
	if err != nil {
		return domain.Institution{}, err
	}
	return institutionFromRow(row), nil
}

// GetInstitutionByCredentialHash resolve a instituição dona de uma
// credencial de auto-cadastro (ver requireInstitutionOrAdminToken em
// internal/httpapi/middleware.go) — o hash, nunca a credencial em si.
func (s *Store) GetInstitutionByCredentialHash(ctx context.Context, hash string) (domain.Institution, error) {
	row, err := s.queries.GetInstitutionByCredentialHash(ctx, toText(&hash))
	if err != nil {
		return domain.Institution{}, err
	}
	return institutionFromRow(row), nil
}

// SetInstitutionCredentialHash gera/rotaciona a credencial de serviço —
// separado de UpdateInstitution de propósito, ver
// queries/institutions.sql. certThumbprint (nil se nenhum certificado
// foi apresentado na emissão) sempre acompanha a credencial que ele
// protege — rotacionar uma sempre rotaciona o vínculo da outra.
func (s *Store) SetInstitutionCredentialHash(ctx context.Context, institutionID int64, hash string, certThumbprint *string) (domain.Institution, error) {
	row, err := s.queries.SetInstitutionCredentialHash(ctx, postgres.SetInstitutionCredentialHashParams{
		ID:                                    institutionID,
		AdminCredentialHash:                   toText(&hash),
		ServiceCredentialCertThumbprintSha256: toText(certThumbprint),
	})
	if err != nil {
		return domain.Institution{}, err
	}
	return institutionFromRow(row), nil
}

func (s *Store) ListInstitutions(ctx context.Context, activeOnly bool) ([]domain.Institution, error) {
	var rows []postgres.Institution
	var err error
	if activeOnly {
		rows, err = s.queries.ListActiveInstitutions(ctx)
	} else {
		rows, err = s.queries.ListInstitutions(ctx)
	}
	if err != nil {
		return nil, err
	}

	out := make([]domain.Institution, len(rows))
	for i, r := range rows {
		out[i] = institutionFromRow(r)
	}
	return out, nil
}

// ListInstitutionsPage é a versão paginada/pesquisável de
// ListInstitutions, usada por GET /admin/institutions (a única
// consumidora — a lista de instituições do console de superadmin).
// search vazio devolve tudo.
func (s *Store) ListInstitutionsPage(ctx context.Context, search string, limit, offset int32) ([]domain.Institution, error) {
	rows, err := s.queries.ListInstitutionsPage(ctx, postgres.ListInstitutionsPageParams{
		Column1: search,
		Limit:   limit,
		Offset:  offset,
	})
	if err != nil {
		return nil, err
	}
	out := make([]domain.Institution, len(rows))
	for i, r := range rows {
		out[i] = institutionFromRow(r)
	}
	return out, nil
}

func (s *Store) CountInstitutions(ctx context.Context, search string) (int64, error) {
	return s.queries.CountInstitutionsFiltered(ctx, search)
}

func (s *Store) UpdateInstitution(ctx context.Context, in domain.Institution) (domain.Institution, error) {
	row, err := s.queries.UpdateInstitution(ctx, postgres.UpdateInstitutionParams{
		ID:                    in.ID,
		OrganisationName:      in.OrganisationName,
		Status:                string(in.Status),
		LegalEntityName:       toText(in.LegalEntityName),
		CountryOfRegistration: toText(in.CountryOfRegistration),
		CompanyRegister:       toText(in.CompanyRegister),
		RegistrationNumber:    toText(in.RegistrationNumber),
		RegistrationID:        toText(in.RegistrationID),
		RegisteredName:        toText(in.RegisteredName),
		AddressLine1:          toText(in.AddressLine1),
		AddressLine2:          toText(in.AddressLine2),
		City:                  toText(in.City),
		Postcode:              toText(in.Postcode),
		Country:               toText(in.Country),
		ParentOrgReference:    toText(in.ParentOrgReference),
		RedirectUris:          toJSONArray(in.RedirectURIs),
		Roles:                 toJSONArray(in.Roles),
		JwksUri:               toText(in.JwksURI),
		Ispb:                  toText(in.Ispb),
	})
	if err != nil {
		return domain.Institution{}, err
	}
	return institutionFromRow(row), nil
}

func (s *Store) DeleteInstitution(ctx context.Context, id int64) error {
	return s.queries.DeleteInstitution(ctx, id)
}
