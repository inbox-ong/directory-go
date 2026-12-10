package storage

import (
	"context"

	"github.com/inbox-ong/directory-go/internal/domain"
	"github.com/inbox-ong/directory-go/internal/storage/postgres"
)

// ---- OrganisationCertificate ----

func certFromRow(row postgres.OrganisationCertificate) domain.OrganisationCertificate {
	return domain.OrganisationCertificate{
		ID:            row.ID,
		InstitutionID: row.InstitutionID,
		SerialNumber:  row.SerialNumber,
		SubjectDN:     row.SubjectDn,
		PublicCert:    row.PublicCert,
		Status:        domain.CertificateStatus(row.Status),
		Origin:        domain.CertificateOrigin(row.Origin),
		Purpose:       domain.CertificatePurpose(row.Purpose),
		IssuedAt:      fromTimestamptz(row.IssuedAt),
		RevokedAt:     fromTimestamptzPtr(row.RevokedAt),
	}
}

func (s *Store) CreateOrganisationCertificate(ctx context.Context, institutionID int64, serialNumber, subjectDN, publicCert string, origin domain.CertificateOrigin, purpose domain.CertificatePurpose) (domain.OrganisationCertificate, error) {
	row, err := s.queries.CreateOrganisationCertificate(ctx, postgres.CreateOrganisationCertificateParams{
		InstitutionID: institutionID,
		SerialNumber:  serialNumber,
		SubjectDn:     subjectDN,
		PublicCert:    publicCert,
		Origin:        string(origin),
		Purpose:       string(purpose),
	})
	if err != nil {
		return domain.OrganisationCertificate{}, err
	}
	return certFromRow(row), nil
}

func (s *Store) GetOrganisationCertificateBySerial(ctx context.Context, serialNumber string) (domain.OrganisationCertificate, error) {
	row, err := s.queries.GetOrganisationCertificateBySerial(ctx, serialNumber)
	if err != nil {
		return domain.OrganisationCertificate{}, err
	}
	return certFromRow(row), nil
}

func (s *Store) ListOrganisationCertificatesByInstitution(ctx context.Context, institutionID int64) ([]domain.OrganisationCertificate, error) {
	rows, err := s.queries.ListOrganisationCertificatesByInstitution(ctx, institutionID)
	if err != nil {
		return nil, err
	}
	out := make([]domain.OrganisationCertificate, len(rows))
	for i, r := range rows {
		out[i] = certFromRow(r)
	}
	return out, nil
}

func (s *Store) RevokeOrganisationCertificate(ctx context.Context, id, institutionID int64) (domain.OrganisationCertificate, error) {
	row, err := s.queries.RevokeOrganisationCertificate(ctx, postgres.RevokeOrganisationCertificateParams{
		ID:            id,
		InstitutionID: institutionID,
	})
	if err != nil {
		return domain.OrganisationCertificate{}, err
	}
	return certFromRow(row), nil
}

// ---- SoftwareStatement ----

func statementFromRow(row postgres.SoftwareStatement) domain.SoftwareStatement {
	return domain.SoftwareStatement{
		ID:            row.ID,
		InstitutionID: row.InstitutionID,
		Jti:           row.Jti,
		Statement:     row.Statement,
		RedirectURIs:  fromJSONArray(row.RedirectUris),
		Roles:         fromJSONArray(row.Roles),
		IssuedAt:      fromTimestamptz(row.IssuedAt),
		ExpiresAt:     fromTimestamptz(row.ExpiresAt),
	}
}

func (s *Store) CreateSoftwareStatement(ctx context.Context, in domain.SoftwareStatement) (domain.SoftwareStatement, error) {
	row, err := s.queries.CreateSoftwareStatement(ctx, postgres.CreateSoftwareStatementParams{
		InstitutionID: in.InstitutionID,
		Jti:           in.Jti,
		Statement:     in.Statement,
		RedirectUris:  toJSONArray(in.RedirectURIs),
		Roles:         toJSONArray(in.Roles),
		IssuedAt:      toTimestamptz(in.IssuedAt),
		ExpiresAt:     toTimestamptz(in.ExpiresAt),
	})
	if err != nil {
		return domain.SoftwareStatement{}, err
	}
	return statementFromRow(row), nil
}

func (s *Store) ListSoftwareStatementsByInstitution(ctx context.Context, institutionID int64) ([]domain.SoftwareStatement, error) {
	rows, err := s.queries.ListSoftwareStatementsByInstitution(ctx, institutionID)
	if err != nil {
		return nil, err
	}
	out := make([]domain.SoftwareStatement, len(rows))
	for i, r := range rows {
		out[i] = statementFromRow(r)
	}
	return out, nil
}

func (s *Store) GetSoftwareStatementByJti(ctx context.Context, jti string) (domain.SoftwareStatement, error) {
	row, err := s.queries.GetSoftwareStatementByJti(ctx, jti)
	if err != nil {
		return domain.SoftwareStatement{}, err
	}
	return statementFromRow(row), nil
}

func (s *Store) GetSoftwareStatementByID(ctx context.Context, id int64) (domain.SoftwareStatement, error) {
	row, err := s.queries.GetSoftwareStatementByID(ctx, id)
	if err != nil {
		return domain.SoftwareStatement{}, err
	}
	return statementFromRow(row), nil
}
