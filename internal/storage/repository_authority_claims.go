package storage

import (
	"context"

	"github.com/inbox-ong/directory-go/internal/domain"
	"github.com/inbox-ong/directory-go/internal/storage/postgres"
)

func authorityClaimFromRow(row postgres.InstitutionAuthorityClaim) domain.AuthorityClaim {
	return domain.AuthorityClaim{
		ID:                  row.ID,
		InstitutionID:       row.InstitutionID,
		DomainClaimID:       fromInt8(row.DomainClaimID),
		SoftwareStatementID: fromInt8(row.SoftwareStatementID),
		Function:            row.Function,
		Status:              domain.DomainClaimStatus(row.Status),
		CreatedAt:           fromTimestamptz(row.CreatedAt),
		RevokedAt:           fromTimestamptzPtr(row.RevokedAt),
	}
}

func (s *Store) CreateAuthorityClaim(ctx context.Context, institutionID int64, domainClaimID, softwareStatementID *int64, function string) (domain.AuthorityClaim, error) {
	row, err := s.queries.CreateAuthorityClaim(ctx, postgres.CreateAuthorityClaimParams{
		InstitutionID:       institutionID,
		DomainClaimID:       toInt8(domainClaimID),
		SoftwareStatementID: toInt8(softwareStatementID),
		Function:            function,
	})
	if err != nil {
		return domain.AuthorityClaim{}, err
	}
	return authorityClaimFromRow(row), nil
}

func (s *Store) GetAuthorityClaimByID(ctx context.Context, id int64) (domain.AuthorityClaim, error) {
	row, err := s.queries.GetAuthorityClaimByID(ctx, id)
	if err != nil {
		return domain.AuthorityClaim{}, err
	}
	return authorityClaimFromRow(row), nil
}

func (s *Store) ListAuthorityClaimsByInstitution(ctx context.Context, institutionID int64) ([]domain.AuthorityClaim, error) {
	rows, err := s.queries.ListAuthorityClaimsByInstitution(ctx, institutionID)
	if err != nil {
		return nil, err
	}
	out := make([]domain.AuthorityClaim, len(rows))
	for i, r := range rows {
		out[i] = authorityClaimFromRow(r)
	}
	return out, nil
}

func (s *Store) ListActiveAuthorityClaimsByInstitution(ctx context.Context, institutionID int64) ([]domain.AuthorityClaim, error) {
	rows, err := s.queries.ListActiveAuthorityClaimsByInstitution(ctx, institutionID)
	if err != nil {
		return nil, err
	}
	out := make([]domain.AuthorityClaim, len(rows))
	for i, r := range rows {
		out[i] = authorityClaimFromRow(r)
	}
	return out, nil
}

func (s *Store) RevokeAuthorityClaim(ctx context.Context, id int64) (domain.AuthorityClaim, error) {
	row, err := s.queries.RevokeAuthorityClaim(ctx, id)
	if err != nil {
		return domain.AuthorityClaim{}, err
	}
	return authorityClaimFromRow(row), nil
}
