package storage

import (
	"context"

	"github.com/inbox-ong/directory-go/internal/domain"
	"github.com/inbox-ong/directory-go/internal/storage/postgres"
)

func domainClaimFromRow(row postgres.InstitutionDomainClaim) domain.DomainClaim {
	return domain.DomainClaim{
		ID:            row.ID,
		InstitutionID: row.InstitutionID,
		Domain:        row.Domain,
		Status:        domain.DomainClaimStatus(row.Status),
		CreatedAt:     fromTimestamptz(row.CreatedAt),
		RevokedAt:     fromTimestamptzPtr(row.RevokedAt),
	}
}

func (s *Store) CreateDomainClaim(ctx context.Context, institutionID int64, domainName string) (domain.DomainClaim, error) {
	row, err := s.queries.CreateDomainClaim(ctx, postgres.CreateDomainClaimParams{
		InstitutionID: institutionID,
		Domain:        domainName,
	})
	if err != nil {
		return domain.DomainClaim{}, err
	}
	return domainClaimFromRow(row), nil
}

func (s *Store) GetDomainClaimByID(ctx context.Context, id int64) (domain.DomainClaim, error) {
	row, err := s.queries.GetDomainClaimByID(ctx, id)
	if err != nil {
		return domain.DomainClaim{}, err
	}
	return domainClaimFromRow(row), nil
}

func (s *Store) ListDomainClaimsByInstitution(ctx context.Context, institutionID int64) ([]domain.DomainClaim, error) {
	rows, err := s.queries.ListDomainClaimsByInstitution(ctx, institutionID)
	if err != nil {
		return nil, err
	}
	out := make([]domain.DomainClaim, len(rows))
	for i, r := range rows {
		out[i] = domainClaimFromRow(r)
	}
	return out, nil
}

func (s *Store) ListActiveDomainClaimsByInstitution(ctx context.Context, institutionID int64) ([]domain.DomainClaim, error) {
	rows, err := s.queries.ListActiveDomainClaimsByInstitution(ctx, institutionID)
	if err != nil {
		return nil, err
	}
	out := make([]domain.DomainClaim, len(rows))
	for i, r := range rows {
		out[i] = domainClaimFromRow(r)
	}
	return out, nil
}

func (s *Store) RevokeDomainClaim(ctx context.Context, id int64) (domain.DomainClaim, error) {
	row, err := s.queries.RevokeDomainClaim(ctx, id)
	if err != nil {
		return domain.DomainClaim{}, err
	}
	return domainClaimFromRow(row), nil
}
