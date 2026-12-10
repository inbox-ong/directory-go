package storage

import (
	"context"

	"github.com/inbox-ong/directory-go/internal/domain"
	"github.com/inbox-ong/directory-go/internal/storage/postgres"
)

func conglomerateFromRow(row postgres.Conglomerate) domain.Conglomerate {
	return domain.Conglomerate{
		ID:             row.ID,
		ConglomerateID: row.ConglomerateID,
		Name:           row.Name,
		CreatedAt:      fromTimestamptz(row.CreatedAt),
		UpdatedAt:      fromTimestamptz(row.UpdatedAt),
	}
}

func (s *Store) CreateConglomerate(ctx context.Context, in domain.Conglomerate) (domain.Conglomerate, error) {
	row, err := s.queries.CreateConglomerate(ctx, postgres.CreateConglomerateParams{
		ConglomerateID: in.ConglomerateID,
		Name:           in.Name,
	})
	if err != nil {
		return domain.Conglomerate{}, err
	}
	return conglomerateFromRow(row), nil
}

func (s *Store) GetConglomerateByPublicID(ctx context.Context, publicID string) (domain.Conglomerate, error) {
	row, err := s.queries.GetConglomerateByPublicID(ctx, publicID)
	if err != nil {
		return domain.Conglomerate{}, err
	}
	return conglomerateFromRow(row), nil
}

func (s *Store) GetConglomerateByID(ctx context.Context, id int64) (domain.Conglomerate, error) {
	row, err := s.queries.GetConglomerateByID(ctx, id)
	if err != nil {
		return domain.Conglomerate{}, err
	}
	return conglomerateFromRow(row), nil
}

func (s *Store) ListConglomerates(ctx context.Context) ([]domain.Conglomerate, error) {
	rows, err := s.queries.ListConglomerates(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]domain.Conglomerate, len(rows))
	for i, r := range rows {
		out[i] = conglomerateFromRow(r)
	}
	return out, nil
}

func (s *Store) UpdateConglomerate(ctx context.Context, id int64, name string) (domain.Conglomerate, error) {
	row, err := s.queries.UpdateConglomerate(ctx, postgres.UpdateConglomerateParams{
		ID:   id,
		Name: name,
	})
	if err != nil {
		return domain.Conglomerate{}, err
	}
	return conglomerateFromRow(row), nil
}

func (s *Store) DeleteConglomerate(ctx context.Context, id int64) error {
	return s.queries.DeleteConglomerate(ctx, id)
}

// SetInstitutionConglomerate associa (ou remove, se conglomerateID for
// nil) uma instituição a um conglomerado.
func (s *Store) SetInstitutionConglomerate(ctx context.Context, institutionID int64, conglomerateID *int64) (domain.Institution, error) {
	row, err := s.queries.SetInstitutionConglomerate(ctx, postgres.SetInstitutionConglomerateParams{
		ID:             institutionID,
		ConglomerateID: toInt8(conglomerateID),
	})
	if err != nil {
		return domain.Institution{}, err
	}
	return institutionFromRow(row), nil
}

func (s *Store) ListInstitutionsByConglomerate(ctx context.Context, conglomerateID int64) ([]domain.Institution, error) {
	rows, err := s.queries.ListInstitutionsByConglomerate(ctx, toInt8(&conglomerateID))
	if err != nil {
		return nil, err
	}
	out := make([]domain.Institution, len(rows))
	for i, r := range rows {
		out[i] = institutionFromRow(r)
	}
	return out, nil
}
