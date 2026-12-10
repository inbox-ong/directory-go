package storage

import (
	"context"

	"github.com/inbox-ong/directory-go/internal/domain"
	"github.com/inbox-ong/directory-go/internal/storage/postgres"
)

func notificationContactFromRow(row postgres.InstitutionNotificationContact) domain.NotificationContact {
	return domain.NotificationContact{
		ID:            row.ID,
		InstitutionID: row.InstitutionID,
		Name:          row.Name,
		Email:         row.Email,
		CreatedAt:     fromTimestamptz(row.CreatedAt),
	}
}

func (s *Store) CreateNotificationContact(ctx context.Context, institutionID int64, name, email string) (domain.NotificationContact, error) {
	row, err := s.queries.CreateNotificationContact(ctx, postgres.CreateNotificationContactParams{
		InstitutionID: institutionID,
		Name:          name,
		Email:         email,
	})
	if err != nil {
		return domain.NotificationContact{}, err
	}
	return notificationContactFromRow(row), nil
}

func (s *Store) GetNotificationContactByID(ctx context.Context, id int64) (domain.NotificationContact, error) {
	row, err := s.queries.GetNotificationContactByID(ctx, id)
	if err != nil {
		return domain.NotificationContact{}, err
	}
	return notificationContactFromRow(row), nil
}

func (s *Store) ListNotificationContactsByInstitution(ctx context.Context, institutionID int64) ([]domain.NotificationContact, error) {
	rows, err := s.queries.ListNotificationContactsByInstitution(ctx, institutionID)
	if err != nil {
		return nil, err
	}
	out := make([]domain.NotificationContact, len(rows))
	for i, r := range rows {
		out[i] = notificationContactFromRow(r)
	}
	return out, nil
}

func (s *Store) DeleteNotificationContact(ctx context.Context, id int64) error {
	return s.queries.DeleteNotificationContact(ctx, id)
}
