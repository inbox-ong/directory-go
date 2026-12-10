package storage

import (
	"context"

	"github.com/inbox-ong/directory-go/internal/domain"
	"github.com/inbox-ong/directory-go/internal/storage/postgres"
)

func webauthnCredentialFromRow(row postgres.WebauthnCredential) domain.WebauthnCredential {
	return domain.WebauthnCredential{
		ID:           row.ID,
		UserID:       fromInt8(row.UserID),
		SuperadminID: fromInt8(row.SuperadminID),
		CredentialID: row.CredentialID,
		Data:         row.Data,
		Name:         fromText(row.Name),
		CreatedAt:    fromTimestamptz(row.CreatedAt),
		LastUsedAt:   fromTimestamptzPtr(row.LastUsedAt),
	}
}

func (s *Store) CreateWebauthnCredential(ctx context.Context, in domain.WebauthnCredential) (domain.WebauthnCredential, error) {
	row, err := s.queries.CreateWebauthnCredential(ctx, postgres.CreateWebauthnCredentialParams{
		UserID:       toInt8(in.UserID),
		SuperadminID: toInt8(in.SuperadminID),
		CredentialID: in.CredentialID,
		Data:         in.Data,
		Name:         toText(in.Name),
	})
	if err != nil {
		return domain.WebauthnCredential{}, err
	}
	return webauthnCredentialFromRow(row), nil
}

func (s *Store) GetWebauthnCredentialByCredentialID(ctx context.Context, credentialID string) (domain.WebauthnCredential, error) {
	row, err := s.queries.GetWebauthnCredentialByCredentialID(ctx, credentialID)
	if err != nil {
		return domain.WebauthnCredential{}, err
	}
	return webauthnCredentialFromRow(row), nil
}

func (s *Store) GetWebauthnCredentialByID(ctx context.Context, id int64) (domain.WebauthnCredential, error) {
	row, err := s.queries.GetWebauthnCredentialByID(ctx, id)
	if err != nil {
		return domain.WebauthnCredential{}, err
	}
	return webauthnCredentialFromRow(row), nil
}

func (s *Store) ListWebauthnCredentialsByUserID(ctx context.Context, userID int64) ([]domain.WebauthnCredential, error) {
	rows, err := s.queries.ListWebauthnCredentialsByUserID(ctx, toInt8(&userID))
	if err != nil {
		return nil, err
	}
	out := make([]domain.WebauthnCredential, len(rows))
	for i, r := range rows {
		out[i] = webauthnCredentialFromRow(r)
	}
	return out, nil
}

func (s *Store) ListWebauthnCredentialsBySuperadminID(ctx context.Context, superadminID int64) ([]domain.WebauthnCredential, error) {
	rows, err := s.queries.ListWebauthnCredentialsBySuperadminID(ctx, toInt8(&superadminID))
	if err != nil {
		return nil, err
	}
	out := make([]domain.WebauthnCredential, len(rows))
	for i, r := range rows {
		out[i] = webauthnCredentialFromRow(r)
	}
	return out, nil
}

// UpdateWebauthnCredentialUsage grava o novo estado do Credential
// (sign count/clone-warning atualizados pela biblioteca a cada login
// bem-sucedido) e marca o horário de uso.
func (s *Store) UpdateWebauthnCredentialUsage(ctx context.Context, id int64, data []byte) error {
	return s.queries.UpdateWebauthnCredentialUsage(ctx, postgres.UpdateWebauthnCredentialUsageParams{
		ID:   id,
		Data: data,
	})
}

func (s *Store) DeleteWebauthnCredential(ctx context.Context, id int64) error {
	return s.queries.DeleteWebauthnCredential(ctx, id)
}

func webauthnCeremonyFromRow(row postgres.WebauthnCeremony) domain.WebauthnCeremony {
	return domain.WebauthnCeremony{
		ID:           row.ID,
		TokenHash:    row.TokenHash,
		Purpose:      domain.WebauthnCeremonyPurpose(row.Purpose),
		UserID:       fromInt8(row.UserID),
		SuperadminID: fromInt8(row.SuperadminID),
		Email:        fromText(row.Email),
		SessionData:  row.SessionData,
		CreatedAt:    fromTimestamptz(row.CreatedAt),
		ExpiresAt:    fromTimestamptz(row.ExpiresAt),
		UsedAt:       fromTimestamptzPtr(row.UsedAt),
	}
}

func (s *Store) CreateWebauthnCeremony(ctx context.Context, in domain.WebauthnCeremony) (domain.WebauthnCeremony, error) {
	row, err := s.queries.CreateWebauthnCeremony(ctx, postgres.CreateWebauthnCeremonyParams{
		TokenHash:    in.TokenHash,
		Purpose:      string(in.Purpose),
		UserID:       toInt8(in.UserID),
		SuperadminID: toInt8(in.SuperadminID),
		Email:        toText(in.Email),
		SessionData:  in.SessionData,
		ExpiresAt:    toTimestamptz(in.ExpiresAt),
	})
	if err != nil {
		return domain.WebauthnCeremony{}, err
	}
	return webauthnCeremonyFromRow(row), nil
}

func (s *Store) GetWebauthnCeremonyByTokenHash(ctx context.Context, tokenHash string) (domain.WebauthnCeremony, error) {
	row, err := s.queries.GetWebauthnCeremonyByTokenHash(ctx, tokenHash)
	if err != nil {
		return domain.WebauthnCeremony{}, err
	}
	return webauthnCeremonyFromRow(row), nil
}

func (s *Store) MarkWebauthnCeremonyUsed(ctx context.Context, id int64) error {
	return s.queries.MarkWebauthnCeremonyUsed(ctx, id)
}
