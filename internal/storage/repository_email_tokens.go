package storage

import (
	"context"

	"github.com/inbox-ong/directory-go/internal/domain"
	"github.com/inbox-ong/directory-go/internal/storage/postgres"
)

func emailTokenFromRow(row postgres.EmailToken) domain.EmailToken {
	return domain.EmailToken{
		ID:           row.ID,
		UserID:       fromInt8(row.UserID),
		SuperadminID: fromInt8(row.SuperadminID),
		Purpose:      domain.EmailTokenPurpose(row.Purpose),
		TokenHash:    row.TokenHash,
		CreatedAt:    fromTimestamptz(row.CreatedAt),
		ExpiresAt:    fromTimestamptz(row.ExpiresAt),
		UsedAt:       fromTimestamptzPtr(row.UsedAt),
	}
}

// CreateEmailToken grava um token pra um usuário de instituição OU um
// superadmin — exatamente um de in.UserID/in.SuperadminID deve estar
// presente (garantido pelo CHECK da migration 0016, não validado aqui
// de novo).
func (s *Store) CreateEmailToken(ctx context.Context, in domain.EmailToken) (domain.EmailToken, error) {
	row, err := s.queries.CreateEmailToken(ctx, postgres.CreateEmailTokenParams{
		UserID:       toInt8(in.UserID),
		SuperadminID: toInt8(in.SuperadminID),
		Purpose:      string(in.Purpose),
		TokenHash:    in.TokenHash,
		ExpiresAt:    toTimestamptz(in.ExpiresAt),
	})
	if err != nil {
		return domain.EmailToken{}, err
	}
	return emailTokenFromRow(row), nil
}

func (s *Store) GetEmailTokenByHash(ctx context.Context, hash string) (domain.EmailToken, error) {
	row, err := s.queries.GetEmailTokenByHash(ctx, hash)
	if err != nil {
		return domain.EmailToken{}, err
	}
	return emailTokenFromRow(row), nil
}

func (s *Store) MarkEmailTokenUsed(ctx context.Context, id int64) error {
	return s.queries.MarkEmailTokenUsed(ctx, id)
}
