package storage

import (
	"context"

	"github.com/inbox-ong/directory-go/internal/domain"
	"github.com/inbox-ong/directory-go/internal/storage/postgres"
)

// ---- Superadmin ----

func superadminFromRow(row postgres.Superadmin) domain.Superadmin {
	return domain.Superadmin{
		ID:           row.ID,
		Email:        row.Email,
		PasswordHash: row.PasswordHash,
		CreatedAt:    fromTimestamptz(row.CreatedAt),
		UpdatedAt:    fromTimestamptz(row.UpdatedAt),
	}
}

func (s *Store) CreateSuperadmin(ctx context.Context, email, passwordHash string) (domain.Superadmin, error) {
	row, err := s.queries.CreateSuperadmin(ctx, postgres.CreateSuperadminParams{
		Email:        email,
		PasswordHash: passwordHash,
	})
	if err != nil {
		return domain.Superadmin{}, err
	}
	return superadminFromRow(row), nil
}

func (s *Store) GetSuperadminByEmail(ctx context.Context, email string) (domain.Superadmin, error) {
	row, err := s.queries.GetSuperadminByEmail(ctx, email)
	if err != nil {
		return domain.Superadmin{}, err
	}
	return superadminFromRow(row), nil
}

func (s *Store) GetSuperadminByID(ctx context.Context, id int64) (domain.Superadmin, error) {
	row, err := s.queries.GetSuperadminByID(ctx, id)
	if err != nil {
		return domain.Superadmin{}, err
	}
	return superadminFromRow(row), nil
}

// SetSuperadminPasswordHash troca a senha — usado pela confirmação de
// "esqueci minha senha" e por POST /me/password, mesmo padrão de
// SetUserPasswordHash (ver repository_users.go).
func (s *Store) SetSuperadminPasswordHash(ctx context.Context, superadminID int64, passwordHash string) (domain.Superadmin, error) {
	row, err := s.queries.SetSuperadminPasswordHash(ctx, postgres.SetSuperadminPasswordHashParams{
		ID:           superadminID,
		PasswordHash: passwordHash,
	})
	if err != nil {
		return domain.Superadmin{}, err
	}
	return superadminFromRow(row), nil
}

// ---- SuperadminSession ----

func (s *Store) CreateSuperadminSession(ctx context.Context, in domain.SuperadminSession) (domain.SuperadminSession, error) {
	row, err := s.queries.CreateSuperadminSession(ctx, postgres.CreateSuperadminSessionParams{
		SuperadminID: in.SuperadminID,
		TokenHash:    in.TokenHash,
		ExpiresAt:    toTimestamptz(in.ExpiresAt),
	})
	if err != nil {
		return domain.SuperadminSession{}, err
	}
	return domain.SuperadminSession{
		ID:           row.ID,
		SuperadminID: row.SuperadminID,
		TokenHash:    row.TokenHash,
		CreatedAt:    fromTimestamptz(row.CreatedAt),
		ExpiresAt:    fromTimestamptz(row.ExpiresAt),
	}, nil
}

// GetSuperadminByValidSessionTokenHash resolve o superadmin dono de
// uma sessão ainda válida — usado pelo middleware de auth a cada
// request (ver requireInstitutionOrAdminToken).
func (s *Store) GetSuperadminByValidSessionTokenHash(ctx context.Context, tokenHash string) (domain.Superadmin, error) {
	row, err := s.queries.GetSuperadminByValidSessionTokenHash(ctx, tokenHash)
	if err != nil {
		return domain.Superadmin{}, err
	}
	return superadminFromRow(row), nil
}

func (s *Store) DeleteSuperadminSessionByTokenHash(ctx context.Context, tokenHash string) error {
	return s.queries.DeleteSuperadminSessionByTokenHash(ctx, tokenHash)
}

// DeleteSuperadminSessionsBySuperadminID invalida todas as sessões de
// um superadmin — usado depois de trocar a senha (reset ou
// autoatendimento via POST /me/password), mesma prática de
// DeleteUserSessionsByUserID.
func (s *Store) DeleteSuperadminSessionsBySuperadminID(ctx context.Context, superadminID int64) error {
	return s.queries.DeleteSuperadminSessionsBySuperadminID(ctx, superadminID)
}
