package storage

import (
	"context"

	"github.com/inbox-ong/directory-go/internal/domain"
	"github.com/inbox-ong/directory-go/internal/storage/postgres"
)

// ---- User ----

func userFromRow(row postgres.User) domain.User {
	return domain.User{
		ID:              row.ID,
		InstitutionID:   row.InstitutionID,
		Email:           row.Email,
		PasswordHash:    row.PasswordHash,
		Role:            domain.UserRole(row.Role),
		EmailVerifiedAt: fromTimestamptzPtr(row.EmailVerifiedAt),
		CreatedAt:       fromTimestamptz(row.CreatedAt),
		UpdatedAt:       fromTimestamptz(row.UpdatedAt),
	}
}

func (s *Store) CreateUser(ctx context.Context, in domain.User) (domain.User, error) {
	row, err := s.queries.CreateUser(ctx, postgres.CreateUserParams{
		InstitutionID: in.InstitutionID,
		Email:         in.Email,
		PasswordHash:  in.PasswordHash,
		Role:          string(in.Role),
	})
	if err != nil {
		return domain.User{}, err
	}
	return userFromRow(row), nil
}

func (s *Store) GetUserByID(ctx context.Context, id int64) (domain.User, error) {
	row, err := s.queries.GetUserByID(ctx, id)
	if err != nil {
		return domain.User{}, err
	}
	return userFromRow(row), nil
}

func (s *Store) GetUserByEmail(ctx context.Context, email string) (domain.User, error) {
	row, err := s.queries.GetUserByEmail(ctx, email)
	if err != nil {
		return domain.User{}, err
	}
	return userFromRow(row), nil
}

func (s *Store) ListUsersByInstitution(ctx context.Context, institutionID int64) ([]domain.User, error) {
	rows, err := s.queries.ListUsersByInstitution(ctx, institutionID)
	if err != nil {
		return nil, err
	}
	out := make([]domain.User, len(rows))
	for i, r := range rows {
		out[i] = userFromRow(r)
	}
	return out, nil
}

// CountAdminsByInstitution usado antes de remover um usuário — evita
// deixar uma instituição sem nenhum admin capaz de administrá-la.
func (s *Store) CountAdminsByInstitution(ctx context.Context, institutionID int64) (int64, error) {
	return s.queries.CountAdminsByInstitution(ctx, institutionID)
}

func (s *Store) DeleteUser(ctx context.Context, id int64) error {
	return s.queries.DeleteUser(ctx, id)
}

// MarkUserEmailVerified marca o e-mail do usuário como verificado — só
// chamado depois de confirmar um EmailToken válido de propósito
// verify_email (ver internal/httpapi/auth.go, handleVerifyEmail).
func (s *Store) MarkUserEmailVerified(ctx context.Context, userID int64) (domain.User, error) {
	row, err := s.queries.MarkUserEmailVerified(ctx, userID)
	if err != nil {
		return domain.User{}, err
	}
	return userFromRow(row), nil
}

// SetUserPasswordHash troca a senha — usado pela confirmação de
// "esqueci minha senha" depois de validar um EmailToken de propósito
// password_reset.
func (s *Store) SetUserPasswordHash(ctx context.Context, userID int64, passwordHash string) (domain.User, error) {
	row, err := s.queries.SetUserPasswordHash(ctx, postgres.SetUserPasswordHashParams{
		ID:           userID,
		PasswordHash: passwordHash,
	})
	if err != nil {
		return domain.User{}, err
	}
	return userFromRow(row), nil
}

// ---- UserSession ----

func sessionFromRow(row postgres.UserSession) domain.UserSession {
	return domain.UserSession{
		ID:                        row.ID,
		UserID:                    row.UserID,
		TokenHash:                 row.TokenHash,
		CreatedAt:                 fromTimestamptz(row.CreatedAt),
		ExpiresAt:                 fromTimestamptz(row.ExpiresAt),
		BoundCertThumbprintSHA256: fromText(row.BoundCertThumbprintSha256),
	}
}

func (s *Store) CreateUserSession(ctx context.Context, in domain.UserSession) (domain.UserSession, error) {
	row, err := s.queries.CreateUserSession(ctx, postgres.CreateUserSessionParams{
		UserID:                    in.UserID,
		TokenHash:                 in.TokenHash,
		ExpiresAt:                 toTimestamptz(in.ExpiresAt),
		BoundCertThumbprintSha256: toText(in.BoundCertThumbprintSHA256),
	})
	if err != nil {
		return domain.UserSession{}, err
	}
	return sessionFromRow(row), nil
}

// GetUserByValidSessionTokenHash resolve o usuário dono de uma sessão
// ainda válida (não expirada) num único round-trip — usado a cada
// request autenticada por sessão (ver requireInstitutionOrAdminToken em
// internal/httpapi/middleware.go). O segundo retorno é o thumbprint do
// certificado mTLS vinculado à sessão (nil se nunca vinculada).
func (s *Store) GetUserByValidSessionTokenHash(ctx context.Context, tokenHash string) (domain.User, *string, error) {
	row, err := s.queries.GetUserByValidSessionTokenHash(ctx, tokenHash)
	if err != nil {
		return domain.User{}, nil, err
	}
	user := userFromRow(postgres.User{
		ID:              row.ID,
		InstitutionID:   row.InstitutionID,
		Email:           row.Email,
		PasswordHash:    row.PasswordHash,
		Role:            row.Role,
		EmailVerifiedAt: row.EmailVerifiedAt,
		CreatedAt:       row.CreatedAt,
		UpdatedAt:       row.UpdatedAt,
	})
	return user, fromText(row.SessionBoundCertThumbprintSha256), nil
}

func (s *Store) DeleteUserSessionByTokenHash(ctx context.Context, tokenHash string) error {
	return s.queries.DeleteUserSessionByTokenHash(ctx, tokenHash)
}

func (s *Store) DeleteUserSessionsByUserID(ctx context.Context, userID int64) error {
	return s.queries.DeleteUserSessionsByUserID(ctx, userID)
}
