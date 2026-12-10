package httpapi

import (
	"context"
	"net/http"
	"time"

	"github.com/inbox-ong/directory-go/internal/domain"
	"github.com/inbox-ong/directory-go/internal/i18n"
)

// createSuperadminSession gera um token de sessão (mesmo padrão
// show-once/hash de createSession, ver auth.go) válido por
// s.sessionTTLHours.
func (s *Server) createSuperadminSession(ctx context.Context, superadminID int64) (string, error) {
	token, hash, err := generateCredential()
	if err != nil {
		return "", err
	}
	if _, err := s.store.CreateSuperadminSession(ctx, domain.SuperadminSession{
		SuperadminID: superadminID,
		TokenHash:    hash,
		ExpiresAt:    time.Now().Add(time.Duration(s.sessionTTLHours) * time.Hour),
	}); err != nil {
		return "", err
	}
	return token, nil
}

// POST /superadmin/login — mesmo modelo de POST /login (institution),
// mas contra a tabela superadmins. Reaproveita o mesmo loginLimiter
// (rate limit por IP) e as mesmas mensagens genéricas de credenciais
// inválidas, já que o formato do erro é idêntico.
func (s *Server) handleSuperadminLogin(w http.ResponseWriter, r *http.Request) {
	if !s.loginLimiter.Allow(r.Context(), clientIP(r)) {
		writeError(w, r, http.StatusTooManyRequests, "RATE_LIMITED", i18n.MsgTooManyLoginAttempts)
		return
	}

	var req loginRequest
	if !decodeJSON(w, r, &req) {
		return
	}

	admin, err := s.store.GetSuperadminByEmail(r.Context(), req.Email)
	if err != nil {
		if isNotFound(err) {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", i18n.MsgInvalidCredentials)
			return
		}
		s.log.Error("buscando superadmin pro login", "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailAuthenticate)
		return
	}

	if !checkPassword(admin.PasswordHash, req.Password) {
		writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", i18n.MsgInvalidCredentials)
		return
	}

	token, err := s.createSuperadminSession(r.Context(), admin.ID)
	if err != nil {
		s.log.Error("criando sessão de superadmin", "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailCreateSession)
		return
	}

	s.audit(r.Context(), "superadmin:"+admin.Email, "superadmin.login", nil, map[string]any{"email": admin.Email})
	writeJSON(w, http.StatusOK, loginResponse{SessionToken: token})
}

// POST /superadmin/logout — não reaproveita POST /admin/logout: aquele
// deleta de user_sessions, que nunca acharia o hash de uma sessão de
// superadmin (furando o logout silenciosamente).
func (s *Server) handleSuperadminLogout(w http.ResponseWriter, r *http.Request) {
	if tokenHash, ok := sessionTokenHashFromContext(r); ok {
		if err := s.store.DeleteSuperadminSessionByTokenHash(r.Context(), tokenHash); err != nil {
			s.log.Error("encerrando sessão de superadmin", "error", err)
			writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailAuthenticate)
			return
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

type createSuperadminRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

// POST /admin/superadmins — cria mais superadmins depois do primeiro
// (esse só sai do CLI de bootstrap, ver cmd/directory). Protegido por
// isSuperAdmin: token fixo ou uma sessão de superadmin já existente.
func (s *Server) handleCreateSuperadmin(w http.ResponseWriter, r *http.Request) {
	if !isSuperAdmin(r) {
		writeError(w, r, http.StatusForbidden, "FORBIDDEN", i18n.MsgOnlyAdminCanCreateDirectly)
		return
	}

	var req createSuperadminRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.Email == "" {
		writeError(w, r, http.StatusBadRequest, "INVALID_PARAMETER", i18n.MsgEmailRequired)
		return
	}
	if len(req.Password) < minPasswordLength {
		writeError(w, r, http.StatusBadRequest, "INVALID_PARAMETER", i18n.MsgPasswordTooShort)
		return
	}

	if _, err := s.store.GetSuperadminByEmail(r.Context(), req.Email); err == nil {
		writeError(w, r, http.StatusConflict, "INVALID_PARAMETER", i18n.MsgEmailAlreadyRegistered)
		return
	}

	hash, err := hashPassword(req.Password)
	if err != nil {
		s.log.Error("gerando hash de senha do superadmin", "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailHashPassword)
		return
	}

	admin, err := s.store.CreateSuperadmin(r.Context(), req.Email, hash)
	if err != nil {
		s.log.Error("criando superadmin", "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailCreateSuperadmin)
		return
	}

	s.audit(r.Context(), actorDescription(r), "superadmin.created", nil, map[string]any{"newSuperadmin": admin.Email})
	writeJSON(w, http.StatusCreated, map[string]any{
		"id":    admin.ID,
		"email": admin.Email,
	})
}
