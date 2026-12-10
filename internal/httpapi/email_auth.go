package httpapi

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/inbox-ong/directory-go/internal/domain"
	"github.com/inbox-ong/directory-go/internal/i18n"
	"github.com/inbox-ong/directory-go/internal/mail"
)

// createAndSendEmailToken gera um token de uso único (mesmo padrão
// show-once/hash já usado em todo o resto do serviço), grava com o
// propósito e TTL certos, e manda por e-mail via s.mailer (que só loga
// o conteúdo se nenhum SMTP estiver configurado — ver internal/mail).
// O dono é um usuário de instituição OU um superadmin — exatamente um
// de userID/superadminID deve ser não-nil (ver migration 0016).
func (s *Server) createAndSendEmailToken(ctx context.Context, email string, userID, superadminID *int64, purpose domain.EmailTokenPurpose, subject, bodyTemplate string) error {
	token, hash, err := generateCredential()
	if err != nil {
		return fmt.Errorf("gerando token: %w", err)
	}

	if _, err := s.store.CreateEmailToken(ctx, domain.EmailToken{
		UserID:       userID,
		SuperadminID: superadminID,
		Purpose:      purpose,
		TokenHash:    hash,
		ExpiresAt:    time.Now().Add(time.Duration(s.emailTokenTTLHours) * time.Hour),
	}); err != nil {
		return fmt.Errorf("gravando token: %w", err)
	}

	body := fmt.Sprintf(bodyTemplate, token)
	if err := s.mailer.Send(ctx, mail.Message{
		To:      email,
		Subject: mail.SanitizeHeader(subject),
		Body:    body,
	}); err != nil {
		return fmt.Errorf("enviando e-mail: %w", err)
	}
	return nil
}

func (s *Server) sendVerificationEmail(ctx context.Context, user domain.User) error {
	link := fmt.Sprintf("%s/verify-email?token=%%s", s.baseURL)
	return s.createAndSendEmailToken(ctx, user.Email, &user.ID, nil, domain.EmailTokenVerifyEmail,
		"Confirme seu e-mail",
		"Confirme seu e-mail acessando: "+link+"\n\nSe você não se cadastrou, ignore esta mensagem.")
}

func (s *Server) sendPasswordResetEmailForUser(ctx context.Context, user domain.User) error {
	link := fmt.Sprintf("%s/password-reset/confirm (token=%%s)", s.baseURL)
	return s.createAndSendEmailToken(ctx, user.Email, &user.ID, nil, domain.EmailTokenPasswordReset,
		"Redefinição de senha",
		"Recebemos um pedido pra redefinir sua senha. Envie um POST pra "+link+" junto com a nova senha.\n\nSe você não pediu isso, ignore esta mensagem — sua senha continua a mesma.")
}

func (s *Server) sendPasswordResetEmailForSuperadmin(ctx context.Context, admin domain.Superadmin) error {
	link := fmt.Sprintf("%s/password-reset/confirm (token=%%s)", s.baseURL)
	return s.createAndSendEmailToken(ctx, admin.Email, nil, &admin.ID, domain.EmailTokenPasswordReset,
		"Redefinição de senha",
		"Recebemos um pedido pra redefinir sua senha. Envie um POST pra "+link+" junto com a nova senha.\n\nSe você não pediu isso, ignore esta mensagem — sua senha continua a mesma.")
}

// consumeEmailToken resolve e valida um token (existe, não expirou,
// ainda não foi usado, e é do propósito esperado) e marca como usado —
// tudo numa função só porque token de uso único não pode ser
// consultado sem já ser "gasto" (evita corrida de usar o mesmo token
// duas vezes em paralelo... na prática improvável aqui, mas o padrão
// correto é marcar used_at assim que validado, não só depois de agir).
// Devolve o registro cru — cabe a cada chamador resolver o dono certo
// (UserID ou SuperadminID, exatamente um deles não-nil).
func (s *Server) consumeEmailToken(ctx context.Context, tokenPlaintext string, purpose domain.EmailTokenPurpose) (domain.EmailToken, error) {
	tok, err := s.store.GetEmailTokenByHash(ctx, hashCredential(tokenPlaintext))
	if err != nil {
		return domain.EmailToken{}, errInvalidToken
	}
	if tok.Purpose != purpose || !tok.IsValid() {
		return domain.EmailToken{}, errInvalidToken
	}

	if err := s.store.MarkEmailTokenUsed(ctx, tok.ID); err != nil {
		return domain.EmailToken{}, err
	}

	return tok, nil
}

var errInvalidToken = fmt.Errorf("token inválido ou expirado")

// GET /verify-email?token=... — público, o token é a própria
// autenticação. Chamado a partir do link enviado por e-mail no
// auto-cadastro (ou em POST .../users, pro segundo admin em diante).
// Verificação de e-mail só existe pra usuário de instituição — um
// superadmin nunca se auto-cadastra, é criado por outro superadmin já
// autenticado (ou pelo CLI de bootstrap), então já é confiável.
func (s *Server) handleVerifyEmail(w http.ResponseWriter, r *http.Request) {
	token := r.URL.Query().Get("token")
	if token == "" {
		writeError(w, r, http.StatusBadRequest, "INVALID_PARAMETER", i18n.MsgTokenRequired)
		return
	}

	tok, err := s.consumeEmailToken(r.Context(), token, domain.EmailTokenVerifyEmail)
	if err != nil {
		if errors.Is(err, errInvalidToken) {
			writeError(w, r, http.StatusBadRequest, "INVALID_PARAMETER", i18n.MsgInvalidOrExpiredToken)
			return
		}
		s.log.Error("verificando e-mail", "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailVerifyEmail)
		return
	}
	if tok.UserID == nil {
		writeError(w, r, http.StatusBadRequest, "INVALID_PARAMETER", i18n.MsgInvalidOrExpiredToken)
		return
	}

	user, err := s.store.GetUserByID(r.Context(), *tok.UserID)
	if err != nil {
		s.log.Error("buscando usuário pra marcar e-mail verificado", "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailVerifyEmail)
		return
	}

	if _, err := s.store.MarkUserEmailVerified(r.Context(), user.ID); err != nil {
		s.log.Error("marcando e-mail como verificado", "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailVerifyEmail)
		return
	}

	s.audit(r.Context(), "user:"+user.Email, "email.verified", &user.InstitutionID, map[string]any{"email": user.Email})
	writeJSON(w, http.StatusOK, map[string]bool{"verified": true})
}

type passwordResetRequest struct {
	Email string `json:"email"`
}

// POST /password-reset — público, rate limitado por IP. Sempre devolve
// 202 (mesma resposta exista ou não o e-mail) pra não virar uma forma de
// descobrir quais e-mails estão cadastrados. Tenta usuário de
// instituição primeiro, depois superadmin — mesma ordem de tentativa do
// login unificado do console (ver AuthController::login no
// web-directory).
func (s *Server) handleRequestPasswordReset(w http.ResponseWriter, r *http.Request) {
	if !s.passwordResetLimiter.Allow(r.Context(), clientIP(r)) {
		writeError(w, r, http.StatusTooManyRequests, "RATE_LIMITED", i18n.MsgTooManyPasswordResetTries)
		return
	}

	var req passwordResetRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.Email == "" {
		writeError(w, r, http.StatusBadRequest, "INVALID_PARAMETER", i18n.MsgEmailRequired)
		return
	}

	if user, err := s.store.GetUserByEmail(r.Context(), req.Email); err == nil {
		if sendErr := s.sendPasswordResetEmailForUser(r.Context(), user); sendErr != nil {
			s.log.Error("enviando e-mail de redefinição de senha (usuário)", "error", sendErr)
		}
	} else if !isNotFound(err) {
		s.log.Error("buscando usuário pra redefinição de senha", "error", err)
	} else if admin, err := s.store.GetSuperadminByEmail(r.Context(), req.Email); err == nil {
		if sendErr := s.sendPasswordResetEmailForSuperadmin(r.Context(), admin); sendErr != nil {
			s.log.Error("enviando e-mail de redefinição de senha (superadmin)", "error", sendErr)
		}
	} else if !isNotFound(err) {
		s.log.Error("buscando superadmin pra redefinição de senha", "error", err)
	}

	w.WriteHeader(http.StatusAccepted)
}

type passwordResetConfirmRequest struct {
	Token       string `json:"token"`
	NewPassword string `json:"newPassword"`
}

// POST /password-reset/confirm — público, o token é a própria
// autenticação. Troca a senha e invalida todas as sessões existentes do
// dono (prática padrão: quem redefine senha derruba qualquer sessão
// que possa estar comprometida) — funciona tanto pra usuário de
// instituição quanto pra superadmin, conforme o token consumido.
func (s *Server) handleConfirmPasswordReset(w http.ResponseWriter, r *http.Request) {
	var req passwordResetConfirmRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.Token == "" {
		writeError(w, r, http.StatusBadRequest, "INVALID_PARAMETER", i18n.MsgTokenRequired)
		return
	}
	if len(req.NewPassword) < minPasswordLength {
		writeError(w, r, http.StatusBadRequest, "INVALID_PARAMETER", i18n.MsgPasswordTooShort)
		return
	}

	tok, err := s.consumeEmailToken(r.Context(), req.Token, domain.EmailTokenPasswordReset)
	if err != nil {
		if errors.Is(err, errInvalidToken) {
			writeError(w, r, http.StatusBadRequest, "INVALID_PARAMETER", i18n.MsgInvalidOrExpiredToken)
			return
		}
		s.log.Error("consumindo token de redefinição de senha", "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailResetPassword)
		return
	}

	passwordHash, err := hashPassword(req.NewPassword)
	if err != nil {
		s.log.Error("gerando hash de senha", "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailHashPassword)
		return
	}

	if tok.SuperadminID != nil {
		admin, err := s.store.GetSuperadminByID(r.Context(), *tok.SuperadminID)
		if err != nil {
			s.log.Error("buscando superadmin pra redefinir senha", "error", err)
			writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailResetPassword)
			return
		}
		if _, err := s.store.SetSuperadminPasswordHash(r.Context(), admin.ID, passwordHash); err != nil {
			s.log.Error("gravando nova senha do superadmin", "error", err)
			writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailResetPassword)
			return
		}
		if err := s.store.DeleteSuperadminSessionsBySuperadminID(r.Context(), admin.ID); err != nil {
			s.log.Error("invalidando sessões do superadmin após redefinição de senha", "error", err)
		}
		s.audit(r.Context(), "superadmin:"+admin.Email, "password.reset", nil, map[string]any{"email": admin.Email})
		w.WriteHeader(http.StatusNoContent)
		return
	}

	user, err := s.store.GetUserByID(r.Context(), *tok.UserID)
	if err != nil {
		s.log.Error("buscando usuário pra redefinir senha", "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailResetPassword)
		return
	}

	if _, err := s.store.SetUserPasswordHash(r.Context(), user.ID, passwordHash); err != nil {
		s.log.Error("gravando nova senha", "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailResetPassword)
		return
	}

	if err := s.store.DeleteUserSessionsByUserID(r.Context(), user.ID); err != nil {
		s.log.Error("invalidando sessões antigas após redefinição de senha", "error", err)
	}

	s.audit(r.Context(), "user:"+user.Email, "password.reset", &user.InstitutionID, map[string]any{"email": user.Email})
	w.WriteHeader(http.StatusNoContent)
}
