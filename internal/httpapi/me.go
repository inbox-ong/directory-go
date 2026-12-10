package httpapi

import (
	"net/http"

	"github.com/inbox-ong/directory-go/internal/i18n"
)

// meProfileResponse descreve quem está logado nesta sessão — usada
// pelo console pra montar uma tela de "meu perfil" igual pra
// instituição e pra superadmin, cada uma mostrando só o que faz
// sentido pro seu tipo (role só existe pra instituição).
type meProfileResponse struct {
	Kind  string  `json:"kind"` // "institution" ou "superadmin"
	Email string  `json:"email"`
	Role  *string `json:"role,omitempty"`
}

// GET /me — devolve a identidade de quem está autenticado nesta
// request, não a instituição em si (isso já existe em GET /admin/me).
// Só sessões de verdade (POST /login ou POST /superadmin/login) têm
// uma identidade pessoal pra mostrar — o token fixo de bootstrap e a
// credencial de serviço de uma instituição representam um sistema, não
// uma pessoa, então devolvem 400.
func (s *Server) handleGetMyProfile(w http.ResponseWriter, r *http.Request) {
	if email, ok := superadminEmailFromContext(r); ok {
		writeJSON(w, http.StatusOK, meProfileResponse{Kind: "superadmin", Email: email})
		return
	}
	if email, ok := userEmailFromContext(r); ok {
		role, _ := roleFromContext(r)
		roleStr := string(role)
		writeJSON(w, http.StatusOK, meProfileResponse{Kind: "institution", Email: email, Role: &roleStr})
		return
	}
	writeError(w, r, http.StatusBadRequest, "INVALID_PARAMETER", i18n.MsgNoProfileForCredential)
}

type changeMyPasswordRequest struct {
	CurrentPassword string `json:"currentPassword"`
	NewPassword     string `json:"newPassword"`
}

// POST /me/password — troca a própria senha, exigindo a atual (ao
// contrário de POST /password-reset/confirm, que só exige o token de
// e-mail porque a pessoa já provou não ter acesso à conta). Invalida
// todas as sessões do dono depois — mesma prática de
// handleConfirmPasswordReset — então o console faz logout local logo
// em seguida (a sessão atual também já não vale mais).
func (s *Server) handleChangeMyPassword(w http.ResponseWriter, r *http.Request) {
	var req changeMyPasswordRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.CurrentPassword == "" {
		writeError(w, r, http.StatusBadRequest, "INVALID_PARAMETER", i18n.MsgCurrentPasswordRequired)
		return
	}
	if len(req.NewPassword) < minPasswordLength {
		writeError(w, r, http.StatusBadRequest, "INVALID_PARAMETER", i18n.MsgPasswordTooShort)
		return
	}

	newHash, err := hashPassword(req.NewPassword)
	if err != nil {
		s.log.Error("gerando hash de nova senha", "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailHashPassword)
		return
	}

	if superadminID, ok := superadminIDFromContext(r); ok {
		admin, err := s.store.GetSuperadminByID(r.Context(), superadminID)
		if err != nil {
			s.log.Error("buscando superadmin pra trocar senha", "error", err)
			writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailChangePassword)
			return
		}
		if !checkPassword(admin.PasswordHash, req.CurrentPassword) {
			// 422, não 401: um Bearer inválido/expirado também é 401, e o
			// console trata qualquer 401 como "sessão expirada, desloga e
			// manda pro login" — errar a senha atual não pode disparar
			// isso, é um erro de validação do formulário, não de sessão.
			writeError(w, r, http.StatusUnprocessableEntity, "INVALID_PARAMETER", i18n.MsgInvalidCurrentPassword)
			return
		}
		if _, err := s.store.SetSuperadminPasswordHash(r.Context(), admin.ID, newHash); err != nil {
			s.log.Error("gravando nova senha do superadmin", "error", err)
			writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailChangePassword)
			return
		}
		if err := s.store.DeleteSuperadminSessionsBySuperadminID(r.Context(), admin.ID); err != nil {
			s.log.Error("invalidando sessões do superadmin após troca de senha", "error", err)
		}
		s.audit(r.Context(), "superadmin:"+admin.Email, "password.changed", nil, map[string]any{"email": admin.Email})
		w.WriteHeader(http.StatusNoContent)
		return
	}

	if userID, ok := userIDFromContext(r); ok {
		user, err := s.store.GetUserByID(r.Context(), userID)
		if err != nil {
			s.log.Error("buscando usuário pra trocar senha", "error", err)
			writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailChangePassword)
			return
		}
		if !checkPassword(user.PasswordHash, req.CurrentPassword) {
			writeError(w, r, http.StatusUnprocessableEntity, "INVALID_PARAMETER", i18n.MsgInvalidCurrentPassword)
			return
		}
		if _, err := s.store.SetUserPasswordHash(r.Context(), user.ID, newHash); err != nil {
			s.log.Error("gravando nova senha do usuário", "error", err)
			writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailChangePassword)
			return
		}
		if err := s.store.DeleteUserSessionsByUserID(r.Context(), user.ID); err != nil {
			s.log.Error("invalidando sessões do usuário após troca de senha", "error", err)
		}
		s.audit(r.Context(), "user:"+user.Email, "password.changed", &user.InstitutionID, map[string]any{"email": user.Email})
		w.WriteHeader(http.StatusNoContent)
		return
	}

	writeError(w, r, http.StatusBadRequest, "INVALID_PARAMETER", i18n.MsgNoProfileForCredential)
}
