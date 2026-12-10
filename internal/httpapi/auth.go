package httpapi

import (
	"context"
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"
	"golang.org/x/crypto/bcrypt"

	"github.com/inbox-ong/directory-go/internal/domain"
	"github.com/inbox-ong/directory-go/internal/i18n"
)

const minPasswordLength = 12

func hashPassword(password string) (string, error) {
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	return string(hash), err
}

func checkPassword(hash, password string) bool {
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil
}

// createSession gera um token de sessão (mesmo padrão show-once/hash das
// outras credenciais do serviço) válido por s.sessionTTLHours.
// boundCertThumbprint (nil se nenhum certificado foi apresentado no
// login) vincula a sessão a um certificado mTLS — ver
// internal/httpapi/mtls.go.
func (s *Server) createSession(ctx context.Context, userID int64, boundCertThumbprint *string) (string, error) {
	token, hash, err := generateCredential()
	if err != nil {
		return "", err
	}
	if _, err := s.store.CreateUserSession(ctx, domain.UserSession{
		UserID:                    userID,
		TokenHash:                 hash,
		ExpiresAt:                 time.Now().Add(time.Duration(s.sessionTTLHours) * time.Hour),
		BoundCertThumbprintSHA256: boundCertThumbprint,
	}); err != nil {
		return "", err
	}
	return token, nil
}

// ---- Login / logout ----

type loginRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

type loginResponse struct {
	SessionToken string `json:"sessionToken"`
}

// POST /login — público, rate limitado por IP (instância própria de
// ipRateLimiter, separada da de /register — ver server.go). Mesma
// mensagem de erro pra e-mail inexistente e senha errada, de propósito
// (não dá pra usar isto pra descobrir quais e-mails estão cadastrados).
func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if !s.loginLimiter.Allow(r.Context(), clientIP(r)) {
		writeError(w, r, http.StatusTooManyRequests, "RATE_LIMITED", i18n.MsgTooManyLoginAttempts)
		return
	}

	certThumbprint, ok := s.requireClientCertIfMandated(w, r)
	if !ok {
		return
	}

	var req loginRequest
	if !decodeJSON(w, r, &req) {
		return
	}

	user, err := s.store.GetUserByEmail(r.Context(), req.Email)
	if err != nil {
		if isNotFound(err) {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", i18n.MsgInvalidCredentials)
			return
		}
		s.log.Error("buscando usuário pro login", "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailAuthenticate)
		return
	}

	if !checkPassword(user.PasswordHash, req.Password) {
		writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", i18n.MsgInvalidCredentials)
		return
	}

	token, err := s.createSession(r.Context(), user.ID, certThumbprint)
	if err != nil {
		s.log.Error("criando sessão de login", "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailCreateSession)
		return
	}

	s.audit(r.Context(), "user:"+user.Email, "login", &user.InstitutionID, map[string]any{"email": user.Email})
	writeJSON(w, http.StatusOK, loginResponse{SessionToken: token})
}

// POST /logout — invalida só a sessão usada nesta própria request (não
// afeta outras sessões do mesmo usuário em outros dispositivos/scripts).
// Não faz sentido pra quem autenticou com o token de admin global ou com
// a credencial de serviço da instituição (não são sessões) — nesse caso
// é um no-op silencioso.
func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if tokenHash, ok := sessionTokenHashFromContext(r); ok {
		if err := s.store.DeleteUserSessionByTokenHash(r.Context(), tokenHash); err != nil {
			s.log.Error("encerrando sessão", "error", err)
			writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailAuthenticate)
			return
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

// ---- Usuários de uma instituição ----

type userRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
	Role     string `json:"role"`
}

type userDTO struct {
	ID    int64  `json:"id"`
	Email string `json:"email"`
	Role  string `json:"role"`
}

func toUserDTO(u domain.User) userDTO {
	return userDTO{ID: u.ID, Email: u.Email, Role: string(u.Role)}
}

// POST /admin/institutions/{institutionID}/users
func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	inst, ok := s.findInstitutionByID(w, r, "institutionID")
	if !ok {
		return
	}
	if !requireCanWrite(w, r) {
		return
	}

	var req userRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.Email == "" {
		writeError(w, r, http.StatusBadRequest, "INVALID_PARAMETER", i18n.MsgAdminEmailRequired)
		return
	}
	if len(req.Password) < minPasswordLength {
		writeError(w, r, http.StatusBadRequest, "INVALID_PARAMETER", i18n.MsgPasswordTooShort)
		return
	}
	role := domain.UserRole(req.Role)
	if role == "" {
		role = domain.RoleAdmin
	}
	switch role {
	case domain.RoleAdmin, domain.RoleViewer, domain.RoleTechnicalPrimary, domain.RoleTechnicalSecondary:
		// ok
	default:
		writeError(w, r, http.StatusBadRequest, "INVALID_PARAMETER", i18n.MsgInvalidRole)
		return
	}

	if _, err := s.store.GetUserByEmail(r.Context(), req.Email); err == nil {
		writeError(w, r, http.StatusConflict, "INVALID_PARAMETER", i18n.MsgEmailAlreadyRegistered)
		return
	} else if !isNotFound(err) {
		s.log.Error("verificando e-mail existente", "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailCreateUser)
		return
	}

	passwordHash, err := hashPassword(req.Password)
	if err != nil {
		s.log.Error("gerando hash de senha", "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailHashPassword)
		return
	}

	created, err := s.store.CreateUser(r.Context(), domain.User{
		InstitutionID: inst.ID,
		Email:         req.Email,
		PasswordHash:  passwordHash,
		Role:          role,
	})
	if err != nil {
		s.log.Error("criando usuário", "institution", inst.OrganisationID, "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailCreateUser)
		return
	}

	if err := s.sendVerificationEmail(r.Context(), created); err != nil {
		s.log.Error("enviando e-mail de verificação pro novo usuário", "institution", inst.OrganisationID, "error", err)
	}

	s.audit(r.Context(), actorDescription(r), "user.created", &inst.ID, map[string]any{
		"organisationId": inst.OrganisationID,
		"newUser":        created.Email,
		"role":           string(created.Role),
	})
	writeJSON(w, http.StatusCreated, toUserDTO(created))
}

// GET /admin/institutions/{institutionID}/users
func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	inst, ok := s.findInstitutionByID(w, r, "institutionID")
	if !ok {
		return
	}

	users, err := s.store.ListUsersByInstitution(r.Context(), inst.ID)
	if err != nil {
		s.log.Error("listando usuários", "institution", inst.OrganisationID, "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailListUsers)
		return
	}

	out := make([]userDTO, 0, len(users))
	for _, u := range users {
		out = append(out, toUserDTO(u))
	}
	writeJSON(w, http.StatusOK, out)
}

// DELETE /admin/institutions/{institutionID}/users/{userID}
func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	inst, ok := s.findInstitutionByID(w, r, "institutionID")
	if !ok {
		return
	}
	if !requireCanWrite(w, r) {
		return
	}

	userID, ok := parseInt64Param(w, r, "userID")
	if !ok {
		return
	}

	target, err := s.store.GetUserByID(r.Context(), userID)
	if err != nil {
		if isNotFound(err) {
			writeError(w, r, http.StatusNotFound, "NOT_FOUND", i18n.MsgUserNotFound)
			return
		}
		s.log.Error("buscando usuário", "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailDeleteUser)
		return
	}
	if target.InstitutionID != inst.ID {
		writeError(w, r, http.StatusNotFound, "NOT_FOUND", i18n.MsgUserNotFound)
		return
	}

	if target.Role != domain.RoleViewer {
		adminCount, err := s.store.CountAdminsByInstitution(r.Context(), inst.ID)
		if err != nil {
			s.log.Error("contando admins", "error", err)
			writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailDeleteUser)
			return
		}
		if adminCount <= 1 {
			writeError(w, r, http.StatusUnprocessableEntity, "INVALID_PARAMETER", i18n.MsgCannotRemoveLastAdmin)
			return
		}
	}

	if err := s.store.DeleteUser(r.Context(), target.ID); err != nil {
		s.log.Error("removendo usuário", "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailDeleteUser)
		return
	}

	s.audit(r.Context(), actorDescription(r), "user.deleted", &inst.ID, map[string]any{
		"organisationId": inst.OrganisationID,
		"removedUser":    target.Email,
	})
	w.WriteHeader(http.StatusNoContent)
}

// ---- Credencial de serviço (machine-to-machine) ----

type serviceCredentialResponse struct {
	// Credential só aparece nesta resposta — show-once. Substitui
	// qualquer credencial de serviço anterior desta instituição (rotação
	// simples: gerar uma nova invalida a antiga, só um hash cabe na
	// coluna admin_credential_hash).
	Credential string `json:"credential"`
}

// POST /admin/institutions/{institutionID}/service-credential
func (s *Server) handleGenerateServiceCredential(w http.ResponseWriter, r *http.Request) {
	inst, ok := s.findInstitutionByID(w, r, "institutionID")
	if !ok {
		return
	}
	if !requireCanWrite(w, r) {
		return
	}
	certThumbprint, ok := s.requireClientCertIfMandated(w, r)
	if !ok {
		return
	}

	credential, hash, err := generateCredential()
	if err != nil {
		s.log.Error("gerando credencial de serviço", "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailGenerateServiceCredential)
		return
	}

	if _, err := s.store.SetInstitutionCredentialHash(r.Context(), inst.ID, hash, certThumbprint); err != nil {
		s.log.Error("gravando credencial de serviço", "institution", inst.OrganisationID, "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailGenerateServiceCredential)
		return
	}

	s.audit(r.Context(), actorDescription(r), "service_credential.generated", &inst.ID, map[string]any{
		"organisationId": inst.OrganisationID,
	})
	writeJSON(w, http.StatusCreated, serviceCredentialResponse{Credential: credential})
}

func parseInt64Param(w http.ResponseWriter, r *http.Request, param string) (int64, bool) {
	raw := chi.URLParam(r, param)
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "INVALID_PARAMETER", i18n.MsgUserNotFound)
		return 0, false
	}
	return id, true
}
