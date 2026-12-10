package httpapi

import (
	"crypto/rand"
	"encoding/base64"
	"net/http"

	"github.com/google/uuid"

	"github.com/inbox-ong/directory-go/internal/domain"
	"github.com/inbox-ong/directory-go/internal/i18n"
)

type selfRegisterRequest struct {
	OrganisationName string   `json:"organisationName"`
	RedirectURIs     []string `json:"redirectUris"`
	Roles            []string `json:"roles"`
	AdminEmail       string   `json:"adminEmail"`
	AdminPassword    string   `json:"adminPassword"`
}

type selfRegisterResponse struct {
	OrganisationID string `json:"organisationId"`
	// SessionToken só aparece nesta resposta (auto-login logo após o
	// cadastro) — show-once, mesmo padrão já usado pra certificados e
	// software statements. Autentica chamadas seguintes como o usuário
	// admin recém-criado (ver requireInstitutionOrAdminToken).
	SessionToken string `json:"sessionToken"`
	Status       string `json:"status"`
}

// POST /register — auto-cadastro público, sem autenticação. Cria a
// instituição em status Pending (nunca aparece em /participants) junto
// com o primeiro usuário (role admin) e já devolve uma sessão (auto-
// login) — ativação de verdade (status -> Active) só acontece depois da
// validação funcional (POST .../activate, ver activate.go).
func (s *Server) handleSelfRegister(w http.ResponseWriter, r *http.Request) {
	if !s.registerLimiter.Allow(r.Context(), clientIP(r)) {
		writeError(w, r, http.StatusTooManyRequests, "RATE_LIMITED", i18n.MsgTooManyRegistrations)
		return
	}

	certThumbprint, ok := s.requireClientCertIfMandated(w, r)
	if !ok {
		return
	}

	var req selfRegisterRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.OrganisationName == "" {
		writeError(w, r, http.StatusBadRequest, "INVALID_PARAMETER", i18n.MsgOrganisationNameRequired)
		return
	}
	if req.AdminEmail == "" {
		writeError(w, r, http.StatusBadRequest, "INVALID_PARAMETER", i18n.MsgAdminEmailRequired)
		return
	}
	if req.AdminPassword == "" {
		writeError(w, r, http.StatusBadRequest, "INVALID_PARAMETER", i18n.MsgAdminPasswordRequired)
		return
	}
	if len(req.AdminPassword) < minPasswordLength {
		writeError(w, r, http.StatusBadRequest, "INVALID_PARAMETER", i18n.MsgPasswordTooShort)
		return
	}

	if _, err := s.store.GetUserByEmail(r.Context(), req.AdminEmail); err == nil {
		writeError(w, r, http.StatusConflict, "INVALID_PARAMETER", i18n.MsgEmailAlreadyRegistered)
		return
	} else if !isNotFound(err) {
		s.log.Error("verificando e-mail existente", "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailRegisterInstitution)
		return
	}

	passwordHash, err := hashPassword(req.AdminPassword)
	if err != nil {
		s.log.Error("gerando hash de senha", "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailHashPassword)
		return
	}

	// Nota: duas escritas separadas (Institution, depois User), sem
	// transação SQL explícita no pacote storage ainda — se a segunda
	// falhar, fica uma Institution órfã sem usuário. Aceitável pro
	// estágio atual (self-registro é recente, sem volume real em
	// produção); merece uma transação de verdade se isto crescer.
	created, err := s.store.CreateInstitution(r.Context(), domain.Institution{
		OrganisationID:   uuid.NewString(),
		OrganisationName: req.OrganisationName,
		Status:           domain.StatusPending,
		RedirectURIs:     req.RedirectURIs,
		Roles:            req.Roles,
	})
	if err != nil {
		s.log.Error("auto-cadastrando instituição", "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailRegisterInstitution)
		return
	}

	user, err := s.store.CreateUser(r.Context(), domain.User{
		InstitutionID: created.ID,
		Email:         req.AdminEmail,
		PasswordHash:  passwordHash,
		Role:          domain.RoleAdmin,
	})
	if err != nil {
		s.log.Error("criando usuário admin do auto-cadastro", "institution", created.OrganisationID, "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailRegisterInstitution)
		return
	}

	sessionToken, err := s.createSession(r.Context(), user.ID, certThumbprint)
	if err != nil {
		s.log.Error("criando sessão do auto-cadastro", "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailCreateSession)
		return
	}

	// E-mail não confirmado não bloqueia o login nem o uso geral — só
	// impede ativar de verdade (POST .../activate exige
	// requireVerifiedEmail). Falha de envio aqui não derruba o cadastro
	// (só fica registrada); o usuário sempre pode pedir de novo depois
	// se algum dia existir um endpoint de reenvio.
	if err := s.sendVerificationEmail(r.Context(), user); err != nil {
		s.log.Error("enviando e-mail de verificação do auto-cadastro", "institution", created.OrganisationID, "error", err)
	}

	registrationsTotal.Inc()
	s.audit(r.Context(), "user:"+user.Email, "institution.registered", &created.ID, map[string]any{
		"organisationId":   created.OrganisationID,
		"organisationName": created.OrganisationName,
	})

	writeJSON(w, http.StatusCreated, selfRegisterResponse{
		OrganisationID: created.OrganisationID,
		SessionToken:   sessionToken,
		Status:         string(created.Status),
	})
}

// generateCredential gera uma credencial aleatória (32 bytes) e devolve
// tanto o valor em texto (mostrado uma única vez ao chamador) quanto o
// hash SHA-256 em hex (o que de fato fica gravado — a credencial em si
// nunca é persistida). Usada pela emissão de credencial de serviço
// (ver auth.go, handleGenerateServiceCredential).
func generateCredential() (plaintext, hashHex string, err error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", "", err
	}
	plaintext = base64.RawURLEncoding.EncodeToString(raw)
	return plaintext, hashCredential(plaintext), nil
}
