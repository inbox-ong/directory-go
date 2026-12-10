package httpapi

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/inbox-ong/directory-go/internal/domain"
	"github.com/inbox-ong/directory-go/internal/i18n"
)

// webauthnCeremonyTTL é bem mais curto que os tokens de e-mail — uma
// cerimônia WebAuthn é completada em segundos (o tempo de tocar um
// sensor), não em minutos esperando um e-mail chegar.
const webauthnCeremonyTTL = 5 * time.Minute

// webauthnAccount adapta um domain.User ou domain.Superadmin (nunca os
// dois) pra interface webauthn.User da biblioteca. O kind entra no
// WebAuthnID pra um id de usuário e um de superadmin nunca colidirem.
type webauthnAccount struct {
	kind        string // "user" ou "superadmin"
	id          int64
	email       string
	credentials []domain.WebauthnCredential
}

func (a *webauthnAccount) WebAuthnID() []byte {
	return []byte(a.kind + ":" + strconv.FormatInt(a.id, 10))
}
func (a *webauthnAccount) WebAuthnName() string        { return a.email }
func (a *webauthnAccount) WebAuthnDisplayName() string { return a.email }
func (a *webauthnAccount) WebAuthnCredentials() []webauthn.Credential {
	out := make([]webauthn.Credential, 0, len(a.credentials))
	for _, c := range a.credentials {
		var cred webauthn.Credential
		if err := json.Unmarshal(c.Data, &cred); err == nil {
			out = append(out, cred)
		}
	}
	return out
}

// currentWebauthnAccount resolve quem está logado nesta sessão (mesma
// checagem de handleGetMyProfile) e carrega seus passkeys já
// cadastrados — usado tanto pra cadastrar um novo (exclui os que já
// existem) quanto pra listar/remover.
func (s *Server) currentWebauthnAccount(ctx context.Context, r *http.Request) (*webauthnAccount, bool) {
	if superadminID, ok := superadminIDFromContext(r); ok {
		email, _ := superadminEmailFromContext(r)
		creds, err := s.store.ListWebauthnCredentialsBySuperadminID(ctx, superadminID)
		if err != nil {
			return nil, false
		}
		return &webauthnAccount{kind: "superadmin", id: superadminID, email: email, credentials: creds}, true
	}
	if userID, ok := userIDFromContext(r); ok {
		email, _ := userEmailFromContext(r)
		creds, err := s.store.ListWebauthnCredentialsByUserID(ctx, userID)
		if err != nil {
			return nil, false
		}
		return &webauthnAccount{kind: "user", id: userID, email: email, credentials: creds}, true
	}
	return nil, false
}

// webauthnAccountByEmail tenta instituição, depois superadmin — mesma
// ordem do login unificado do console. ok=false quando o e-mail não
// pertence a ninguém (o chamador ainda assim segue em frente com uma
// conta vazia, pra não vazar a diferença — ver handleWebauthnLoginBegin).
func (s *Server) webauthnAccountByEmail(ctx context.Context, email string) (*webauthnAccount, bool) {
	if user, err := s.store.GetUserByEmail(ctx, email); err == nil {
		creds, _ := s.store.ListWebauthnCredentialsByUserID(ctx, user.ID)
		return &webauthnAccount{kind: "user", id: user.ID, email: user.Email, credentials: creds}, true
	}
	if admin, err := s.store.GetSuperadminByEmail(ctx, email); err == nil {
		creds, _ := s.store.ListWebauthnCredentialsBySuperadminID(ctx, admin.ID)
		return &webauthnAccount{kind: "superadmin", id: admin.ID, email: admin.Email, credentials: creds}, true
	}
	return nil, false
}

func (a *webauthnAccount) userID() *int64 {
	if a.kind == "user" {
		return &a.id
	}
	return nil
}

func (a *webauthnAccount) superadminID() *int64 {
	if a.kind == "superadmin" {
		return &a.id
	}
	return nil
}

// storeWebauthnCeremony grava o estado efêmero (SessionData da
// biblioteca) entre begin e finish, devolvendo o token de uso único
// que o console/navegador precisa ecoar de volta no finish.
func (s *Server) storeWebauthnCeremony(ctx context.Context, purpose domain.WebauthnCeremonyPurpose, account *webauthnAccount, email *string, session *webauthn.SessionData) (string, error) {
	token, hash, err := generateCredential()
	if err != nil {
		return "", err
	}
	raw, err := json.Marshal(session)
	if err != nil {
		return "", err
	}
	var userID, superadminID *int64
	if account != nil {
		userID, superadminID = account.userID(), account.superadminID()
	}
	if _, err := s.store.CreateWebauthnCeremony(ctx, domain.WebauthnCeremony{
		TokenHash:    hash,
		Purpose:      purpose,
		UserID:       userID,
		SuperadminID: superadminID,
		Email:        email,
		SessionData:  raw,
		ExpiresAt:    time.Now().Add(webauthnCeremonyTTL),
	}); err != nil {
		return "", err
	}
	return token, nil
}

var errInvalidCeremony = errors.New("cerimônia inválida ou expirada")

// consumeWebauthnCeremony resolve, valida e marca como usado o token
// de cerimônia — mesmo padrão show-once de consumeEmailToken.
func (s *Server) consumeWebauthnCeremony(ctx context.Context, tokenPlaintext string, purpose domain.WebauthnCeremonyPurpose) (domain.WebauthnCeremony, error) {
	c, err := s.store.GetWebauthnCeremonyByTokenHash(ctx, hashCredential(tokenPlaintext))
	if err != nil {
		return domain.WebauthnCeremony{}, errInvalidCeremony
	}
	if c.Purpose != purpose || !c.IsValid() {
		return domain.WebauthnCeremony{}, errInvalidCeremony
	}
	if err := s.store.MarkWebauthnCeremonyUsed(ctx, c.ID); err != nil {
		return domain.WebauthnCeremony{}, err
	}
	return c, nil
}

func encodeCredentialID(id []byte) string {
	return base64.RawURLEncoding.EncodeToString(id)
}

// ---- Cadastro (autenticado — só quem já está logado registra um
// passkey na própria conta) ----

// POST /admin/webauthn/register/begin
func (s *Server) handleWebauthnRegisterBegin(w http.ResponseWriter, r *http.Request) {
	if s.webauthn == nil {
		writeError(w, r, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", i18n.MsgWebauthnNotConfigured)
		return
	}
	account, ok := s.currentWebauthnAccount(r.Context(), r)
	if !ok {
		writeError(w, r, http.StatusBadRequest, "INVALID_PARAMETER", i18n.MsgNoProfileForCredential)
		return
	}

	creation, session, err := s.webauthn.BeginRegistration(account)
	if err != nil {
		s.log.Error("iniciando cadastro de passkey", "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailWebauthnBegin)
		return
	}

	token, err := s.storeWebauthnCeremony(r.Context(), domain.WebauthnCeremonyRegistration, account, nil, session)
	if err != nil {
		s.log.Error("gravando cerimônia de cadastro de passkey", "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailWebauthnBegin)
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ceremonyToken": token,
		"publicKey":     creation.Response,
	})
}

// POST /admin/webauthn/register/finish?ceremonyToken=...&name=...
//
// O corpo desta request é o JSON CRU produzido por
// PublicKeyCredential.toJSON() no navegador — a biblioteca lê
// request.Body diretamente (ParseCredentialCreationResponse), então o
// console precisa repassar os bytes sem decodificar/recodificar (ver
// DirectoryClient::postRaw no web-directory). Por isso ceremonyToken e
// name vêm via query, não dentro do corpo.
func (s *Server) handleWebauthnRegisterFinish(w http.ResponseWriter, r *http.Request) {
	if s.webauthn == nil {
		writeError(w, r, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", i18n.MsgWebauthnNotConfigured)
		return
	}
	account, ok := s.currentWebauthnAccount(r.Context(), r)
	if !ok {
		writeError(w, r, http.StatusBadRequest, "INVALID_PARAMETER", i18n.MsgNoProfileForCredential)
		return
	}

	ceremony, err := s.consumeWebauthnCeremony(r.Context(), r.URL.Query().Get("ceremonyToken"), domain.WebauthnCeremonyRegistration)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "INVALID_PARAMETER", i18n.MsgWebauthnCeremonyInvalid)
		return
	}
	if !ceremonyBelongsTo(ceremony, account) {
		writeError(w, r, http.StatusForbidden, "FORBIDDEN", i18n.MsgWebauthnCeremonyInvalid)
		return
	}

	var session webauthn.SessionData
	if err := json.Unmarshal(ceremony.SessionData, &session); err != nil {
		s.log.Error("lendo sessão da cerimônia de cadastro", "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailWebauthnFinish)
		return
	}

	cred, err := s.webauthn.FinishRegistration(account, session, r)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "INVALID_PARAMETER", i18n.MsgFailWebauthnFinish)
		return
	}

	data, err := json.Marshal(cred)
	if err != nil {
		s.log.Error("serializando credencial de passkey", "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailWebauthnFinish)
		return
	}

	var name *string
	if n := r.URL.Query().Get("name"); n != "" {
		name = &n
	}

	saved, err := s.store.CreateWebauthnCredential(r.Context(), domain.WebauthnCredential{
		UserID:       account.userID(),
		SuperadminID: account.superadminID(),
		CredentialID: encodeCredentialID(cred.ID),
		Data:         data,
		Name:         name,
	})
	if err != nil {
		s.log.Error("gravando credencial de passkey", "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailWebauthnFinish)
		return
	}

	s.audit(r.Context(), actorDescription(r), "webauthn_credential.registered", nil, map[string]any{"email": account.email})
	writeJSON(w, http.StatusCreated, toWebauthnCredentialDTO(saved))
}

func ceremonyBelongsTo(c domain.WebauthnCeremony, account *webauthnAccount) bool {
	if account.kind == "user" {
		return c.UserID != nil && *c.UserID == account.id
	}
	return c.SuperadminID != nil && *c.SuperadminID == account.id
}

type webauthnCredentialDTO struct {
	ID         int64   `json:"id"`
	Name       *string `json:"name"`
	CreatedAt  string  `json:"createdAt"`
	LastUsedAt *string `json:"lastUsedAt"`
}

func toWebauthnCredentialDTO(c domain.WebauthnCredential) webauthnCredentialDTO {
	var lastUsed *string
	if c.LastUsedAt != nil {
		lastUsed = timeOrNil(*c.LastUsedAt)
	}
	return webauthnCredentialDTO{
		ID:         c.ID,
		Name:       c.Name,
		CreatedAt:  c.CreatedAt.Format(time.RFC3339),
		LastUsedAt: lastUsed,
	}
}

// GET /admin/webauthn/credentials
func (s *Server) handleWebauthnListCredentials(w http.ResponseWriter, r *http.Request) {
	account, ok := s.currentWebauthnAccount(r.Context(), r)
	if !ok {
		writeError(w, r, http.StatusBadRequest, "INVALID_PARAMETER", i18n.MsgNoProfileForCredential)
		return
	}
	out := make([]webauthnCredentialDTO, 0, len(account.credentials))
	for _, c := range account.credentials {
		out = append(out, toWebauthnCredentialDTO(c))
	}
	writeJSON(w, http.StatusOK, out)
}

// DELETE /admin/webauthn/credentials/{credentialID}
func (s *Server) handleWebauthnDeleteCredential(w http.ResponseWriter, r *http.Request) {
	account, ok := s.currentWebauthnAccount(r.Context(), r)
	if !ok {
		writeError(w, r, http.StatusBadRequest, "INVALID_PARAMETER", i18n.MsgNoProfileForCredential)
		return
	}
	id, ok := parseInt64Param(w, r, "credentialID")
	if !ok {
		return
	}

	cred, err := s.store.GetWebauthnCredentialByID(r.Context(), id)
	if err != nil {
		if isNotFound(err) {
			writeError(w, r, http.StatusNotFound, "NOT_FOUND", i18n.MsgWebauthnCredentialNotFound)
			return
		}
		s.log.Error("buscando credencial de passkey", "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailDeleteWebauthnCredential)
		return
	}
	owns := (account.kind == "user" && cred.UserID != nil && *cred.UserID == account.id) ||
		(account.kind == "superadmin" && cred.SuperadminID != nil && *cred.SuperadminID == account.id)
	if !owns {
		writeError(w, r, http.StatusNotFound, "NOT_FOUND", i18n.MsgWebauthnCredentialNotFound)
		return
	}

	if err := s.store.DeleteWebauthnCredential(r.Context(), id); err != nil {
		s.log.Error("removendo credencial de passkey", "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailDeleteWebauthnCredential)
		return
	}

	s.audit(r.Context(), actorDescription(r), "webauthn_credential.deleted", nil, map[string]any{"email": account.email})
	w.WriteHeader(http.StatusNoContent)
}

// ---- Login (público) ----

type webauthnLoginBeginRequest struct {
	Email string `json:"email"`
}

// POST /webauthn/login/begin
//
// E-mail desconhecido não vira erro — segue com uma conta sem
// credenciais, que produz um allowCredentials vazio, indistinguível
// pro navegador de "existe mas não tem passkey cadastrado" (mesma
// defesa contra enumeração de /password-reset).
func (s *Server) handleWebauthnLoginBegin(w http.ResponseWriter, r *http.Request) {
	if s.webauthn == nil {
		writeError(w, r, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", i18n.MsgWebauthnNotConfigured)
		return
	}
	if !s.loginLimiter.Allow(r.Context(), clientIP(r)) {
		writeError(w, r, http.StatusTooManyRequests, "RATE_LIMITED", i18n.MsgTooManyLoginAttempts)
		return
	}

	var req webauthnLoginBeginRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.Email == "" {
		writeError(w, r, http.StatusBadRequest, "INVALID_PARAMETER", i18n.MsgEmailRequired)
		return
	}

	account, found := s.webauthnAccountByEmail(r.Context(), req.Email)
	if !found {
		account = &webauthnAccount{kind: "user", id: 0, email: req.Email}
	}

	// BeginLogin recusa (erro) uma conta sem nenhuma credencial — tanto
	// faz se é porque o e-mail não existe ou porque existe mas nunca
	// cadastrou um passkey; nos dois casos usamos o login "discoverable"
	// (sem lista de credenciais permitidas), que produz um desafio
	// genérico válido de qualquer forma — mesma defesa contra
	// enumeração de /password-reset, sem distinguir os dois casos.
	var (
		assertion *protocol.CredentialAssertion
		session   *webauthn.SessionData
		err       error
	)
	if len(account.credentials) == 0 {
		assertion, session, err = s.webauthn.BeginDiscoverableLogin()
	} else {
		assertion, session, err = s.webauthn.BeginLogin(account)
	}
	if err != nil {
		s.log.Error("iniciando login por passkey", "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailWebauthnBegin)
		return
	}

	var email *string
	var ceremonyAccount *webauthnAccount
	if found {
		ceremonyAccount = account
	} else {
		email = &req.Email
	}
	token, err := s.storeWebauthnCeremony(r.Context(), domain.WebauthnCeremonyLogin, ceremonyAccount, email, session)
	if err != nil {
		s.log.Error("gravando cerimônia de login por passkey", "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailWebauthnBegin)
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ceremonyToken": token,
		"publicKey":     assertion.Response,
	})
}

// POST /webauthn/login/finish?ceremonyToken=...
//
// Mesma observação de handleWebauthnRegisterFinish sobre o corpo cru.
func (s *Server) handleWebauthnLoginFinish(w http.ResponseWriter, r *http.Request) {
	if s.webauthn == nil {
		writeError(w, r, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", i18n.MsgWebauthnNotConfigured)
		return
	}

	ceremony, err := s.consumeWebauthnCeremony(r.Context(), r.URL.Query().Get("ceremonyToken"), domain.WebauthnCeremonyLogin)
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", i18n.MsgWebauthnCeremonyInvalid)
		return
	}
	if ceremony.UserID == nil && ceremony.SuperadminID == nil {
		// e-mail desconhecido no begin — não há credencial nenhuma pra
		// validar, mesma mensagem genérica de credenciais inválidas.
		writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", i18n.MsgInvalidCredentials)
		return
	}

	var account *webauthnAccount
	var instID *int64
	if ceremony.UserID != nil {
		user, err := s.store.GetUserByID(r.Context(), *ceremony.UserID)
		if err != nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", i18n.MsgInvalidCredentials)
			return
		}
		creds, _ := s.store.ListWebauthnCredentialsByUserID(r.Context(), user.ID)
		account = &webauthnAccount{kind: "user", id: user.ID, email: user.Email, credentials: creds}
		instID = &user.InstitutionID
	} else {
		admin, err := s.store.GetSuperadminByID(r.Context(), *ceremony.SuperadminID)
		if err != nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", i18n.MsgInvalidCredentials)
			return
		}
		creds, _ := s.store.ListWebauthnCredentialsBySuperadminID(r.Context(), admin.ID)
		account = &webauthnAccount{kind: "superadmin", id: admin.ID, email: admin.Email, credentials: creds}
	}

	var session webauthn.SessionData
	if err := json.Unmarshal(ceremony.SessionData, &session); err != nil {
		s.log.Error("lendo sessão da cerimônia de login por passkey", "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailWebauthnFinish)
		return
	}

	cred, err := s.webauthn.FinishLogin(account, session, r)
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", i18n.MsgInvalidCredentials)
		return
	}

	// Atualiza o sign count/estado do Credential (a biblioteca detecta
	// clonagem de autenticador comparando sign counts — precisa
	// persistir o valor novo a cada login bem-sucedido).
	if stored, err := s.store.GetWebauthnCredentialByCredentialID(r.Context(), encodeCredentialID(cred.ID)); err == nil {
		if data, err := json.Marshal(cred); err == nil {
			if err := s.store.UpdateWebauthnCredentialUsage(r.Context(), stored.ID, data); err != nil {
				s.log.Error("atualizando uso da credencial de passkey", "error", err)
			}
		}
	}

	var token string
	if account.kind == "superadmin" {
		token, err = s.createSuperadminSession(r.Context(), account.id)
	} else {
		token, err = s.createSession(r.Context(), account.id, nil)
	}
	if err != nil {
		s.log.Error("criando sessão após login por passkey", "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailCreateSession)
		return
	}

	actor := "user:" + account.email
	kind := "institution"
	if account.kind == "superadmin" {
		actor = "superadmin:" + account.email
		kind = "superadmin"
	}
	s.audit(r.Context(), actor, "login", instID, map[string]any{"email": account.email, "method": "passkey"})
	// Kind extra em relação a loginResponse (POST /login) — ali quem
	// chama já sabe o tipo de conta (institution ou superadmin, tentou
	// o endpoint certo); aqui o console não sabe de antemão qual dos
	// dois a cerimônia resolveu, então a API já diz.
	writeJSON(w, http.StatusOK, struct {
		SessionToken string `json:"sessionToken"`
		Kind         string `json:"kind"`
	}{SessionToken: token, Kind: kind})
}
