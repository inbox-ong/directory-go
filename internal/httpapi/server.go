// Package httpapi expõe o Diretório via HTTP — rotas públicas (espelham o
// Directory of Participants real) e rotas administrativas autenticadas
// (Fase 1: token fixo via Bearer, sem sistema de usuário ainda).
package httpapi

import (
	"encoding/json"
	"log/slog"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/inbox-ong/directory-go/internal/i18n"
	"github.com/inbox-ong/directory-go/internal/jws"
	"github.com/inbox-ong/directory-go/internal/mail"
	"github.com/inbox-ong/directory-go/internal/openapi"
	"github.com/inbox-ong/directory-go/internal/pki"
	"github.com/inbox-ong/directory-go/internal/storage"
)

type Server struct {
	store      *storage.Store
	ca         *pki.CA
	signer     *jws.Signer
	adminToken string
	// baseURL identifica esta instância (usado como `iss` nos software
	// statements) — importante justamente pra quem clonar este serviço:
	// cada instância deve se identificar pela própria URL, não por uma
	// string fixa igual em todo mundo que rodar este código.
	baseURL string
	// allowPrivateValidationTargets permite que a validação funcional
	// (activate.go) faça requisições de saída pra endereços privados —
	// ver internal/config e ssrf.go.
	allowPrivateValidationTargets bool
	registerLimiter               RateLimiter
	loginLimiter                  RateLimiter
	passwordResetLimiter          RateLimiter
	// sessionTTLHours é a validade de um token de sessão (POST /login ou
	// o auto-login de POST /register) — ver internal/httpapi/auth.go.
	sessionTTLHours int
	// emailTokenTTLHours é a validade de um token de verificação de
	// e-mail ou de redefinição de senha (ver internal/httpapi/email_auth.go).
	emailTokenTTLHours int
	mailer             mail.Sender
	// requireMTLSBinding, quando ligada, exige certificado de cliente
	// mTLS em toda emissão nova de sessão/credencial — ver
	// internal/httpapi/mtls.go e DIRECTORY_REQUIRE_MTLS_BINDING.
	requireMTLSBinding bool
	// webauthn é nil quando DIRECTORY_WEBAUTHN_RP_ID não está configurada
	// — os handlers em webauthn.go devolvem 503 nesse caso, em vez de o
	// serviço recusar subir (capacidade real opcional, mesmo padrão de
	// SMTP/Redis/OTel).
	webauthn *webauthn.WebAuthn
	log      *slog.Logger
}

// ServerConfig agrupa tudo que NewServer precisa — struct nomeada em vez
// de uma lista de parâmetros posicionais que só cresce a cada rodada de
// feature nova (já foi assim três vezes nesta base de código).
type ServerConfig struct {
	Store      *storage.Store
	CA         *pki.CA
	Signer     *jws.Signer
	AdminToken string
	BaseURL    string

	AllowPrivateValidationTargets bool

	// RegisterLimiter/LoginLimiter/PasswordResetLimiter — construídos
	// via NewRateLimiter (ratelimit.go): em memória por padrão, Redis se
	// DIRECTORY_REDIS_URL estiver configurada (ver cmd/directory/main.go).
	RegisterLimiter      RateLimiter
	LoginLimiter         RateLimiter
	PasswordResetLimiter RateLimiter

	SessionTTLHours    int
	EmailTokenTTLHours int
	Mailer             mail.Sender

	// RequireMTLSBinding — ver DIRECTORY_REQUIRE_MTLS_BINDING em
	// internal/config e internal/httpapi/mtls.go.
	RequireMTLSBinding bool

	// Webauthn é nil se DIRECTORY_WEBAUTHN_RP_ID não estiver configurada
	// (ver cmd/directory/main.go, que constrói a instância).
	Webauthn *webauthn.WebAuthn

	Log *slog.Logger
}

func NewServer(cfg ServerConfig) *Server {
	return &Server{
		store:                         cfg.Store,
		ca:                            cfg.CA,
		signer:                        cfg.Signer,
		adminToken:                    cfg.AdminToken,
		baseURL:                       cfg.BaseURL,
		allowPrivateValidationTargets: cfg.AllowPrivateValidationTargets,
		registerLimiter:               cfg.RegisterLimiter,
		loginLimiter:                  cfg.LoginLimiter,
		passwordResetLimiter:          cfg.PasswordResetLimiter,
		sessionTTLHours:               cfg.SessionTTLHours,
		emailTokenTTLHours:            cfg.EmailTokenTTLHours,
		mailer:                        cfg.Mailer,
		requireMTLSBinding:            cfg.RequireMTLSBinding,
		webauthn:                      cfg.Webauthn,
		log:                           cfg.Log,
	}
}

func (s *Server) Router() http.Handler {
	r := chi.NewRouter()
	r.Use(middleware.RequestID)
	r.Use(middleware.RealIP)
	r.Use(s.logRequests)
	r.Use(metricsMiddleware)
	r.Use(middleware.Recoverer)

	r.Get("/", s.handleHealth)
	r.Handle("/metrics", handleMetrics())
	r.Get("/openapi.yaml", handleOpenAPISpec)
	r.Get("/ca-certificate", s.handleCACertificate)
	r.Get("/jwks.json", s.handleJWKS)
	r.Get("/participants", s.handleParticipants)
	// Auto-cadastro — público, sem auth (rate limitado por IP, ver
	// ratelimit.go). Cria a instituição em Pending; POST
	// .../activate (abaixo, escopado) é quem de fato ativa.
	r.Post("/register", s.handleSelfRegister)
	// Login — público, rate limitado por IP separadamente do registro.
	r.Post("/login", s.handleLogin)
	// Verificação de e-mail e "esqueci minha senha" — públicos, o token
	// de uso único é a própria autenticação.
	r.Get("/verify-email", s.handleVerifyEmail)
	r.Post("/password-reset", s.handleRequestPasswordReset)
	r.Post("/password-reset/confirm", s.handleConfirmPasswordReset)

	// Login de superadmin — namespace próprio, não reaproveita /login
	// (institution) nem /admin/logout (institution session), pra não
	// misturar os dois modelos de sessão.
	r.Post("/superadmin/login", s.handleSuperadminLogin)
	r.With(s.requireInstitutionOrAdminToken).Post("/superadmin/logout", s.handleSuperadminLogout)

	// Perfil de quem está autenticado nesta sessão — funciona tanto pra
	// instituição quanto pra superadmin (ver me.go), por isso mora no
	// topo, fora de /admin (que é só a instituição).
	r.With(s.requireInstitutionOrAdminToken).Get("/me", s.handleGetMyProfile)
	r.With(s.requireInstitutionOrAdminToken).Post("/me/password", s.handleChangeMyPassword)

	// Login por passkey — público, a cerimônia roda no navegador na
	// página do console (RP ID = domínio do console, ver
	// DIRECTORY_WEBAUTHN_RP_ID), não neste serviço. 503 se não
	// configurado (ver webauthn.go).
	r.Post("/webauthn/login/begin", s.handleWebauthnLoginBegin)
	r.Post("/webauthn/login/finish", s.handleWebauthnLoginFinish)

	// Cadastro/gestão de passkey na própria conta já logada.
	r.Route("/admin/webauthn", func(r chi.Router) {
		r.Use(s.requireInstitutionOrAdminToken)
		r.Post("/register/begin", s.handleWebauthnRegisterBegin)
		r.Post("/register/finish", s.handleWebauthnRegisterFinish)
		r.Get("/credentials", s.handleWebauthnListCredentials)
		r.Delete("/credentials/{credentialID}", s.handleWebauthnDeleteCredential)
	})

	r.Route("/organisations", func(r chi.Router) {
		r.Get("/", s.handleListOrganisations)
		r.Get("/{organisationID}", s.handleGetOrganisation)
		r.Get("/{organisationID}/authorisationservers", s.handleListAuthorisationServers)
		r.Get("/{organisationID}/certificates", s.handleListCertificates)
		r.Get("/{organisationID}/domain-claims", s.handleListDomainClaimsPublic)
		r.Get("/{organisationID}/authority-claims", s.handleListAuthorityClaimsPublic)
		r.Get("/{organisationID}/softwarestatements", s.handleListSoftwareStatements)
	})

	r.Route("/conglomerates", func(r chi.Router) {
		r.Get("/", s.handleListConglomeratesPublic)
		r.Get("/{conglomerateID}", s.handleGetConglomeratePublic)
	})

	r.Route("/admin", func(r chi.Router) {
		r.Use(s.requireInstitutionOrAdminToken)

		// Logout não depende de escopo de instituição — só apaga a
		// sessão usada nesta própria request.
		r.Post("/logout", s.handleLogout)
		r.Get("/me", s.handleGetMe)
		r.Get("/audit-log", s.handleListAuditLog)

		// Cria mais superadmins depois do primeiro (que só pode vir do
		// CLI de bootstrap — ver cmd/directory). Qualquer superadmin já
		// autenticado (token fixo ou sessão) pode criar outro.
		r.Post("/superadmins", s.handleCreateSuperadmin)

		r.Route("/institutions", func(r chi.Router) {
			r.Post("/", s.handleCreateInstitution)
			r.Get("/", s.handleAdminListInstitutions)
			r.Route("/{institutionID}", func(r chi.Router) {
				r.Get("/", s.handleAdminGetInstitution)
				r.Put("/", s.handleUpdateInstitution)
				r.Delete("/", s.handleDeleteInstitution)

				r.Post("/authorisation-servers", s.handleCreateAuthorisationServer)
				r.Post("/certificates", s.handleIssueCertificate)
				r.Post("/certificates/upload", s.handleUploadCertificate)
				r.Post("/certificates/{serialNumber}/revoke", s.handleRevokeCertificate)
				r.Post("/software-statements", s.handleIssueSoftwareStatement)
				r.Post("/activate", s.handleActivateInstitution)
				r.Post("/service-credential", s.handleGenerateServiceCredential)

				r.Post("/users", s.handleCreateUser)
				r.Get("/users", s.handleListUsers)
				r.Delete("/users/{userID}", s.handleDeleteUser)

				r.Post("/domain-claims", s.handleCreateDomainClaim)
				r.Get("/domain-claims", s.handleListDomainClaims)
				r.Post("/domain-claims/{claimID}/revoke", s.handleRevokeDomainClaim)

				r.Post("/authority-claims", s.handleCreateAuthorityClaim)
				r.Get("/authority-claims", s.handleListAuthorityClaims)
				r.Post("/authority-claims/{claimID}/revoke", s.handleRevokeAuthorityClaim)

				r.Post("/notification-contacts", s.handleCreateNotificationContact)
				r.Get("/notification-contacts", s.handleListNotificationContacts)
				r.Delete("/notification-contacts/{contactID}", s.handleDeleteNotificationContact)

				r.Post("/webhooks", s.handleCreateWebhook)
				r.Get("/webhooks", s.handleListWebhooks)
				r.Delete("/webhooks/{webhookID}", s.handleDeleteWebhook)
			})
		})

		r.Route("/authorisation-servers/{authServerID}", func(r chi.Router) {
			r.Put("/", s.handleUpdateAuthorisationServer)
			r.Delete("/", s.handleDeleteAuthorisationServer)
			r.Post("/api-resources", s.handleCreateApiResource)
		})

		r.Route("/api-resources/{apiResourceID}", func(r chi.Router) {
			r.Put("/", s.handleUpdateApiResource)
			r.Delete("/", s.handleDeleteApiResource)
			r.Post("/discovery-endpoints", s.handleCreateDiscoveryEndpoint)
		})

		r.Route("/discovery-endpoints/{endpointID}", func(r chi.Router) {
			r.Put("/", s.handleUpdateDiscoveryEndpoint)
			r.Delete("/", s.handleDeleteDiscoveryEndpoint)
		})

		r.Route("/conglomerates", func(r chi.Router) {
			r.Post("/", s.handleCreateConglomerate)
			r.Get("/", s.handleListConglomerates)
			r.Route("/{conglomerateID}", func(r chi.Router) {
				r.Get("/", s.handleAdminGetConglomerate)
				r.Put("/", s.handleUpdateConglomerate)
				r.Delete("/", s.handleDeleteConglomerate)
			})
		})
	})

	return r
}

func (s *Server) logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.log.Info("request", "method", r.Method, "path", r.URL.Path)
		next.ServeHTTP(w, r)
	})
}

// handleHealth serve tanto de liveness quanto de readiness — confere o
// Postgres de verdade (Store.Ping) em vez de responder 200 sem checar
// nada, que mentiria sobre o serviço estar realmente pronto pra atender.
func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if err := s.store.Ping(r.Context()); err != nil {
		s.log.Error("healthcheck: Postgres inalcançável", "error", err)
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"service": "Directory", "status": "unavailable"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"service": "Directory", "status": "ok"})
}

// handleOpenAPISpec serve a spec embutida no binário (internal/openapi)
// — sempre reflete exatamente esta versão do serviço, nunca uma cópia
// desatualizada num repositório separado. CORS liberado (recurso
// público, sem autenticação) porque o objetivo declarado deste endpoint
// é justamente ser embutido em visualizadores de terceiros (Redoc,
// Swagger UI) rodando em outras origens, como o portal de docs.
func handleOpenAPISpec(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/yaml; charset=utf-8")
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(openapi.Spec)
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

type errorResponse struct {
	Errors []errorItem `json:"errors"`
}

type errorItem struct {
	Code   string `json:"code"`
	Title  string `json:"title"`
	Detail string `json:"detail"`
}

// writeError monta a resposta de erro padrão, com title/detail já
// traduzidos pro locale da request (Accept-Language, ver internal/i18n)
// — code continua um token estável em inglês, não traduzido, é o
// contrato máquina-legível.
func writeError(w http.ResponseWriter, r *http.Request, status int, code string, key i18n.MessageKey, args ...any) {
	locale := i18n.ResolveLocale(r)
	writeJSON(w, status, errorResponse{Errors: []errorItem{{
		Code:   code,
		Title:  i18n.TitleForCode(locale, code),
		Detail: i18n.T(locale, key, args...),
	}}})
}
