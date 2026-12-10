// Package domain define as entidades centrais do Diretório — mesma
// hierarquia de um Directory of Participants padrão de mercado:
// Institution -> AuthorisationServer ->
// ApiResource -> ApiDiscoveryEndpoint, mais certificados e software
// statements.
package domain

import "time"

type InstitutionStatus string

const (
	StatusActive    InstitutionStatus = "Active"
	StatusInactive  InstitutionStatus = "Inactive"
	StatusWithdrawn InstitutionStatus = "Withdrawn"
	// StatusPending é o estado inicial de uma instituição auto-cadastrada
	// (POST /register) — só vira Active depois que a validação funcional
	// (POST .../activate) confirmar DCR + JWKS de verdade. Nunca aparece
	// em /participants (ListInstitutions com activeOnly=true já filtra
	// qualquer status distinto de Active).
	StatusPending InstitutionStatus = "Pending"
)

// Conglomerate agrupa várias Institution sob uma mesma entidade
// controladora — só o superadmin cria/gerencia (é uma entidade acima
// de instituição individual, não algo que uma instituição faz por si).
type Conglomerate struct {
	ID             int64
	ConglomerateID string
	Name           string
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

// DomainClaimStatus — ver DomainClaim.
type DomainClaimStatus string

const (
	DomainClaimActive  DomainClaimStatus = "ACTIVE"
	DomainClaimRevoked DomainClaimStatus = "REVOKED"
)

// DomainClaim é um domínio de capacidade que uma instituição alega
// operar (ex.: "accounts-data", "payments-initiation") — texto livre
// de propósito, cada ecossistema define a própria taxonomia.
type DomainClaim struct {
	ID            int64
	InstitutionID int64
	Domain        string
	Status        DomainClaimStatus
	CreatedAt     time.Time
	RevokedAt     *time.Time
}

func (c DomainClaim) IsActive() bool { return c.Status == DomainClaimActive }

// AuthorityClaim é uma função/papel que uma instituição alega exercer
// dentro de um DomainClaim (ex.: "initiator", "holder") — texto livre,
// mesma filosofia do DomainClaim. Escopo é a nível de instituição, não
// por usuário/sistema individual (ver decisão registrada no plano de
// implementação — atribuição por usuário fica pra uma rodada futura).
type AuthorityClaim struct {
	ID            int64
	InstitutionID int64
	// DomainClaimID associa este claim a um DomainClaim específico —
	// nil se a função não estiver amarrada a nenhum domínio em
	// particular.
	DomainClaimID *int64
	// SoftwareStatementID escopa este claim a um Software Statement
	// específico (uma aplicação/client registrado) em vez da
	// instituição inteira — 3ª camada de autoridade, nil se o claim
	// valer pra instituição como um todo.
	SoftwareStatementID *int64
	Function            string
	Status              DomainClaimStatus
	CreatedAt           time.Time
	RevokedAt           *time.Time
}

func (c AuthorityClaim) IsActive() bool { return c.Status == DomainClaimActive }

type Institution struct {
	ID                    int64
	OrganisationID        string
	Ispb                  *string
	OrganisationName      string
	Status                InstitutionStatus
	LegalEntityName       *string
	CountryOfRegistration *string
	CompanyRegister       *string
	RegistrationNumber    *string
	RegistrationID        *string
	RegisteredName        *string
	AddressLine1          *string
	AddressLine2          *string
	City                  *string
	Postcode              *string
	Country               *string
	ParentOrgReference    *string
	RedirectURIs          []string
	Roles                 []string
	JwksURI               *string
	// AdminCredentialHash é o hash (SHA-256) da credencial Bearer que o
	// auto-cadastro (POST /register) gera pra instituição gerenciar a si
	// mesma — nil pra instituições criadas via token de admin (só o
	// token global consegue gerenciá-las, não existe credencial própria).
	// Nunca exposto em nenhuma resposta.
	AdminCredentialHash *string
	// ServiceCredentialCertThumbprintSHA256, se preenchido, é o
	// thumbprint SHA-256 (hex) do certificado de cliente mTLS
	// apresentado quando a credencial de serviço atual foi emitida —
	// todo uso seguinte precisa apresentar o mesmo certificado (RFC
	// 8705). Rotacionar a credencial sempre rotaciona este vínculo
	// junto (ver SetInstitutionCredentialHash). Nulo = nunca vinculada.
	ServiceCredentialCertThumbprintSHA256 *string
	// ConglomerateID é o id interno (não o público) do Conglomerate ao
	// qual esta instituição pertence — nil se nenhum. Resolvido a
	// partir do conglomerateId público recebido pela API, nunca
	// aceito diretamente como id interno.
	ConglomerateID *int64
	CreatedOn      time.Time
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

type AuthorisationServer struct {
	ID                          int64
	AuthorisationServerID       string
	InstitutionID               int64
	CustomerFriendlyName        string
	CustomerFriendlyDescription *string
	CustomerFriendlyLogoURI     *string
	DeveloperPortalURI          *string
	TermsOfServiceURI           *string
	Issuer                      *string
	OpenIDDiscoveryDocument     *string
	PayloadSigningCertLocation  *string
	// DcrRegistrationURI é o endpoint de DCR (RFC 7591) desta
	// authorisation server — campo explícito, em vez de derivado de um
	// path fixo do Open Finance Brasil v3 (que não faria sentido pra outro
	// OpenX). Usado pela
	// validação funcional do auto-cadastro (POST .../activate).
	DcrRegistrationURI        *string
	Status                    string
	AutoRegistrationSupported bool
	SupportsRedirect          bool
	SupportsDCR               bool
	SupportsCiba              bool
	CreatedAt                 time.Time
	UpdatedAt                 time.Time
}

type ApiResource struct {
	ID                      int64
	ApiResourceID           string
	AuthorisationServerID   int64
	ApiFamilyType           string
	ApiVersion              string
	FamilyComplete          bool
	ApiCertificationURI     *string
	CertificationStatus     string
	CertificationStartDate  *string
	CertificationExpiration *string
	Status                  string
	CreatedAt               time.Time
	UpdatedAt               time.Time
}

type ApiDiscoveryEndpoint struct {
	ID             int64
	ApiDiscoveryID string
	ApiResourceID  int64
	ApiEndpoint    string
	CreatedAt      time.Time
}

type CertificateStatus string

const (
	CertActive  CertificateStatus = "ACTIVE"
	CertRevoked CertificateStatus = "REVOKED"
)

// CertificateOrigin distingue um certificado emitido pela própria CA
// do Directory (útil pra sandbox/demo — o Directory também devolve a
// chave privada) de um certificado real, já emitido por uma CA externa
// e só registrado aqui (fluxo de produção — nenhuma chave privada
// nunca passa pelo Directory nesse caso).
type CertificateOrigin string

const (
	CertificateOriginDirectoryCA CertificateOrigin = "directory_ca"
	CertificateOriginUploaded    CertificateOrigin = "uploaded"
)

// CertificatePurpose distingue um certificado de transporte (mTLS —
// autentica o client nas chamadas HTTP) de um de assinatura (assina
// payloads/JWS) — a mesma distinção que QWAC/QSeal fazem no UK Open
// Banking. Um certificado só serve pra um propósito por vez; uma
// instituição real normalmente tem um par, um de cada.
type CertificatePurpose string

const (
	CertPurposeTransport CertificatePurpose = "transport"
	CertPurposeSigning   CertificatePurpose = "signing"
)

type OrganisationCertificate struct {
	ID            int64
	InstitutionID int64
	SerialNumber  string
	SubjectDN     string
	PublicCert    string
	Status        CertificateStatus
	Origin        CertificateOrigin
	Purpose       CertificatePurpose
	IssuedAt      time.Time
	RevokedAt     *time.Time
}

type SoftwareStatement struct {
	ID            int64
	InstitutionID int64
	Jti           string
	Statement     string
	RedirectURIs  []string
	Roles         []string
	IssuedAt      time.Time
	ExpiresAt     time.Time
}

// AuditLogEntry é um registro durável de uma ação de escrita — grava
// no banco (não só num log de stdout que some quando o container
// reinicia ou o log gira). InstitutionID é nil tanto pra ações sem
// instituição associada (login de superadmin, CRUD de conglomerado)
// quanto pra ações cuja instituição já foi excluída depois (a própria
// exclusão fica registrada aqui, com o organisationId salvo em
// Details — o registro sobrevive à instituição de propósito).
type AuditLogEntry struct {
	ID            int64
	Actor         string
	Action        string
	InstitutionID *int64
	Details       map[string]any
	CreatedAt     time.Time
}

func (s SoftwareStatement) IsExpired() bool {
	return time.Now().After(s.ExpiresAt)
}

func (c OrganisationCertificate) IsActive() bool {
	return c.Status == CertActive
}

type UserRole string

const (
	RoleAdmin  UserRole = "admin"
	RoleViewer UserRole = "viewer"
	// RoleTechnicalPrimary/RoleTechnicalSecondary identificam qual
	// usuário é o contato técnico oficial de uma instituição (pra
	// propósito operacional/regulatório) — tratados como
	// admin-equivalente em requireCanWrite, igual RoleAdmin (só
	// RoleViewer é bloqueado de escrever).
	RoleTechnicalPrimary   UserRole = "technical_primary"
	RoleTechnicalSecondary UserRole = "technical_secondary"
)

// WebhookStatus — ver WebhookSubscription.
type WebhookStatus string

const (
	WebhookActive   WebhookStatus = "ACTIVE"
	WebhookDisabled WebhookStatus = "DISABLED"
)

// WebhookSubscription recebe um POST assinado (HMAC-SHA256) sempre que
// um dos EventTypes escolhidos acontece pra InstitutionID — entrega é
// melhor-esforço (uma tentativa, sem fila de reenvio), ver
// internal/httpapi/webhooks.go.
type WebhookSubscription struct {
	ID            int64
	WebhookID     string
	InstitutionID int64
	TargetURL     string
	EventTypes    []string
	// Secret é gravado em texto puro, ao contrário de toda outra
	// credencial deste serviço — o Directory precisa do valor original
	// pra assinar (HMAC-SHA256) cada entrega futura, não só comparar
	// uma apresentação (mesma razão pela qual GitHub/Stripe/Slack
	// também guardam o segredo de webhook em texto puro).
	Secret    string
	Status    WebhookStatus
	CreatedAt time.Time
}

// NotificationContact é um destinatário de avisos operacionais — não
// loga, não tem senha, é só um registro de contato (diferente de User,
// que sempre pode autenticar).
type NotificationContact struct {
	ID            int64
	InstitutionID int64
	Name          string
	Email         string
	CreatedAt     time.Time
}

// User é sempre de uma instituição — não existe usuário superadmin;
// o token de admin global (DIRECTORY_ADMIN_TOKEN) continua sendo o
// único jeito de agir sobre qualquer instituição, ver
// internal/httpapi/middleware.go.
type User struct {
	ID            int64
	InstitutionID int64
	Email         string
	PasswordHash  string
	Role          UserRole
	// EmailVerifiedAt é nil até o usuário clicar no link de
	// GET /verify-email — POST .../activate exige isto pra quem
	// autenticou por sessão (não pra superadmin/credencial de serviço,
	// que não representam uma pessoa).
	EmailVerifiedAt *time.Time
	CreatedAt       time.Time
	UpdatedAt       time.Time
}

func (u User) EmailVerified() bool {
	return u.EmailVerifiedAt != nil
}

// UserSession é o registro de um token de sessão emitido por
// POST /login (ou pelo auto-login de POST /register) — só o hash fica
// gravado (TokenHash), igual ao AdminCredentialHash da Institution.
type UserSession struct {
	ID        int64
	UserID    int64
	TokenHash string
	CreatedAt time.Time
	ExpiresAt time.Time
	// BoundCertThumbprintSHA256, se preenchido, é o thumbprint SHA-256
	// (hex) do certificado de cliente mTLS apresentado no momento do
	// login — todo uso seguinte desta sessão precisa apresentar o mesmo
	// certificado (RFC 8705, sender-constrained token). Nulo = sessão
	// nunca vinculada, comportamento de Bearer puro de antes.
	BoundCertThumbprintSHA256 *string
}

func (s UserSession) IsExpired() bool {
	return time.Now().After(s.ExpiresAt)
}

// Superadmin é uma credencial de operador de verdade (e-mail+senha) —
// não pertence a nenhuma instituição, é o mesmo poder do token fixo
// DIRECTORY_ADMIN_TOKEN (ver isSuperAdmin em internal/httpapi/middleware.go),
// só que como sessão de login em vez de uma chave estática. O token
// fixo continua existindo lado a lado, como credencial de emergência/
// bootstrap — não foi removido.
type Superadmin struct {
	ID           int64
	Email        string
	PasswordHash string
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

// SuperadminSession é o registro de um token de sessão emitido por
// POST /superadmin/login — mesmo desenho de UserSession, sem o
// vínculo mTLS (não é exigido pra superadmin nesta rodada).
type SuperadminSession struct {
	ID           int64
	SuperadminID int64
	TokenHash    string
	CreatedAt    time.Time
	ExpiresAt    time.Time
}

type EmailTokenPurpose string

const (
	EmailTokenVerifyEmail   EmailTokenPurpose = "verify_email"
	EmailTokenPasswordReset EmailTokenPurpose = "password_reset"
)

// EmailToken é o registro de um token de uso único enviado por e-mail —
// verificação de endereço ou redefinição de senha, mesmo mecanismo
// show-once/hash das outras credenciais do serviço. O dono é ou um
// usuário de instituição ou um superadmin — exatamente um dos dois
// ponteiros é não-nil (garantido por CHECK na migration 0016).
type EmailToken struct {
	ID           int64
	UserID       *int64
	SuperadminID *int64
	Purpose      EmailTokenPurpose
	TokenHash    string
	CreatedAt    time.Time
	ExpiresAt    time.Time
	UsedAt       *time.Time
}

func (t EmailToken) IsValid() bool {
	return t.UsedAt == nil && time.Now().Before(t.ExpiresAt)
}

// WebauthnCredential é um passkey cadastrado por um usuário de
// instituição ou um superadmin — exatamente um dos dois ponteiros é
// não-nil (mesmo padrão de EmailToken, CHECK na migration 0017). Data
// é o `webauthn.Credential` da biblioteca go-webauthn serializado
// inteiro como JSON (ver internal/httpapi/webauthn.go) — guardar o
// blob inteiro em vez de decompor em colunas acompanha como a própria
// biblioteca é desenhada pra ser persistida.
type WebauthnCredential struct {
	ID           int64
	UserID       *int64
	SuperadminID *int64
	CredentialID string
	Data         []byte
	Name         *string
	CreatedAt    time.Time
	LastUsedAt   *time.Time
}

type WebauthnCeremonyPurpose string

const (
	WebauthnCeremonyRegistration WebauthnCeremonyPurpose = "registration"
	WebauthnCeremonyLogin        WebauthnCeremonyPurpose = "login"
)

// WebauthnCeremony é o estado efêmero entre "begin" e "finish" de uma
// cerimônia WebAuthn — token de uso único (mesmo padrão show-once/hash
// das outras credenciais), vida curta. Email só é preenchido numa
// cerimônia de login antes do dono ser resolvido; UserID/SuperadminID
// podem ambos ser nil (login com e-mail desconhecido, ver
// handleWebauthnLoginBegin).
type WebauthnCeremony struct {
	ID           int64
	TokenHash    string
	Purpose      WebauthnCeremonyPurpose
	UserID       *int64
	SuperadminID *int64
	Email        *string
	SessionData  []byte
	CreatedAt    time.Time
	ExpiresAt    time.Time
	UsedAt       *time.Time
}

func (c WebauthnCeremony) IsValid() bool {
	return c.UsedAt == nil && time.Now().Before(c.ExpiresAt)
}
