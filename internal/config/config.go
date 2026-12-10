// Package config carrega a configuração do serviço a partir de variáveis
// de ambiente — doze fatores, sem arquivo de config separado.
package config

import (
	"fmt"
	"os"
	"strconv"
)

type Config struct {
	// Endereço em que o servidor HTTP escuta (ex.: ":8080").
	Addr string

	// DSN de conexão com o Postgres (ex.: postgres://user:pass@host:5432/db).
	DatabaseURL string

	// Token fixo que autentica chamadas administrativas (Bearer) com
	// privilégio de superadmin (qualquer instituição) — Fase 1 não tem
	// sistema de usuário, só um segredo compartilhado.
	AdminToken string

	// Chave mestra (32 bytes, base64) usada pelo KeyStore local pra cifrar
	// a chave privada da CA e a chave de assinatura JWS em repouso.
	MasterKey string

	// URL base pública desta instância — usada como `iss` nos software
	// statements (inclusive o de auto-teste da validação funcional) e em
	// qualquer outro lugar que precise se identificar de forma única
	// entre clones deste serviço.
	BaseURL string

	// Nome do ecossistema — vai no Subject da CA raiz (CommonName/
	// Organization). Deliberadamente configurável: qualquer OpenX que
	// clonar este serviço (Open Insurance, Open Health, etc.) não deve
	// herdar uma CA que se identifica como "Open Finance".
	EcosystemName string

	// Quantas chamadas a POST /register uma mesma origem pode fazer por
	// hora — rate limit simples em memória (ver internal/httpapi/register.go).
	RegisterRateLimitPerHour int

	// Permite que a validação funcional (POST .../activate) faça
	// requisições de saída pra endereços privados/loopback — precisa
	// estar ligado nesta instância porque o ecossistema simulado
	// (participantes de teste) roda em endereços privados/host.docker.internal.
	// Numa instalação real, com instituições de verdade, deixar
	// desligado (default) evita que o Diretório seja usado como proxy
	// SSRF contra a própria rede interna de quem o hospeda.
	AllowPrivateValidationTargets bool

	// Quantas chamadas a POST /login uma mesma origem pode fazer por hora
	// — protege contra força bruta de senha (separado do rate limit de
	// registro, ver internal/httpapi/ratelimit.go).
	LoginRateLimitPerHour int

	// Validade de uma sessão de usuário (POST /login ou o auto-login de
	// POST /register), em horas.
	SessionTTLHours int

	// SMTP pra enviar e-mail de verdade (verificação de endereço,
	// redefinição de senha) — SMTPHost vazio (default) faz o serviço só
	// logar o conteúdo do e-mail em vez de enviar (ver internal/mail).
	SMTPHost     string
	SMTPPort     string
	SMTPUsername string
	SMTPPassword string
	SMTPFrom     string

	// Quantas chamadas a POST /password-reset uma mesma origem pode
	// fazer por hora.
	PasswordResetRateLimitPerHour int

	// Validade de um token de verificação de e-mail ou de redefinição de
	// senha, em horas.
	EmailTokenTTLHours int

	// RedisURL, se preenchida, faz os rate limiters (/register, /login,
	// /password-reset) usarem Redis em vez de memória — necessário só se
	// este serviço rodar com mais de uma réplica atrás de um load
	// balancer (cada réplica em memória teria sua própria cota) ou
	// precisar sobreviver a um restart sem resetar as cotas. Vazia
	// (default) usa memória, correto e suficiente pra uma instância só.
	RedisURL string

	// RequireMTLSBinding, quando ligada, exige que POST /login, POST
	// /register e POST .../service-credential recebam um certificado de
	// cliente mTLS (ver internal/httpapi/mtls.go) — o certificado
	// apresentado fica vinculado (RFC 8705, sender-constrained) à
	// sessão/credencial emitida, e todo uso seguinte precisa apresentar
	// o mesmo. Desligada (default) preserva o comportamento de Bearer
	// puro de antes; sessões/credenciais já vinculadas continuam
	// exigindo o certificado de qualquer forma, independente da flag —
	// ela só rege exigências em emissões NOVAS.
	RequireMTLSBinding bool

	// Configuração de WebAuthn/passkey (autenticação forte de dispositivo
	// pro login humano no console) — mesmo padrão "capacidade real
	// opcional, sem infra forçada" já usado pra OTel/SMTP/Redis: com
	// WebauthnRPID vazio (default), os endpoints /webauthn/* ficam
	// indisponíveis (503) em vez de o serviço recusar subir. RPID é o
	// domínio do CONSOLE (ex.: "console.example.com"), não deste
	// serviço — a cerimônia roda no navegador, na página do console, e
	// aqui só verificamos o resultado (ver internal/httpapi/webauthn.go).
	WebauthnRPID          string
	WebauthnRPDisplayName string
	WebauthnRPOrigin      string
}

// Load lê a configuração do ambiente, retornando erro se algo obrigatório
// estiver faltando — falha rápido no boot, não em runtime.
func Load() (Config, error) {
	cfg := Config{
		Addr:                          getEnv("DIRECTORY_ADDR", ":8080"),
		DatabaseURL:                   os.Getenv("DIRECTORY_DATABASE_URL"),
		AdminToken:                    os.Getenv("DIRECTORY_ADMIN_TOKEN"),
		MasterKey:                     os.Getenv("DIRECTORY_MASTER_KEY"),
		BaseURL:                       getEnv("DIRECTORY_BASE_URL", "http://localhost:8080"),
		EcosystemName:                 getEnv("DIRECTORY_ECOSYSTEM_NAME", "OpenX Directory Simulado"),
		RegisterRateLimitPerHour:      getEnvInt("DIRECTORY_REGISTER_RATE_LIMIT_PER_HOUR", 5),
		AllowPrivateValidationTargets: getEnvBool("DIRECTORY_ALLOW_PRIVATE_VALIDATION_TARGETS", false),
		LoginRateLimitPerHour:         getEnvInt("DIRECTORY_LOGIN_RATE_LIMIT_PER_HOUR", 10),
		SessionTTLHours:               getEnvInt("DIRECTORY_SESSION_TTL_HOURS", 168),
		SMTPHost:                      os.Getenv("DIRECTORY_SMTP_HOST"),
		SMTPPort:                      getEnv("DIRECTORY_SMTP_PORT", "587"),
		SMTPUsername:                  os.Getenv("DIRECTORY_SMTP_USERNAME"),
		SMTPPassword:                  os.Getenv("DIRECTORY_SMTP_PASSWORD"),
		SMTPFrom:                      getEnv("DIRECTORY_SMTP_FROM", "no-reply@directory.local"),
		PasswordResetRateLimitPerHour: getEnvInt("DIRECTORY_PASSWORD_RESET_RATE_LIMIT_PER_HOUR", 5),
		EmailTokenTTLHours:            getEnvInt("DIRECTORY_EMAIL_TOKEN_TTL_HOURS", 24),
		RedisURL:                      os.Getenv("DIRECTORY_REDIS_URL"),
		RequireMTLSBinding:            getEnvBool("DIRECTORY_REQUIRE_MTLS_BINDING", false),
		WebauthnRPID:                  os.Getenv("DIRECTORY_WEBAUTHN_RP_ID"),
		WebauthnRPDisplayName:         getEnv("DIRECTORY_WEBAUTHN_RP_DISPLAY_NAME", "Directory Console"),
		WebauthnRPOrigin:              os.Getenv("DIRECTORY_WEBAUTHN_RP_ORIGIN"),
	}

	var missing []string
	if cfg.DatabaseURL == "" {
		missing = append(missing, "DIRECTORY_DATABASE_URL")
	}
	if cfg.AdminToken == "" {
		missing = append(missing, "DIRECTORY_ADMIN_TOKEN")
	}
	if cfg.MasterKey == "" {
		missing = append(missing, "DIRECTORY_MASTER_KEY")
	}
	if len(missing) > 0 {
		return Config{}, fmt.Errorf("variáveis de ambiente obrigatórias ausentes: %v", missing)
	}

	return cfg, nil
}

func getEnv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func getEnvInt(key string, fallback int) int {
	v := os.Getenv(key)
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return fallback
	}
	return n
}

func getEnvBool(key string, fallback bool) bool {
	v := os.Getenv(key)
	if v == "" {
		return fallback
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return fallback
	}
	return b
}
