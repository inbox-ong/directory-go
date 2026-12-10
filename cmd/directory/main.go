// Command directory sobe o serviço do Diretório — CA raiz + JWS + API
// pública (Directory of Participants) + API administrativa autenticada.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/redis/go-redis/v9"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"golang.org/x/crypto/bcrypt"

	"github.com/inbox-ong/directory-go/internal/config"
	"github.com/inbox-ong/directory-go/internal/dbmigrate"
	"github.com/inbox-ong/directory-go/internal/httpapi"
	"github.com/inbox-ong/directory-go/internal/jws"
	"github.com/inbox-ong/directory-go/internal/mail"
	"github.com/inbox-ong/directory-go/internal/pki"
	"github.com/inbox-ong/directory-go/internal/secrets"
	"github.com/inbox-ong/directory-go/internal/storage"
	"github.com/inbox-ong/directory-go/internal/tracing"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))

	// Subcomando de bootstrap — sem argumento nenhum, comportamento de
	// sempre (sobe o servidor HTTP). O ENTRYPOINT do Dockerfile não
	// muda; isto só existe pra rodar via `docker compose exec app
	// directory createsuperadmin ...` no container já deployado.
	if len(os.Args) > 1 && os.Args[1] == "createsuperadmin" {
		if err := runCreateSuperadmin(log, os.Args[2:]); err != nil {
			log.Error("encerrando com erro", "error", err)
			os.Exit(1)
		}
		return
	}

	if err := run(log); err != nil {
		log.Error("encerrando com erro", "error", err)
		os.Exit(1)
	}
}

// runCreateSuperadmin cria o primeiro superadmin de verdade
// (e-mail+senha) — depois do primeiro, POST /admin/superadmins (já
// logado como esse superadmin, ou com o token fixo) cria os demais
// sem precisar de SSH de novo. A senha vem de SUPERADMIN_PASSWORD (uma
// variável de ambiente), nunca de um argumento de linha de comando —
// argumentos ficam visíveis em `docker compose exec`, no histórico do
// shell e em `ps`.
func runCreateSuperadmin(log *slog.Logger, args []string) error {
	fs := flag.NewFlagSet("createsuperadmin", flag.ExitOnError)
	email := fs.String("email", "", "e-mail do superadmin a criar")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *email == "" {
		return errors.New("uso: directory createsuperadmin --email=admin@example.com (senha via SUPERADMIN_PASSWORD)")
	}
	password := os.Getenv("SUPERADMIN_PASSWORD")
	if len(password) < 12 { // mesmo mínimo de internal/httpapi.minPasswordLength
		return errors.New("SUPERADMIN_PASSWORD precisa ter pelo menos 12 caracteres")
	}

	cfg, err := config.Load()
	if err != nil {
		return err
	}

	ctx := context.Background()
	if err := dbmigrate.Up(cfg.DatabaseURL); err != nil {
		return err
	}
	store, err := storage.NewStore(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer store.Close()

	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return err
	}

	admin, err := store.CreateSuperadmin(ctx, *email, string(hash))
	if err != nil {
		return fmt.Errorf("criando superadmin: %w", err)
	}

	log.Info("superadmin criado", "id", admin.ID, "email", admin.Email)
	return nil
}

func run(log *slog.Logger) error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	shutdownTracing, err := tracing.Setup(ctx, "directory-go")
	if err != nil {
		return err
	}
	defer func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := shutdownTracing(shutdownCtx); err != nil {
			log.Error("encerrando tracing", "error", err)
		}
	}()
	if endpoint := os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT"); endpoint != "" {
		log.Info("tracing exportando via OTLP", "endpoint", endpoint)
	}

	if err := dbmigrate.Up(cfg.DatabaseURL); err != nil {
		return err
	}
	log.Info("schema em dia")

	store, err := storage.NewStore(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer store.Close()

	keysDir := os.Getenv("DIRECTORY_KEYS_DIR")
	if keysDir == "" {
		keysDir = "/var/lib/directory/keys"
	}
	keyStore, err := secrets.NewLocalKeyStore(keysDir, cfg.MasterKey)
	if err != nil {
		return err
	}

	ca := pki.NewCA(keyStore)
	if err := ca.EnsureRootCA(ctx, cfg.EcosystemName); err != nil {
		return err
	}
	log.Info("CA raiz pronta", "ecosystem", cfg.EcosystemName)

	signer := jws.NewSigner(keyStore)
	if err := signer.EnsureSigningKey(ctx); err != nil {
		return err
	}
	log.Info("chave de assinatura JWS pronta")

	mailer := mail.NewSender(cfg.SMTPHost, cfg.SMTPPort, cfg.SMTPUsername, cfg.SMTPPassword, cfg.SMTPFrom, log)
	if cfg.SMTPHost == "" {
		log.Info("SMTP não configurado — e-mails de verificação/redefinição de senha só serão logados (DIRECTORY_SMTP_HOST)")
	}

	// redisClient fica nil se DIRECTORY_REDIS_URL não estiver configurada
	// — NewRateLimiter usa em memória nesse caso (correto e suficiente
	// pra uma única réplica, que é como este serviço roda hoje).
	var redisClient *redis.Client
	if cfg.RedisURL != "" {
		opts, err := redis.ParseURL(cfg.RedisURL)
		if err != nil {
			return err
		}
		redisClient = redis.NewClient(opts)
		if err := redisClient.Ping(ctx).Err(); err != nil {
			return err
		}
		log.Info("rate limiters usando Redis", "url", cfg.RedisURL)
	}

	// webauthnHandler fica nil se DIRECTORY_WEBAUTHN_RP_ID não estiver
	// configurada — os endpoints /webauthn/* devolvem 503 nesse caso
	// (capacidade real opcional, mesmo padrão de SMTP/Redis/OTel). RPID
	// é o domínio do CONSOLE, não deste serviço — ver internal/config.
	var webauthnHandler *webauthn.WebAuthn
	if cfg.WebauthnRPID != "" {
		webauthnHandler, err = webauthn.New(&webauthn.Config{
			RPID:          cfg.WebauthnRPID,
			RPDisplayName: cfg.WebauthnRPDisplayName,
			RPOrigins:     []string{cfg.WebauthnRPOrigin},
		})
		if err != nil {
			return fmt.Errorf("configurando WebAuthn: %w", err)
		}
		log.Info("WebAuthn/passkey habilitado", "rpId", cfg.WebauthnRPID, "rpOrigin", cfg.WebauthnRPOrigin)
	} else {
		log.Info("WebAuthn/passkey não configurado — endpoints /webauthn/* indisponíveis (DIRECTORY_WEBAUTHN_RP_ID)")
	}

	server := httpapi.NewServer(httpapi.ServerConfig{
		Store:                         store,
		CA:                            ca,
		Signer:                        signer,
		AdminToken:                    cfg.AdminToken,
		BaseURL:                       cfg.BaseURL,
		AllowPrivateValidationTargets: cfg.AllowPrivateValidationTargets,
		RegisterLimiter:               httpapi.NewRateLimiter(redisClient, "register", cfg.RegisterRateLimitPerHour),
		LoginLimiter:                  httpapi.NewRateLimiter(redisClient, "login", cfg.LoginRateLimitPerHour),
		PasswordResetLimiter:          httpapi.NewRateLimiter(redisClient, "password-reset", cfg.PasswordResetRateLimitPerHour),
		SessionTTLHours:               cfg.SessionTTLHours,
		EmailTokenTTLHours:            cfg.EmailTokenTTLHours,
		Mailer:                        mailer,
		RequireMTLSBinding:            cfg.RequireMTLSBinding,
		Webauthn:                      webauthnHandler,
		Log:                           log,
	})

	// otelhttp.NewHandler é um no-op de baixo custo quando o
	// TracerProvider global continua no-op (OTEL_EXPORTER_OTLP_ENDPOINT
	// não configurada) — ver internal/tracing.
	handler := otelhttp.NewHandler(server.Router(), "directory-go")

	httpServer := &http.Server{
		Addr:              cfg.Addr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		log.Info("servidor HTTP no ar", "addr", cfg.Addr)
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	select {
	case <-ctx.Done():
		log.Info("encerrando (sinal recebido)")
	case err := <-errCh:
		return err
	}

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer shutdownCancel()

	return httpServer.Shutdown(shutdownCtx)
}
