//go:build integration

// Testes de integração contra um Postgres real — ficam no repositório: é pré-requisito pra aceitar contribuição externa ter
// CI rodando testes de verdade a cada PR. Rodar com:
//
//	docker compose up -d postgres
//	go test -tags=integration ./...
//
// Usa um banco separado (directory_test, mesmo Postgres do docker-compose
// de dev) — criado e migrado automaticamente, e limpo (TRUNCATE CASCADE)
// uma vez no início da suíte. Cada teste cria suas próprias instituições
// com nomes/e-mails únicos e se limpa via t.Cleanup, então a ordem de
// execução não importa.
package httpapi_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"sync"
	"testing"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"github.com/inbox-ong/directory-go/internal/dbmigrate"
	"github.com/inbox-ong/directory-go/internal/httpapi"
	"github.com/inbox-ong/directory-go/internal/jws"
	"github.com/inbox-ong/directory-go/internal/mail"
	"github.com/inbox-ong/directory-go/internal/pki"
	"github.com/inbox-ong/directory-go/internal/secrets"
	"github.com/inbox-ong/directory-go/internal/storage"
)

const (
	testAdminToken  = "test-admin-token-integration"
	testPassword    = "correct-horse-battery" // >= minPasswordLength (12)
	wrongTestPasswd = "wrong-horse-battery-x"

	// testWebauthnRPID/RPOrigin — usados só pra configurar a instância
	// de teste; uma cerimônia completa de verdade (registro/login bem
	// sucedidos) exige um autenticador real, então os testes cobrem só
	// o que dá pra verificar sem um: desafio bem formado, rejeição de
	// cerimônia inválida/expirada/de outra conta.
	testWebauthnRPID     = "directory-go.test"
	testWebauthnRPOrigin = "https://directory-go.test"
)

var (
	testServer *httptest.Server
	testStore  *storage.Store
	testCA     *pki.CA
	testSigner *jws.Signer
	testLog    *slog.Logger
	testMailer *capturingSender
)

// capturingSender é um mail.Sender de teste — guarda tudo que "enviaria"
// em memória, pra extrair o token de verificação/redefinição de senha
// sem precisar de SMTP de verdade.
type capturingSender struct {
	mu       sync.Mutex
	messages []mail.Message
}

func (s *capturingSender) Send(_ context.Context, msg mail.Message) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.messages = append(s.messages, msg)
	return nil
}

func (s *capturingSender) lastTo(t *testing.T, to string) mail.Message {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := len(s.messages) - 1; i >= 0; i-- {
		if s.messages[i].To == to {
			return s.messages[i]
		}
	}
	t.Fatalf("nenhum e-mail capturado pra %s", to)
	return mail.Message{}
}

var tokenPattern = regexp.MustCompile(`token=([A-Za-z0-9_-]+)`)

func extractToken(t *testing.T, body string) string {
	t.Helper()
	m := tokenPattern.FindStringSubmatch(body)
	require.Len(t, m, 2, "não achei token no corpo do e-mail: %s", body)
	return m[1]
}

func TestMain(m *testing.M) {
	os.Exit(mainWithCleanup(m))
}

func mainWithCleanup(m *testing.M) int {
	ctx := context.Background()

	baseURL := getenv("DIRECTORY_DATABASE_URL", "postgres://directory:directory@localhost:5442/directory?sslmode=disable")
	testDBURL, err := withDatabaseName(baseURL, "directory_test")
	if err != nil {
		fmt.Fprintln(os.Stderr, "montando URL do banco de teste:", err)
		return 1
	}

	if err := ensureDatabaseExists(ctx, baseURL, "directory_test"); err != nil {
		fmt.Fprintln(os.Stderr, "preparando banco de teste (rode `docker compose up -d postgres`?):", err)
		return 1
	}

	if err := dbmigrate.Up(testDBURL); err != nil {
		fmt.Fprintln(os.Stderr, "aplicando migrações no banco de teste:", err)
		return 1
	}

	if err := truncateAll(ctx, testDBURL); err != nil {
		fmt.Fprintln(os.Stderr, "limpando banco de teste:", err)
		return 1
	}

	store, err := storage.NewStore(ctx, testDBURL)
	if err != nil {
		fmt.Fprintln(os.Stderr, "conectando ao banco de teste:", err)
		return 1
	}
	defer store.Close()
	testStore = store

	keysDir, err := os.MkdirTemp("", "directory-go-integration-keys-*")
	if err != nil {
		fmt.Fprintln(os.Stderr, "criando diretório de chaves temporário:", err)
		return 1
	}
	defer os.RemoveAll(keysDir)

	masterKey := make([]byte, 32)
	if _, err := rand.Read(masterKey); err != nil {
		fmt.Fprintln(os.Stderr, "gerando chave mestra de teste:", err)
		return 1
	}
	keyStore, err := secrets.NewLocalKeyStore(keysDir, base64.StdEncoding.EncodeToString(masterKey))
	if err != nil {
		fmt.Fprintln(os.Stderr, "criando keystore de teste:", err)
		return 1
	}

	ca := pki.NewCA(keyStore)
	if err := ca.EnsureRootCA(ctx, "Teste OpenX"); err != nil {
		fmt.Fprintln(os.Stderr, "gerando CA raiz de teste:", err)
		return 1
	}
	testCA = ca

	signer := jws.NewSigner(keyStore)
	if err := signer.EnsureSigningKey(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "gerando chave de assinatura de teste:", err)
		return 1
	}
	testSigner = signer

	testLog = slog.New(slog.NewTextHandler(io.Discard, nil))

	// allowPrivateValidationTargets=true e rate limits altos: os testes de
	// auto-cadastro/ativação/login rodam servidores fake em 127.0.0.1
	// (httptest) e vários testes chamam POST /register e POST /login no
	// mesmo servidor compartilhado — um limite baixo aqui derrubaria
	// testes que não têm nada a ver com rate limiting. Os testes de rate
	// limit propriamente ditos sobem seu próprio servidor com limite
	// baixo (ver TestSelfRegister_RateLimited).
	testMailer = &capturingSender{}
	testWebauthn, err := webauthn.New(&webauthn.Config{
		RPID:          testWebauthnRPID,
		RPDisplayName: "Directory Go Test",
		RPOrigins:     []string{testWebauthnRPOrigin},
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "configurando webauthn de teste:", err)
		return 1
	}
	server := httpapi.NewServer(httpapi.ServerConfig{
		Store:                         store,
		CA:                            ca,
		Signer:                        signer,
		AdminToken:                    testAdminToken,
		BaseURL:                       "http://directory-go.test",
		AllowPrivateValidationTargets: true,
		RegisterLimiter:               httpapi.NewRateLimiter(nil, "register", 1000),
		LoginLimiter:                  httpapi.NewRateLimiter(nil, "login", 1000),
		PasswordResetLimiter:          httpapi.NewRateLimiter(nil, "password-reset", 1000),
		SessionTTLHours:               168,
		EmailTokenTTLHours:            24,
		Mailer:                        testMailer,
		Webauthn:                      testWebauthn,
		Log:                           testLog,
	})
	testServer = httptest.NewServer(server.Router())
	defer testServer.Close()

	return m.Run()
}

func getenv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func withDatabaseName(rawURL, dbName string) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", err
	}
	u.Path = "/" + dbName
	return u.String(), nil
}

func ensureDatabaseExists(ctx context.Context, adminURL, dbName string) error {
	pool, err := pgxpool.New(ctx, adminURL)
	if err != nil {
		return err
	}
	defer pool.Close()

	var exists bool
	if err := pool.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM pg_database WHERE datname = $1)", dbName).Scan(&exists); err != nil {
		return err
	}
	if exists {
		return nil
	}

	// CREATE DATABASE não roda em transação nem aceita parâmetro — dbName
	// aqui é sempre a constante "directory_test", nunca entrada externa.
	_, err = pool.Exec(ctx, "CREATE DATABASE "+dbName, pgx.QueryExecModeSimpleProtocol)
	return err
}

func truncateAll(ctx context.Context, databaseURL string) error {
	pool, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		return err
	}
	defer pool.Close()
	// institutions é a raiz de toda a hierarquia (authorisation_servers,
	// api_resources, api_discovery_endpoints, organisation_certificates,
	// software_statements, users -> user_sessions) — TRUNCATE ... CASCADE
	// alcança todas via FK, mesmo sem ON DELETE CASCADE ser relevante
	// aqui (TRUNCATE CASCADE segue as FKs por si).
	_, err = pool.Exec(ctx, "TRUNCATE institutions RESTART IDENTITY CASCADE")
	return err
}

// ---- helpers de request ----

func doRequest(t *testing.T, method, path, token string, body any) (*http.Response, map[string]any) {
	t.Helper()

	var reqBody io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		require.NoError(t, err)
		reqBody = bytes.NewReader(raw)
	}

	req, err := http.NewRequest(method, testServer.URL+path, reqBody)
	require.NoError(t, err)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	t.Cleanup(func() { _ = resp.Body.Close() })

	if resp.StatusCode == http.StatusNoContent {
		return resp, nil
	}

	raw, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	if len(raw) == 0 {
		return resp, nil
	}

	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("resposta não é um objeto JSON (%v): %s", err, raw)
	}
	return resp, out
}

// doRequestWithHeader é doRequest com um header extra (usado pro teste
// de Accept-Language).
func doRequestWithHeader(t *testing.T, method, path, token, headerName, headerValue string, body any) (*http.Response, map[string]any) {
	t.Helper()

	var reqBody io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		require.NoError(t, err)
		reqBody = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, testServer.URL+path, reqBody)
	require.NoError(t, err)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.Header.Set(headerName, headerValue)

	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	t.Cleanup(func() { _ = resp.Body.Close() })

	raw, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	var out map[string]any
	require.NoError(t, json.Unmarshal(raw, &out))
	return resp, out
}

func doList(t *testing.T, method, path, token string) (*http.Response, []map[string]any) {
	t.Helper()
	req, err := http.NewRequest(method, testServer.URL+path, nil)
	require.NoError(t, err)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	t.Cleanup(func() { _ = resp.Body.Close() })

	raw, err := io.ReadAll(resp.Body)
	require.NoError(t, err)

	var out []map[string]any
	require.NoError(t, json.Unmarshal(raw, &out))
	return resp, out
}

// doListPage é como doList, mas pra endpoints paginados que devolvem
// {"items": [...], "total": N, ...} em vez de um array solto — ver
// GET /admin/institutions.
func doListPage(t *testing.T, method, path, token string) (*http.Response, map[string]any, []map[string]any) {
	t.Helper()
	resp, body := doRequest(t, method, path, token, nil)
	items, _ := body["items"].([]any)
	out := make([]map[string]any, 0, len(items))
	for _, it := range items {
		if m, ok := it.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return resp, body, out
}

func deleteInstitution(t *testing.T, orgID string) {
	t.Helper()
	resp, _ := doRequest(t, http.MethodDelete, "/admin/institutions/"+orgID, testAdminToken, nil)
	require.Equal(t, http.StatusNoContent, resp.StatusCode)
}

func uniqueName(prefix string) string {
	return prefix + " " + uuid.NewString()[:8]
}

func uniqueEmail(prefix string) string {
	return prefix + "-" + uuid.NewString()[:8] + "@example.com"
}

// selfRegister chama POST /register com um adminEmail único e a senha de
// teste padrão, mesclando extra por cima do corpo básico — devolve
// organisationId, sessionToken e o e-mail usado (útil pro teste de
// login). Já registra o cleanup da instituição criada.
func selfRegister(t *testing.T, orgName string, extra map[string]any) (orgID, sessionToken, email string) {
	t.Helper()
	email = uniqueEmail("admin")
	payload := map[string]any{
		"organisationName": orgName,
		"adminEmail":       email,
		"adminPassword":    testPassword,
	}
	for k, v := range extra {
		payload[k] = v
	}

	resp, reg := doRequest(t, http.MethodPost, "/register", "", payload)
	require.Equal(t, http.StatusCreated, resp.StatusCode, "self-register deveria ter sucesso: %v", reg)

	orgID, _ = reg["organisationId"].(string)
	sessionToken, _ = reg["sessionToken"].(string)
	require.NotEmpty(t, orgID)
	require.NotEmpty(t, sessionToken)
	t.Cleanup(func() { deleteInstitution(t, orgID) })
	return orgID, sessionToken, email
}

// verifyEmailFor extrai o token do "e-mail" de verificação capturado
// pra email e confirma via GET /verify-email — usado pelos testes que
// não estão testando a checagem de e-mail em si, só precisam passar por
// ela pra chegar no que de fato querem verificar (DCR/JWKS, etc.).
func verifyEmailFor(t *testing.T, email string) {
	t.Helper()
	msg := testMailer.lastTo(t, email)
	token := extractToken(t, msg.Body)

	req, err := http.NewRequest(http.MethodGet, testServer.URL+"/verify-email?token="+token, nil)
	require.NoError(t, err)
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode, "verificação de e-mail deveria ter sucesso")
}

// ---- testes ----

// TestFullAdminLifecycle_UsesOnlyPublicIdentifiers é o teste de aceitação
// do bug de design corrigido nesta sessão: encadeia instituição →
// authorisation server → api resource → discovery endpoint → certificado
// (emitir → verificar serial → revogar) → software statement usando
// exclusivamente os identificadores públicos (UUID/serialNumber) que cada
// resposta anterior devolveu — nunca um id interno do banco.
func TestFullAdminLifecycle_UsesOnlyPublicIdentifiers(t *testing.T) {
	orgName := uniqueName("Banco Integração")

	resp, inst := doRequest(t, http.MethodPost, "/admin/institutions", testAdminToken, map[string]any{
		"organisationName": orgName,
		"status":           "Active",
		"redirectUris":     []string{"https://banco-integracao.example.com/callback"},
		"roles":            []string{"ASPSP"},
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	orgID, _ := inst["OrganisationId"].(string)
	require.NotEmpty(t, orgID)
	t.Cleanup(func() { deleteInstitution(t, orgID) })

	resp, as := doRequest(t, http.MethodPost, "/admin/institutions/"+orgID+"/authorisation-servers", testAdminToken, map[string]any{
		"customerFriendlyName": "AS " + orgName,
		"status":               "Active",
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	asID, _ := as["AuthorisationServerId"].(string)
	require.NotEmpty(t, asID)

	resp, apiRes := doRequest(t, http.MethodPost, "/admin/authorisation-servers/"+asID+"/api-resources", testAdminToken, map[string]any{
		"apiFamilyType":       "consents",
		"apiVersion":          "2.0.0",
		"familyComplete":      true,
		"certificationStatus": "Self-Certified",
		"status":              "Active",
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	apiResID, _ := apiRes["ApiResourceId"].(string)
	require.NotEmpty(t, apiResID)

	resp, endpoint := doRequest(t, http.MethodPost, "/admin/api-resources/"+apiResID+"/discovery-endpoints", testAdminToken, map[string]any{
		"apiEndpoint": "https://banco-integracao.example.com/open-banking/consents/v2",
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	endpointID, _ := endpoint["ApiDiscoveryId"].(string)
	require.NotEmpty(t, endpointID)

	resp, updated := doRequest(t, http.MethodPut, "/admin/discovery-endpoints/"+endpointID, testAdminToken, map[string]any{
		"apiEndpoint": "https://banco-integracao.example.com/open-banking/consents/v2/atualizado",
	})
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, "https://banco-integracao.example.com/open-banking/consents/v2/atualizado", updated["ApiEndpoint"])
	require.Equal(t, endpointID, updated["ApiDiscoveryId"])

	resp, cert := doRequest(t, http.MethodPost, "/admin/institutions/"+orgID+"/certificates", testAdminToken, nil)
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	serial, _ := cert["serialNumber"].(string)
	require.NotEmpty(t, serial)
	require.NotEmpty(t, cert["certPem"])
	require.NotEmpty(t, cert["keyPem"])

	respList, certs := doList(t, http.MethodGet, "/organisations/"+orgID+"/certificates", "")
	require.Equal(t, http.StatusOK, respList.StatusCode)
	require.Len(t, certs, 1)
	require.Equal(t, "ACTIVE", certs[0]["Status"])

	resp, revoked := doRequest(t, http.MethodPost, "/admin/institutions/"+orgID+"/certificates/"+serial+"/revoke", testAdminToken, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, "REVOKED", revoked["Status"])
	require.Equal(t, serial, revoked["SerialNumber"])

	resp, stmt := doRequest(t, http.MethodPost, "/admin/institutions/"+orgID+"/software-statements", testAdminToken, nil)
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	require.NotEmpty(t, stmt["statement"])
	require.NotEmpty(t, stmt["jti"])
}

// TestParticipants_OnlyActiveInstitutionsVisible confirma que /participants
// (usado pelos participantes) nunca mostra uma instituição fora de Active.
func TestParticipants_OnlyActiveInstitutionsVisible(t *testing.T) {
	activeName := uniqueName("Banco Ativo")
	inactiveName := uniqueName("Banco Inativo")

	_, active := doRequest(t, http.MethodPost, "/admin/institutions", testAdminToken, map[string]any{
		"organisationName": activeName,
		"status":           "Active",
	})
	activeID := active["OrganisationId"].(string)
	t.Cleanup(func() { deleteInstitution(t, activeID) })

	_, inactive := doRequest(t, http.MethodPost, "/admin/institutions", testAdminToken, map[string]any{
		"organisationName": inactiveName,
		"status":           "Inactive",
	})
	inactiveID := inactive["OrganisationId"].(string)
	t.Cleanup(func() { deleteInstitution(t, inactiveID) })

	resp, participants := doList(t, http.MethodGet, "/participants", "")
	require.Equal(t, http.StatusOK, resp.StatusCode)

	var sawActive, sawInactive bool
	for _, p := range participants {
		switch p["OrganisationId"] {
		case activeID:
			sawActive = true
		case inactiveID:
			sawInactive = true
		}
	}
	require.True(t, sawActive, "instituição Active deveria aparecer em /participants")
	require.False(t, sawInactive, "instituição Inactive não deveria aparecer em /participants")

	// Mas continua visível na listagem admin (que inclui todos os status).
	respAdmin, _, adminList := doListPage(t, http.MethodGet, "/admin/institutions", testAdminToken)
	require.Equal(t, http.StatusOK, respAdmin.StatusCode)
	var sawInactiveAdmin bool
	for _, i := range adminList {
		if i["OrganisationId"] == inactiveID {
			sawInactiveAdmin = true
		}
	}
	require.True(t, sawInactiveAdmin, "instituição Inactive deveria continuar visível em /admin/institutions")
}

func TestAdminRoutes_RequireBearerToken(t *testing.T) {
	resp, body := doRequest(t, http.MethodGet, "/admin/institutions", "", nil)
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	require.NotEmpty(t, body["errors"])

	resp, _ = doRequest(t, http.MethodGet, "/admin/institutions", "token-errado", nil)
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)

	resp, _ = doRequest(t, http.MethodGet, "/admin/institutions", testAdminToken, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode)
}

func TestPublicEndpoints_CACertificateAndJWKS(t *testing.T) {
	req, err := http.NewRequest(http.MethodGet, testServer.URL+"/ca-certificate", nil)
	require.NoError(t, err)
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	pemBytes, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Contains(t, string(pemBytes), "BEGIN CERTIFICATE")

	resp2, jwks := doRequest(t, http.MethodGet, "/jwks.json", "", nil)
	require.Equal(t, http.StatusOK, resp2.StatusCode)
	require.NotEmpty(t, jwks["keys"])
}

func TestGetOrganisation_UnknownID_ReturnsNotFound(t *testing.T) {
	resp, body := doRequest(t, http.MethodGet, "/organisations/"+uuid.NewString(), "", nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode)
	require.NotEmpty(t, body["errors"])
}

func TestMetrics_Endpoint(t *testing.T) {
	req, err := http.NewRequest(http.MethodGet, testServer.URL+"/metrics", nil)
	require.NoError(t, err)
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)

	raw, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Contains(t, string(raw), "directory_http_requests_total")
}

// TestAcceptLanguage_ChangesErrorText confirma que o mesmo erro
// (organisationId desconhecido) vem em inglês por padrão e em português
// quando Accept-Language: pt-BR é enviado.
func TestAcceptLanguage_ChangesErrorText(t *testing.T) {
	unknownID := uuid.NewString()

	_, bodyEN := doRequest(t, http.MethodGet, "/organisations/"+unknownID, "", nil)
	errsEN, _ := bodyEN["errors"].([]any)
	require.NotEmpty(t, errsEN)
	detailEN := errsEN[0].(map[string]any)["detail"]

	_, bodyPT := doRequestWithHeader(t, http.MethodGet, "/organisations/"+unknownID, "", "Accept-Language", "pt-BR", nil)
	errsPT, _ := bodyPT["errors"].([]any)
	require.NotEmpty(t, errsPT)
	detailPT := errsPT[0].(map[string]any)["detail"]

	require.Equal(t, "Institution not found", detailEN)
	require.Equal(t, "Instituição não encontrada", detailPT)
	require.NotEqual(t, detailEN, detailPT)
}

// newFakeInstitutionServer sobe um httptest.Server que faz o papel "da
// instituição" na validação funcional: um /register (DCR) que sempre
// aceita e devolve client_id, e um /jwks.json com pelo menos uma chave.
func newFakeInstitutionServer(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/register":
			_ = json.NewEncoder(w).Encode(map[string]string{"client_id": "fake-client-id"})
		case "/jwks.json":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []map[string]string{{"kty": "RSA", "kid": "fake", "use": "sig", "alg": "PS256"}},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

// TestSelfRegisterAndActivate_FullLifecycle é o teste de aceitação do
// auto-cadastro: POST /register (público, exige e-mail+senha do primeiro
// admin) -> sessão (auto-login) -> completa o cadastro (jwksUri,
// authorisation server com dcrRegistrationUri) -> POST .../activate ->
// Pending vira Active só depois que as duas checagens (DCR real + JWKS
// real) passam.
func TestSelfRegisterAndActivate_FullLifecycle(t *testing.T) {
	fakeInstitution := newFakeInstitutionServer(t)
	orgName := uniqueName("Auto Cadastro")

	orgID, sessionToken, email := selfRegister(t, orgName, map[string]any{
		"redirectUris": []string{"https://auto-cadastro.example.com/callback"},
		"roles":        []string{"ASPSP"},
	})
	verifyEmailFor(t, email)

	_, participants := doList(t, http.MethodGet, "/participants", "")
	for _, p := range participants {
		require.NotEqual(t, orgID, p["OrganisationId"], "instituição Pending não deveria aparecer em /participants")
	}

	resp, updated := doRequest(t, http.MethodPut, "/admin/institutions/"+orgID, sessionToken, map[string]any{
		"organisationName": orgName,
		"redirectUris":     []string{"https://auto-cadastro.example.com/callback"},
		"roles":            []string{"ASPSP"},
		"jwksUri":          fakeInstitution.URL + "/jwks.json",
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, "sessão do admin recém-criado deveria conseguir editar a própria instituição")
	require.Equal(t, fakeInstitution.URL+"/jwks.json", updated["JwksUri"], "jwksUri gravado via PUT precisa vir de volta na resposta")
	require.Equal(t, []any{"https://auto-cadastro.example.com/callback"}, updated["RedirectUris"], "redirectUris gravado via PUT precisa vir de volta na resposta")
	require.Equal(t, []any{"ASPSP"}, updated["Roles"], "roles gravado via PUT precisa vir de volta na resposta")

	resp, as := doRequest(t, http.MethodPost, "/admin/institutions/"+orgID+"/authorisation-servers", sessionToken, map[string]any{
		"customerFriendlyName": "AS " + orgName,
		"status":               "Active",
		"dcrRegistrationUri":   fakeInstitution.URL + "/register",
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	require.Equal(t, fakeInstitution.URL+"/register", as["DcrRegistrationUri"])

	resp, activation := doRequest(t, http.MethodPost, "/admin/institutions/"+orgID+"/activate", sessionToken, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, "Active", activation["status"])

	results, ok := activation["results"].([]any)
	require.True(t, ok)
	require.Len(t, results, 2)
	for _, raw := range results {
		item, ok := raw.(map[string]any)
		require.True(t, ok)
		require.True(t, item["passed"].(bool), "checagem %v deveria ter passado: %v", item["key"], item["detail"])
	}

	_, participants = doList(t, http.MethodGet, "/participants", "")
	var found bool
	for _, p := range participants {
		if p["OrganisationId"] == orgID {
			found = true
		}
	}
	require.True(t, found, "instituição Active deveria aparecer em /participants depois de ativada")
}

// TestSelfRegister_ActivateWithoutPrerequisites_StaysPending confirma que
// a ativação nem tenta chamada de rede se faltar pré-requisito básico
// (jwksUri/redirectUris/roles/authorisation server com dcrRegistrationUri).
func TestSelfRegister_ActivateWithoutPrerequisites_StaysPending(t *testing.T) {
	orgID, sessionToken, _ := selfRegister(t, uniqueName("Sem Prerequisito"), nil)

	resp, body := doRequest(t, http.MethodPost, "/admin/institutions/"+orgID+"/activate", sessionToken, nil)
	require.Equal(t, http.StatusUnprocessableEntity, resp.StatusCode)
	require.NotEmpty(t, body["errors"])

	resp, inst := doRequest(t, http.MethodGet, "/admin/institutions/"+orgID, sessionToken, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, "Pending", inst["Status"])
}

// TestSelfRegister_JWKSFailureKeepsInstitutionPending confirma que uma
// checagem falhando (aqui, JWKS vazio) impede a ativação mesmo com a
// outra (DCR) passando.
func TestSelfRegister_JWKSFailureKeepsInstitutionPending(t *testing.T) {
	fakeInstitution := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/register":
			_ = json.NewEncoder(w).Encode(map[string]string{"client_id": "fake-client-id"})
		case "/jwks.json":
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{}}) // vazio de propósito
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(fakeInstitution.Close)

	orgName := uniqueName("JWKS Vazio")
	orgID, sessionToken, email := selfRegister(t, orgName, map[string]any{
		"redirectUris": []string{"https://jwks-vazio.example.com/callback"},
		"roles":        []string{"ASPSP"},
	})
	verifyEmailFor(t, email)

	doRequest(t, http.MethodPut, "/admin/institutions/"+orgID, sessionToken, map[string]any{
		"organisationName": orgName,
		"redirectUris":     []string{"https://jwks-vazio.example.com/callback"},
		"roles":            []string{"ASPSP"},
		"jwksUri":          fakeInstitution.URL + "/jwks.json",
	})
	doRequest(t, http.MethodPost, "/admin/institutions/"+orgID+"/authorisation-servers", sessionToken, map[string]any{
		"customerFriendlyName": "AS " + orgName,
		"status":               "Active",
		"dcrRegistrationUri":   fakeInstitution.URL + "/register",
	})

	resp, activation := doRequest(t, http.MethodPost, "/admin/institutions/"+orgID+"/activate", sessionToken, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, "Pending", activation["status"], "uma checagem falhando não deveria ativar a instituição")
}

// TestSelfRegister_CannotActOnAnotherInstitution confirma o escopo por
// sessão: a de uma instituição não abre porta pra mexer em outra, nem
// pra ações que só o token de admin global pode fazer.
func TestSelfRegister_CannotActOnAnotherInstitution(t *testing.T) {
	_, sessionA, _ := selfRegister(t, uniqueName("Inst A"), nil)
	orgB, _, _ := selfRegister(t, uniqueName("Inst B"), nil)

	resp, _ := doRequest(t, http.MethodPut, "/admin/institutions/"+orgB, sessionA, map[string]any{"organisationName": "hackeado"})
	require.Equal(t, http.StatusForbidden, resp.StatusCode, "sessão de A não deveria conseguir editar B")

	resp, _ = doRequest(t, http.MethodPost, "/admin/institutions", sessionA, map[string]any{"organisationName": uniqueName("Direto")})
	require.Equal(t, http.StatusForbidden, resp.StatusCode, "sessão de instituição não deveria conseguir criar instituição direto")

	resp, _ = doRequest(t, http.MethodGet, "/admin/institutions", sessionA, nil)
	require.Equal(t, http.StatusForbidden, resp.StatusCode, "sessão de instituição não deveria conseguir listar todas")
}

// TestLogin_SuccessAndFailure cobre o par e-mail/senha: sucesso devolve
// uma sessão que autentica normalmente; senha errada e e-mail inexistente
// devolvem a mesma mensagem (não dá pra usar login pra descobrir e-mails
// cadastrados).
func TestLogin_SuccessAndFailure(t *testing.T) {
	orgID, _, email := selfRegister(t, uniqueName("Login"), nil)

	resp, body := doRequest(t, http.MethodPost, "/login", "", map[string]any{
		"email":    email,
		"password": testPassword,
	})
	require.Equal(t, http.StatusOK, resp.StatusCode)
	sessionToken, _ := body["sessionToken"].(string)
	require.NotEmpty(t, sessionToken)

	resp, inst := doRequest(t, http.MethodGet, "/admin/institutions/"+orgID, sessionToken, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, orgID, inst["OrganisationId"])

	resp, wrongPassBody := doRequest(t, http.MethodPost, "/login", "", map[string]any{
		"email":    email,
		"password": wrongTestPasswd,
	})
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)

	resp, unknownEmailBody := doRequest(t, http.MethodPost, "/login", "", map[string]any{
		"email":    uniqueEmail("naoexiste"),
		"password": testPassword,
	})
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)

	wrongDetail := wrongPassBody["errors"].([]any)[0].(map[string]any)["detail"]
	unknownDetail := unknownEmailBody["errors"].([]any)[0].(map[string]any)["detail"]
	require.Equal(t, wrongDetail, unknownDetail, "mensagem deveria ser igual pra não vazar quais e-mails existem")
}

// TestLogout_InvalidatesSession confirma que a sessão usada em
// POST /logout para de funcionar depois.
func TestLogout_InvalidatesSession(t *testing.T) {
	orgID, sessionToken, _ := selfRegister(t, uniqueName("Logout"), nil)

	resp, _ := doRequest(t, http.MethodPost, "/admin/logout", sessionToken, nil)
	require.Equal(t, http.StatusNoContent, resp.StatusCode)

	resp, _ = doRequest(t, http.MethodGet, "/admin/institutions/"+orgID, sessionToken, nil)
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode, "sessão encerrada não deveria autenticar mais")
}

// TestViewerRole_CanReadButNotWrite confirma o papel viewer: um segundo
// usuário criado com role=viewer consegue GET mas não PUT/POST/DELETE.
func TestViewerRole_CanReadButNotWrite(t *testing.T) {
	orgID, adminSession, _ := selfRegister(t, uniqueName("Papel Viewer"), nil)

	viewerEmail := uniqueEmail("viewer")
	resp, _ := doRequest(t, http.MethodPost, "/admin/institutions/"+orgID+"/users", adminSession, map[string]any{
		"email":    viewerEmail,
		"password": testPassword,
		"role":     "viewer",
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode)

	resp, loginBody := doRequest(t, http.MethodPost, "/login", "", map[string]any{
		"email":    viewerEmail,
		"password": testPassword,
	})
	require.Equal(t, http.StatusOK, resp.StatusCode)
	viewerSession, _ := loginBody["sessionToken"].(string)
	require.NotEmpty(t, viewerSession)

	resp, _ = doRequest(t, http.MethodGet, "/admin/institutions/"+orgID, viewerSession, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, "viewer deveria conseguir ler")

	resp, _ = doRequest(t, http.MethodPut, "/admin/institutions/"+orgID, viewerSession, map[string]any{"organisationName": "tentativa"})
	require.Equal(t, http.StatusForbidden, resp.StatusCode, "viewer não deveria conseguir escrever")
}

// TestCannotRemoveLastAdmin garante que uma instituição nunca fica sem
// nenhum usuário admin capaz de administrá-la.
func TestCannotRemoveLastAdmin(t *testing.T) {
	orgID, adminSession, _ := selfRegister(t, uniqueName("Ultimo Admin"), nil)

	respList, users := doList(t, http.MethodGet, "/admin/institutions/"+orgID+"/users", adminSession)
	require.Equal(t, http.StatusOK, respList.StatusCode)
	require.Len(t, users, 1)
	adminUserID := int64(users[0]["id"].(float64))

	resp, _ := doRequest(t, http.MethodDelete, fmt.Sprintf("/admin/institutions/%s/users/%d", orgID, adminUserID), adminSession, nil)
	require.Equal(t, http.StatusUnprocessableEntity, resp.StatusCode, "não deveria conseguir remover o último admin")
}

// TestSelfRegister_RateLimited confirma que POST /register é limitado por
// IP — sobe um Server dedicado com limite baixo (2/hora) pra não
// interferir nos outros testes, que compartilham testServer.
func TestSelfRegister_RateLimited(t *testing.T) {
	server := httpapi.NewServer(httpapi.ServerConfig{
		Store:                         testStore,
		CA:                            testCA,
		Signer:                        testSigner,
		AdminToken:                    testAdminToken,
		BaseURL:                       "http://directory-go.test",
		AllowPrivateValidationTargets: true,
		RegisterLimiter:               httpapi.NewRateLimiter(nil, "register", 2),
		LoginLimiter:                  httpapi.NewRateLimiter(nil, "login", 1000),
		PasswordResetLimiter:          httpapi.NewRateLimiter(nil, "password-reset", 1000),
		SessionTTLHours:               168,
		EmailTokenTTLHours:            24,
		Mailer:                        &capturingSender{},
		Log:                           testLog,
	})
	limited := httptest.NewServer(server.Router())
	defer limited.Close()

	register := func() int {
		body, err := json.Marshal(map[string]any{
			"organisationName": uniqueName("Rate Limit"),
			"adminEmail":       uniqueEmail("ratelimit"),
			"adminPassword":    testPassword,
		})
		require.NoError(t, err)
		req, err := http.NewRequest(http.MethodPost, limited.URL+"/register", bytes.NewReader(body))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/json")

		resp, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()

		raw, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		if resp.StatusCode == http.StatusCreated {
			var parsed map[string]any
			require.NoError(t, json.Unmarshal(raw, &parsed))
			if orgID, ok := parsed["organisationId"].(string); ok {
				t.Cleanup(func() { deleteInstitution(t, orgID) })
			}
		}
		return resp.StatusCode
	}

	require.Equal(t, http.StatusCreated, register())
	require.Equal(t, http.StatusCreated, register())
	require.Equal(t, http.StatusTooManyRequests, register(), "terceira tentativa deveria ser bloqueada (limite configurado: 2/hora)")
}

// TestEmailVerification_RequiredForActivation confirma a lacuna fechada
// nesta rodada: mesmo com todos os outros pré-requisitos prontos (DCR +
// JWKS reais), a ativação recusa (422) enquanto o e-mail do admin não
// foi confirmado — e passa a funcionar depois de GET /verify-email com o
// token capturado do "e-mail" enviado no auto-cadastro.
func TestEmailVerification_RequiredForActivation(t *testing.T) {
	fakeInstitution := newFakeInstitutionServer(t)
	orgName := uniqueName("Verificacao Email")

	orgID, sessionToken, email := selfRegister(t, orgName, map[string]any{
		"redirectUris": []string{"https://verif-email.example.com/callback"},
		"roles":        []string{"ASPSP"},
	})

	doRequest(t, http.MethodPut, "/admin/institutions/"+orgID, sessionToken, map[string]any{
		"organisationName": orgName,
		"redirectUris":     []string{"https://verif-email.example.com/callback"},
		"roles":            []string{"ASPSP"},
		"jwksUri":          fakeInstitution.URL + "/jwks.json",
	})
	doRequest(t, http.MethodPost, "/admin/institutions/"+orgID+"/authorisation-servers", sessionToken, map[string]any{
		"customerFriendlyName": "AS " + orgName,
		"status":               "Active",
		"dcrRegistrationUri":   fakeInstitution.URL + "/register",
	})

	resp, activation := doRequest(t, http.MethodPost, "/admin/institutions/"+orgID+"/activate", sessionToken, nil)
	require.Equal(t, http.StatusUnprocessableEntity, resp.StatusCode, "não deveria ativar com e-mail não verificado")
	errs, _ := activation["errors"].([]any)
	require.NotEmpty(t, errs)

	verifyEmail := testMailer.lastTo(t, email)
	token := extractToken(t, verifyEmail.Body)

	verifyReq, err := http.NewRequest(http.MethodGet, testServer.URL+"/verify-email?token="+token, nil)
	require.NoError(t, err)
	verifyResp, err := http.DefaultClient.Do(verifyReq)
	require.NoError(t, err)
	defer verifyResp.Body.Close()
	require.Equal(t, http.StatusOK, verifyResp.StatusCode)

	resp, activation = doRequest(t, http.MethodPost, "/admin/institutions/"+orgID+"/activate", sessionToken, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, "Active", activation["status"], "com e-mail verificado e os outros pré-requisitos ok, deveria ativar")
}

func TestVerifyEmail_InvalidTokenReturnsBadRequest(t *testing.T) {
	req, err := http.NewRequest(http.MethodGet, testServer.URL+"/verify-email?token=token-que-nao-existe", nil)
	require.NoError(t, err)
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
}

// TestPasswordReset_FullFlow cobre o fluxo completo: pedir redefinição,
// capturar o token do "e-mail", confirmar com senha nova, e confirmar
// que a sessão antiga foi invalidada (redefinir senha derruba sessões
// existentes) e que a senha nova já funciona no login.
func TestPasswordReset_FullFlow(t *testing.T) {
	orgID, oldSession, email := selfRegister(t, uniqueName("Reset Senha"), nil)

	resp, _ := doRequest(t, http.MethodPost, "/password-reset", "", map[string]any{"email": email})
	require.Equal(t, http.StatusAccepted, resp.StatusCode)

	resetEmail := testMailer.lastTo(t, email)
	token := extractToken(t, resetEmail.Body)

	newPassword := "brand-new-horse-battery"
	resp, _ = doRequest(t, http.MethodPost, "/password-reset/confirm", "", map[string]any{
		"token":       token,
		"newPassword": newPassword,
	})
	require.Equal(t, http.StatusNoContent, resp.StatusCode)

	resp, _ = doRequest(t, http.MethodGet, "/admin/institutions/"+orgID, oldSession, nil)
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode, "sessão anterior deveria ter sido invalidada pela redefinição de senha")

	resp, loginBody := doRequest(t, http.MethodPost, "/login", "", map[string]any{
		"email":    email,
		"password": newPassword,
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, "senha nova deveria funcionar pro login")
	require.NotEmpty(t, loginBody["sessionToken"])
}

func TestPasswordReset_UnknownEmailStillReturnsAccepted(t *testing.T) {
	resp, _ := doRequest(t, http.MethodPost, "/password-reset", "", map[string]any{"email": uniqueEmail("naoexiste")})
	require.Equal(t, http.StatusAccepted, resp.StatusCode, "não deveria vazar se o e-mail existe ou não")
}

func TestPasswordReset_ConfirmWithInvalidTokenFails(t *testing.T) {
	resp, _ := doRequest(t, http.MethodPost, "/password-reset/confirm", "", map[string]any{
		"token":       "token-que-nao-existe",
		"newPassword": "qualquer-senha-valida",
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
}

func TestOpenAPISpec_Served(t *testing.T) {
	req, err := http.NewRequest(http.MethodGet, testServer.URL+"/openapi.yaml", nil)
	require.NoError(t, err)
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)

	raw, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Contains(t, string(raw), "openapi: 3.0.3")

	// CORS liberado de propósito — o spec é feito pra ser embutido em
	// visualizadores de terceiros (Redoc, Swagger UI) rodando em outra
	// origem, como um portal de documentação.
	require.Equal(t, "*", resp.Header.Get("Access-Control-Allow-Origin"))
}
