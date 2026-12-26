package httpapi

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/inbox-ong/directory-go/internal/domain"
	"github.com/inbox-ong/directory-go/internal/i18n"
)

const (
	validationTimeout      = 10 * time.Second
	validationMaxBodyBytes = 1 << 20 // 1MB — não vale ler resposta arbitrariamente grande só pra achar um client_id/JWK Set
	selfTestStatementTTL   = 5 * time.Minute
)

type validationCheckResult struct {
	Key    string `json:"key"`
	Label  string `json:"label"`
	Passed bool   `json:"passed"`
	Detail string `json:"detail"`
}

// POST /admin/institutions/{institutionID}/activate — validação funcional
// de verdade: prova, com chamadas de saída reais (não só olhando o que o
// cadastro alega), que a instituição implementa DCR (RFC 7591) no
// endpoint que informou e que o jwksUri informado responde de verdade.
// Só ativa (Pending -> Active) se as duas passarem (checagens síncronas,
// reexecutável livremente, sem cooldown/lockout, já que só reverifica
// capacidade alegada). O endpoint de DCR é um campo explícito (ver
// domain.AuthorisationServer.DcrRegistrationURI), não inferido de um path
// fixo do Open Finance Brasil, e as chamadas de saída passam pela guarda
// de SSRF (ssrf.go).
func (s *Server) handleActivateInstitution(w http.ResponseWriter, r *http.Request) {
	inst, ok := s.findInstitutionByID(w, r, "institutionID")
	if !ok {
		return
	}
	if !requireCanWrite(w, r) {
		return
	}
	if !requireVerifiedEmail(w, r) {
		return
	}

	if len(inst.RedirectURIs) == 0 || len(inst.Roles) == 0 || inst.JwksURI == nil || *inst.JwksURI == "" {
		writeError(w, r, http.StatusUnprocessableEntity, "MISSING_PREREQUISITES", i18n.MsgActivatePrereqBasic)
		return
	}

	dcrURL, err := s.findDcrRegistrationURI(r.Context(), inst.ID)
	if err != nil {
		s.log.Error("buscando authorisation servers pra ativação", "institution", inst.OrganisationID, "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailListAuthServers)
		return
	}
	if dcrURL == "" {
		writeError(w, r, http.StatusUnprocessableEntity, "MISSING_PREREQUISITES", i18n.MsgActivatePrereqDcr)
		return
	}

	results := []validationCheckResult{
		s.checkDCR(r.Context(), inst, dcrURL),
		s.checkJWKS(r.Context(), *inst.JwksURI),
	}

	allPassed := true
	for _, res := range results {
		result := "fail"
		if res.Passed {
			result = "pass"
		} else {
			allPassed = false
		}
		activationChecksTotal.WithLabelValues(res.Key, result).Inc()
	}

	if allPassed {
		inst.Status = domain.StatusActive
		updated, err := s.store.UpdateInstitution(r.Context(), inst)
		if err != nil {
			s.log.Error("ativando instituição", "institution", inst.OrganisationID, "error", err)
			writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailActivateInstitution)
			return
		}
		inst = updated
		s.audit(r.Context(), actorDescription(r), EventInstitutionActivated, &inst.ID, map[string]any{
			"organisationId":   inst.OrganisationID,
			"organisationName": inst.OrganisationName,
		})
		s.dispatchEvent(r.Context(), inst.ID, EventInstitutionActivated, map[string]any{
			"organisationId":   inst.OrganisationID,
			"organisationName": inst.OrganisationName,
		})
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"status":  string(inst.Status),
		"results": results,
	})
}

func (s *Server) findDcrRegistrationURI(ctx context.Context, institutionID int64) (string, error) {
	servers, err := s.store.ListAuthorisationServersByInstitution(ctx, institutionID)
	if err != nil {
		return "", err
	}
	for _, as := range servers {
		if as.DcrRegistrationURI != nil && *as.DcrRegistrationURI != "" {
			return *as.DcrRegistrationURI, nil
		}
	}
	return "", nil
}

// checkDCR prova, com uma chamada mTLS real, que dcrURL implementa DCR
// (RFC 7591): monta um software statement de curta duração assinado pelo
// próprio Diretório, apresenta o certificado de auto-teste (emitido pela
// mesma CA — pki.CA.EnsureSelfTestCertificate) como client cert, e espera
// de volta um client_id.
func (s *Server) checkDCR(ctx context.Context, inst domain.Institution, dcrURL string) validationCheckResult {
	result := validationCheckResult{Key: "dcr", Label: "Registro dinâmico de client (DCR)"}

	certPEM, keyPEM, err := s.ca.EnsureSelfTestCertificate(ctx)
	if err != nil {
		result.Detail = fmt.Sprintf("Falha interna preparando certificado de auto-teste: %v", err)
		return result
	}
	cert, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		result.Detail = fmt.Sprintf("Falha interna carregando certificado de auto-teste: %v", err)
		return result
	}

	jti := uuid.NewString()
	issuedAt := time.Now()
	statement, err := s.signer.Sign(ctx, map[string]any{
		"iss":            s.baseURL,
		"jti":            jti,
		"sub":            inst.OrganisationID,
		"participant_id": inst.OrganisationID,
		"software_id":    inst.OrganisationID,
		"org_name":       inst.OrganisationName,
		"redirect_uris":  inst.RedirectURIs,
		"roles":          inst.Roles,
		"iat":            issuedAt.Unix(),
		"exp":            issuedAt.Add(selfTestStatementTTL).Unix(),
	})
	if err != nil {
		result.Detail = fmt.Sprintf("Falha interna assinando software statement de teste: %v", err)
		return result
	}

	// InsecureSkipVerify de propósito: esta checagem prova que O
	// DIRETÓRIO sabe se apresentar como client mTLS, não que confiamos na
	// identidade do servidor de teste do lado da instituição (que pode
	// nem ter um certificado emitido por uma CA pública ainda — é
	// exatamente o tipo de coisa que uma instituição recém-cadastrada
	// ainda está configurando).
	client := s.validationHTTPClient(&tls.Config{
		Certificates:       []tls.Certificate{cert},
		InsecureSkipVerify: true, //nolint:gosec
	})

	body, _ := json.Marshal(map[string]string{"software_statement": statement})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, dcrURL, strings.NewReader(string(body)))
	if err != nil {
		result.Detail = fmt.Sprintf("URL de DCR inválida: %v", err)
		return result
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		result.Detail = fmt.Sprintf("Não consegui conectar em %s: %v", dcrURL, err)
		return result
	}
	defer func() { _ = resp.Body.Close() }()

	raw, _ := io.ReadAll(io.LimitReader(resp.Body, validationMaxBodyBytes))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		result.Detail = fmt.Sprintf("%s respondeu %d", dcrURL, resp.StatusCode)
		return result
	}

	var parsed struct {
		ClientID string `json:"client_id"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil || parsed.ClientID == "" {
		result.Detail = "Resposta não trouxe client_id — endpoint não parece implementar DCR (RFC 7591)"
		return result
	}

	result.Passed = true
	result.Detail = fmt.Sprintf("Registrado com client_id=%s", parsed.ClientID)
	return result
}

// checkJWKS confirma que jwksURI responde com um JWK Set de verdade
// (pelo menos uma chave) — o resto do ecossistema depende disso pra
// verificar respostas assinadas desta
// instituição.
func (s *Server) checkJWKS(ctx context.Context, jwksURI string) validationCheckResult {
	result := validationCheckResult{Key: "jwks", Label: "JWKS alcançável"}

	// TLS padrão aqui (tlsConfig nil) — jwksUri é servido como qualquer
	// outro endpoint público, sem razão pra pular verificação de
	// certificado como no check de DCR.
	client := s.validationHTTPClient(nil)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, jwksURI, nil)
	if err != nil {
		result.Detail = fmt.Sprintf("jwksUri inválida: %v", err)
		return result
	}

	resp, err := client.Do(req)
	if err != nil {
		result.Detail = fmt.Sprintf("Não consegui conectar em %s: %v", jwksURI, err)
		return result
	}
	defer func() { _ = resp.Body.Close() }()

	raw, _ := io.ReadAll(io.LimitReader(resp.Body, validationMaxBodyBytes))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		result.Detail = fmt.Sprintf("%s respondeu %d", jwksURI, resp.StatusCode)
		return result
	}

	var parsed struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil || len(parsed.Keys) == 0 {
		result.Detail = "Resposta não é um JWK Set com ao menos uma chave"
		return result
	}

	result.Passed = true
	result.Detail = fmt.Sprintf("%d chave(s) encontrada(s)", len(parsed.Keys))
	return result
}

// validationHTTPClient monta um cliente HTTP com a guarda de SSRF
// (ssrf.go) já aplicada. tlsConfig nil usa verificação de certificado
// padrão.
func (s *Server) validationHTTPClient(tlsConfig *tls.Config) *http.Client {
	dialer := &net.Dialer{Timeout: validationTimeout}
	transport := &http.Transport{
		DialContext:     guardedDialContext(dialer.DialContext, s.allowPrivateValidationTargets),
		TLSClientConfig: tlsConfig,
	}
	return &http.Client{
		Timeout:   validationTimeout,
		Transport: transport,
		CheckRedirect: func(_ *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return fmt.Errorf("redirect demais")
			}
			return nil
		},
	}
}
