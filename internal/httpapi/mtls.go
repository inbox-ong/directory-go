package httpapi

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"net/http"
	"net/url"

	"github.com/inbox-ong/directory-go/internal/i18n"
)

// clientCertHeader é onde o nginx repassa o certificado de cliente mTLS
// capturado na conexão TLS ($ssl_client_escaped_cert), quando presente
// — só é confiável porque o app não é alcançável a não ser através do
// nginx (ver notas de deploy no README). Sem essa garantia de rede,
// qualquer chamador poderia forjar este header.
const clientCertHeader = "X-SSL-Client-Cert"

// clientCertThumbprint lê e decodifica o certificado de cliente desta
// request (se algum foi apresentado) e devolve seu thumbprint SHA-256
// em hex — mesma codificação de hashCredential, pra ficar consistente
// com o resto do esquema de credenciais do serviço.
func clientCertThumbprint(r *http.Request) (string, bool) {
	escaped := r.Header.Get(clientCertHeader)
	if escaped == "" {
		return "", false
	}
	pemStr, err := url.QueryUnescape(escaped)
	if err != nil {
		return "", false
	}
	block, _ := pem.Decode([]byte(pemStr))
	if block == nil {
		return "", false
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", false
	}
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:]), true
}

// requireClientCertIfMandated é chamada nos três pontos de emissão de
// credencial (login, auto-cadastro, credencial de serviço). Devolve o
// thumbprint do certificado apresentado (nil se nenhum foi apresentado
// e a flag está desligada) pra ser gravado junto da credencial nova —
// gravar mesmo com a flag desligada garante que ligar
// DIRECTORY_REQUIRE_MTLS_BINDING mais tarde não invalide quem já vinha
// apresentando certificado por conta própria.
func (s *Server) requireClientCertIfMandated(w http.ResponseWriter, r *http.Request) (thumbprint *string, ok bool) {
	if tp, present := clientCertThumbprint(r); present {
		return &tp, true
	}
	if s.requireMTLSBinding {
		writeError(w, r, http.StatusBadRequest, "INVALID_PARAMETER", i18n.MsgMTLSCertificateRequired)
		return nil, false
	}
	return nil, true
}

// enforceMTLSBinding é chamada dentro de requireInstitutionOrAdminToken
// depois de resolver uma sessão de usuário ou credencial de serviço.
// bound é o thumbprint gravado no momento da emissão (nil se aquela
// credencial nunca foi vinculada a um certificado). Se bound != nil, a
// request TEM que apresentar o mesmo certificado — isto vale sempre,
// independente do estado atual de DIRECTORY_REQUIRE_MTLS_BINDING: uma
// vez vinculada, a credencial exige o certificado até ser rotacionada.
// Credenciais nunca vinculadas (bound == nil) passam livremente — a
// flag só rege exigência em emissões NOVAS, nunca invalida
// retroativamente o que já existe.
func enforceMTLSBinding(w http.ResponseWriter, r *http.Request, bound *string) bool {
	if bound == nil {
		return true
	}
	presented, ok := clientCertThumbprint(r)
	if !ok || presented != *bound {
		writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", i18n.MsgInvalidToken)
		return false
	}
	return true
}
