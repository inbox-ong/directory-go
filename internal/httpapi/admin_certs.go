package httpapi

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/inbox-ong/directory-go/internal/domain"
	"github.com/inbox-ong/directory-go/internal/i18n"
	"github.com/inbox-ong/directory-go/internal/pki"
)

const softwareStatementTTL = time.Hour

// issuedCertificateResponse é a única resposta em que a chave privada
// aparece — nunca é persistida, nunca é devolvida de novo depois desta
// chamada (show-once).
type issuedCertificateResponse struct {
	SerialNumber string `json:"serialNumber"`
	SubjectDN    string `json:"subjectDn"`
	CertPEM      string `json:"certPem"`
	KeyPEM       string `json:"keyPem"`
	Purpose      string `json:"purpose"`
}

// POST /admin/institutions/{institutionID}/certificates
// resolveCertificatePurpose valida o valor de "purpose" recebido (vazio
// vira o default "transport" — a maioria das instituições emite/envia
// transporte com muito mais frequência que assinatura).
func resolveCertificatePurpose(w http.ResponseWriter, r *http.Request, raw string) (domain.CertificatePurpose, bool) {
	switch domain.CertificatePurpose(raw) {
	case "":
		return domain.CertPurposeTransport, true
	case domain.CertPurposeTransport, domain.CertPurposeSigning:
		return domain.CertificatePurpose(raw), true
	default:
		writeError(w, r, http.StatusBadRequest, "INVALID_PARAMETER", i18n.MsgInvalidCertificatePurpose)
		return "", false
	}
}

func (s *Server) handleIssueCertificate(w http.ResponseWriter, r *http.Request) {
	inst, ok := s.findInstitutionByID(w, r, "institutionID")
	if !ok {
		return
	}
	if !requireCanWrite(w, r) {
		return
	}

	// O corpo é opcional aqui — "purpose" ausente vira "transport". Só
	// tenta decodificar se algo foi de fato enviado, pra não quebrar
	// clientes que já chamam este endpoint sem corpo nenhum.
	var body struct {
		Purpose string `json:"purpose"`
	}
	raw, _ := io.ReadAll(r.Body)
	_ = r.Body.Close()
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, &body); err != nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_BODY", i18n.MsgMalformedJSON, err.Error())
			return
		}
	}
	purpose, ok := resolveCertificatePurpose(w, r, body.Purpose)
	if !ok {
		return
	}

	issued, err := s.ca.IssueCertificate(r.Context(), inst.OrganisationName, inst.OrganisationName)
	if err != nil {
		s.log.Error("emitindo certificado", "institution", inst.OrganisationID, "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailIssueCertificate)
		return
	}

	if _, err := s.store.CreateOrganisationCertificate(r.Context(), inst.ID, pki.NormalizeSerial(issued.Serial), issued.SubjectDN, issued.CertPEM, domain.CertificateOriginDirectoryCA, purpose); err != nil {
		s.log.Error("gravando certificado", "institution", inst.OrganisationID, "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailSaveCertificate)
		return
	}

	certificatesIssuedTotal.Inc()
	s.audit(r.Context(), actorDescription(r), EventCertificateIssued, &inst.ID, map[string]any{
		"organisationId": inst.OrganisationID,
		"serial":         issued.Serial,
		"purpose":        string(purpose),
	})
	s.dispatchEvent(r.Context(), inst.ID, EventCertificateIssued, map[string]any{
		"organisationId": inst.OrganisationID,
		"serialNumber":   issued.Serial,
		"origin":         string(domain.CertificateOriginDirectoryCA),
		"purpose":        string(purpose),
	})

	writeJSON(w, http.StatusCreated, issuedCertificateResponse{
		SerialNumber: issued.Serial,
		SubjectDN:    issued.SubjectDN,
		CertPEM:      issued.CertPEM,
		KeyPEM:       issued.KeyPEM,
		Purpose:      string(purpose),
	})
}

type uploadCertificateRequest struct {
	CertPEM string `json:"certPem"`
	Purpose string `json:"purpose"`
}

// POST /admin/institutions/{institutionID}/certificates/upload — pra
// produção real, onde a instituição já tem sua própria CA e só precisa
// registrar o certificado público no Directory. Diferença chave pro
// POST .../certificates de cima: nenhuma chave privada é recebida nem
// devolvida — o certificado já existe, quem tem a chave é a
// instituição. Serial number e subject DN vêm do próprio certificado,
// não são gerados aqui.
func (s *Server) handleUploadCertificate(w http.ResponseWriter, r *http.Request) {
	inst, ok := s.findInstitutionByID(w, r, "institutionID")
	if !ok {
		return
	}
	if !requireCanWrite(w, r) {
		return
	}

	var req uploadCertificateRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.CertPEM == "" {
		writeError(w, r, http.StatusBadRequest, "INVALID_PARAMETER", i18n.MsgCertificatePEMRequired)
		return
	}
	purpose, ok := resolveCertificatePurpose(w, r, req.Purpose)
	if !ok {
		return
	}

	block, _ := pem.Decode([]byte(req.CertPEM))
	if block == nil {
		writeError(w, r, http.StatusBadRequest, "INVALID_PARAMETER", i18n.MsgInvalidCertificatePEM)
		return
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "INVALID_PARAMETER", i18n.MsgInvalidCertificatePEM)
		return
	}

	serial := pki.NormalizeSerial(cert.SerialNumber.Text(16))
	created, err := s.store.CreateOrganisationCertificate(r.Context(), inst.ID, serial, cert.Subject.String(), req.CertPEM, domain.CertificateOriginUploaded, purpose)
	if err != nil {
		s.log.Error("gravando certificado enviado", "institution", inst.OrganisationID, "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailSaveCertificate)
		return
	}

	certificatesIssuedTotal.Inc()
	s.audit(r.Context(), actorDescription(r), "certificate.uploaded", &inst.ID, map[string]any{
		"organisationId": inst.OrganisationID,
		"serial":         serial,
		"purpose":        string(purpose),
	})
	s.dispatchEvent(r.Context(), inst.ID, EventCertificateIssued, map[string]any{
		"organisationId": inst.OrganisationID,
		"serialNumber":   serial,
		"origin":         string(domain.CertificateOriginUploaded),
		"purpose":        string(purpose),
	})
	writeJSON(w, http.StatusCreated, toCertificateDTO(created))
}

// POST /admin/institutions/{institutionID}/certificates/{serialNumber}/revoke
// — {serialNumber} é o único identificador de certificado devolvido ao
// cliente (issuedCertificateResponse/CertificateDTO nunca expõem o id
// interno do banco).
func (s *Server) handleRevokeCertificate(w http.ResponseWriter, r *http.Request) {
	inst, ok := s.findInstitutionByID(w, r, "institutionID")
	if !ok {
		return
	}
	if !requireCanWrite(w, r) {
		return
	}

	serial := pki.NormalizeSerial(chi.URLParam(r, "serialNumber"))
	cert, err := s.store.GetOrganisationCertificateBySerial(r.Context(), serial)
	if err != nil {
		if isNotFound(err) {
			writeError(w, r, http.StatusNotFound, "NOT_FOUND", i18n.MsgCertificateNotFound)
			return
		}
		s.log.Error("buscando certificado", "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailQueryCertificate)
		return
	}

	revoked, err := s.store.RevokeOrganisationCertificate(r.Context(), cert.ID, inst.ID)
	if err != nil {
		if isNotFound(err) {
			writeError(w, r, http.StatusNotFound, "NOT_FOUND", i18n.MsgCertificateNotFoundForInstitution)
			return
		}
		s.log.Error("revogando certificado", "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailRevokeCertificate)
		return
	}

	s.audit(r.Context(), actorDescription(r), EventCertificateRevoked, &inst.ID, map[string]any{
		"organisationId": inst.OrganisationID,
		"serial":         serial,
	})
	s.dispatchEvent(r.Context(), inst.ID, EventCertificateRevoked, map[string]any{
		"organisationId": inst.OrganisationID,
		"serialNumber":   serial,
	})
	writeJSON(w, http.StatusOK, toCertificateDTO(revoked))
}

// POST /admin/institutions/{institutionID}/software-statements — emite um
// software statement (JWT assinado pelo Diretório) que a instituição
// apresenta a um transmissor pra se autorregistrar via DCR (RFC 7591).
// Curto de propósito (1h) — é pra ser resgatado logo, não guardado.
func (s *Server) handleIssueSoftwareStatement(w http.ResponseWriter, r *http.Request) {
	inst, ok := s.findInstitutionByID(w, r, "institutionID")
	if !ok {
		return
	}
	if !requireCanWrite(w, r) {
		return
	}

	if len(inst.RedirectURIs) == 0 {
		writeError(w, r, http.StatusUnprocessableEntity, "INVALID_PARAMETER", i18n.MsgSoftwareStatementNeedsRedirectURI)
		return
	}
	if len(inst.Roles) == 0 {
		writeError(w, r, http.StatusUnprocessableEntity, "INVALID_PARAMETER", i18n.MsgSoftwareStatementNeedsRole)
		return
	}

	jti := uuid.NewString()
	issuedAt := time.Now()
	expiresAt := issuedAt.Add(softwareStatementTTL)

	claims := map[string]any{
		"iss":            s.baseURL,
		"jti":            jti,
		"sub":            inst.OrganisationID,
		"participant_id": inst.OrganisationID,
		"software_id":    inst.OrganisationID,
		"org_name":       inst.OrganisationName,
		"redirect_uris":  inst.RedirectURIs,
		"roles":          inst.Roles,
		"iat":            issuedAt.Unix(),
		"exp":            expiresAt.Unix(),
	}

	token, err := s.signer.Sign(r.Context(), claims)
	if err != nil {
		s.log.Error("assinando software statement", "institution", inst.OrganisationID, "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailSignSoftwareStatement)
		return
	}

	if _, err := s.store.CreateSoftwareStatement(r.Context(), domain.SoftwareStatement{
		InstitutionID: inst.ID,
		Jti:           jti,
		Statement:     token,
		RedirectURIs:  inst.RedirectURIs,
		Roles:         inst.Roles,
		IssuedAt:      issuedAt,
		ExpiresAt:     expiresAt,
	}); err != nil {
		s.log.Error("gravando software statement", "error", err)
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", i18n.MsgFailSaveSoftwareStatement)
		return
	}

	s.audit(r.Context(), actorDescription(r), "software_statement.issued", &inst.ID, map[string]any{
		"organisationId": inst.OrganisationID,
		"jti":            jti,
	})

	// Show-once: o JWT em si só aparece nesta resposta. A listagem pública
	// (GET .../softwarestatements) devolve só metadados.
	writeJSON(w, http.StatusCreated, map[string]any{
		"jti":       jti,
		"statement": token,
		"issuedAt":  issuedAt.UTC().Format(time.RFC3339),
		"expiresAt": expiresAt.UTC().Format(time.RFC3339),
	})
}
