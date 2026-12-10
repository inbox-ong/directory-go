// DTOs de resposta — seguem o shape JSON padrão de mercado de um
// Directory of Participants, campo por campo, porque os participantes
// consomem esse contrato.
package httpapi

import (
	"time"

	"github.com/inbox-ong/directory-go/internal/domain"
)

func strOrEmpty(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func timeOrNil(t time.Time) *string {
	if t.IsZero() {
		return nil
	}
	v := t.UTC().Format(time.RFC3339)
	return &v
}

// ---- /participants — shape consumido pelos participantes ----

type ParticipantDTO struct {
	OrganisationID              string                   `json:"OrganisationId"`
	Ispb                        *string                  `json:"Ispb"`
	Status                      string                   `json:"Status"`
	OrganisationName            string                   `json:"OrganisationName"`
	CreatedOn                   *string                  `json:"CreatedOn"`
	LegalEntityName             *string                  `json:"LegalEntityName"`
	CountryOfRegistration       *string                  `json:"CountryOfRegistration"`
	CompanyRegister             *string                  `json:"CompanyRegister"`
	Tags                        any                      `json:"Tags"`
	Flags                       map[string]any           `json:"Flags"`
	Size                        any                      `json:"Size"`
	TaxRegistrationNumber       any                      `json:"TaxRegistrationNumber"`
	RegistrationNumber          *string                  `json:"RegistrationNumber"`
	RegistrationID              *string                  `json:"RegistrationId"`
	RegisteredName              *string                  `json:"RegisteredName"`
	AddressLine1                *string                  `json:"AddressLine1"`
	AddressLine2                *string                  `json:"AddressLine2"`
	City                        *string                  `json:"City"`
	Postcode                    *string                  `json:"Postcode"`
	Country                     *string                  `json:"Country"`
	ParentOrganisationReference string                   `json:"ParentOrganisationReference"`
	AuthorisationServers        []AuthorisationServerDTO `json:"AuthorisationServers"`
	OrgDomainClaims             []any                    `json:"OrgDomainClaims"`
	OrgDomainRoleClaims         []any                    `json:"OrgDomainRoleClaims"`
	JwksURI                     *string                  `json:"JwksUri"`
}

type AuthorisationServerDTO struct {
	AutoRegistrationSupported         bool             `json:"AutoRegistrationSupported"`
	AutoRegistrationNotificationHook  any              `json:"AutoRegistrationNotificationWebhook"`
	CustomerFriendlyDescription       *string          `json:"CustomerFriendlyDescription"`
	CustomerFriendlyLogoURI           *string          `json:"CustomerFriendlyLogoUri"`
	CustomerFriendlyName              string           `json:"CustomerFriendlyName"`
	DeveloperPortalURI                *string          `json:"DeveloperPortalUri"`
	TermsOfServiceURI                 *string          `json:"TermsOfServiceUri"`
	NotificationWebhook               any              `json:"NotificationWebhook"`
	Issuer                            *string          `json:"Issuer"`
	OpenIDDiscoveryDocument           *string          `json:"OpenIDDiscoveryDocument"`
	PayloadSigningCertLocationURI     *string          `json:"PayloadSigningCertLocationUri"`
	DcrRegistrationURI                *string          `json:"DcrRegistrationUri,omitempty"`
	ParentAuthorisationServerID       any              `json:"ParentAuthorisationServerId"`
	DeprecatedDate                    any              `json:"DeprecatedDate"`
	RetirementDate                    any              `json:"RetirementDate"`
	SupersededByAuthorisationServerID any              `json:"SupersededByAuthorisationServerId"`
	OmitFromEcosystem                 any              `json:"OmitFromEcosystem"`
	AuthorisationServerID             string           `json:"AuthorisationServerId"`
	OrganisationID                    string           `json:"OrganisationId"`
	NotificationWebhookAddedDate      any              `json:"NotificationWebhookAddedDate"`
	NotificationWebhookStatus         any              `json:"NotificationWebhookStatus"`
	SupportsCiba                      bool             `json:"SupportsCiba"`
	SupportsDCR                       bool             `json:"SupportsDCR"`
	SupportsRedirect                  bool             `json:"SupportsRedirect"`
	CreatedAt                         *string          `json:"CreatedAt"`
	Status                            string           `json:"Status"`
	ApiResources                      []ApiResourceDTO `json:"ApiResources"`
	AuthorisationServerCertifications []any            `json:"AuthorisationServerCertifications"`
	Flags                             []any            `json:"Flags"`
}

type ApiResourceDTO struct {
	ApiResourceID               string                    `json:"ApiResourceId"`
	ApiVersion                  string                    `json:"ApiVersion"`
	ApiFamilyID                 string                    `json:"ApiFamilyID"`
	FamilyComplete              bool                      `json:"FamilyComplete"`
	ApiCertificationURI         *string                   `json:"ApiCertificationUri"`
	CertificationStatus         string                    `json:"CertificationStatus"`
	CertificationStartDate      *string                   `json:"CertificationStartDate"`
	CertificationExpirationDate *string                   `json:"CertificationExpirationDate"`
	ApiFamilyType               string                    `json:"ApiFamilyType"`
	Status                      string                    `json:"Status"`
	ApiDiscoveryEndpoints       []ApiDiscoveryEndpointDTO `json:"ApiDiscoveryEndpoints"`
}

type ApiDiscoveryEndpointDTO struct {
	ApiDiscoveryID string `json:"ApiDiscoveryId"`
	ApiEndpoint    string `json:"ApiEndpoint"`
}

// ---- /organisations (formato "achatado", sem hierarquia aninhada) ----

type OrganisationDTO struct {
	AddressLine1          *string `json:"AddressLine1"`
	AddressLine2          *string `json:"AddressLine2"`
	City                  *string `json:"City"`
	CompanyRegister       *string `json:"CompanyRegister"`
	Country               *string `json:"Country"`
	CountryOfRegistration *string `json:"CountryOfRegistration"`
	CreatedOn             *string `json:"CreatedOn"`
	LegalEntityName       *string `json:"LegalEntityName"`
	OrganisationID        string  `json:"OrganisationId"`
	Ispb                  *string `json:"Ispb"`
	OrganisationName      string  `json:"OrganisationName"`
	// JwksURI era write-only até esta correção — PUT /admin/institutions/{id}
	// sempre aceitou jwksUri, mas nada devolvia o valor gravado, então não
	// dava pra saber se já estava configurado sem lembrar o último PUT
	// feito. Também legítimo público: é assim que outros participantes
	// validam requisições assinadas desta instituição.
	JwksURI *string `json:"JwksUri"`
	// RedirectURIs e Roles têm o mesmo histórico do JwksURI acima:
	// PUT/POST sempre aceitaram esses campos, mas nada os devolvia —
	// um console administrativo não tinha como saber (nem exibir) o
	// valor atual sem lembrar o último envio.
	RedirectURIs []string `json:"RedirectUris"`
	Roles        []string `json:"Roles"`
	// ConglomerateID é o mesmo tipo de gap — aceito em PUT desde a
	// migration 0006, nunca devolvido. Resolvido pelo handler (não por
	// toOrganisationDTO, que não tem acesso ao Store) do id interno pro
	// id público do conglomerado.
	ConglomerateID                            *string `json:"ConglomerateId"`
	ParentOrganisationReference               string  `json:"ParentOrganisationReference"`
	Postcode                                  *string `json:"Postcode"`
	RegisteredName                            *string `json:"RegisteredName"`
	RegistrationID                            *string `json:"RegistrationId"`
	RegistrationNumber                        *string `json:"RegistrationNumber"`
	RequiresParticipantTermsAndConditionsSign bool    `json:"RequiresParticipantTermsAndConditionsSigning"`
	Size                                      any     `json:"Size"`
	Status                                    string  `json:"Status"`
	Tags                                      any     `json:"Tags"`
}

// ---- Certificados e software statements ----

type CertificateDTO struct {
	SerialNumber string  `json:"SerialNumber"`
	SubjectDN    string  `json:"SubjectDN"`
	Status       string  `json:"Status"`
	Origin       string  `json:"Origin"`
	Purpose      string  `json:"Purpose"`
	IssuedAt     *string `json:"IssuedAt"`
	RevokedAt    *string `json:"RevokedAt,omitempty"`
}

type SoftwareStatementDTO struct {
	ID        int64   `json:"Id"`
	Jti       string  `json:"Jti"`
	IssuedAt  *string `json:"IssuedAt"`
	ExpiresAt *string `json:"ExpiresAt"`
	Expired   bool    `json:"Expired"`
}

// ---- Conversões domínio -> DTO ----

func toApiDiscoveryEndpointDTO(e domain.ApiDiscoveryEndpoint) ApiDiscoveryEndpointDTO {
	return ApiDiscoveryEndpointDTO{ApiDiscoveryID: e.ApiDiscoveryID, ApiEndpoint: e.ApiEndpoint}
}

func toApiResourceDTO(r domain.ApiResource, endpoints []domain.ApiDiscoveryEndpoint) ApiResourceDTO {
	eps := make([]ApiDiscoveryEndpointDTO, len(endpoints))
	for i, e := range endpoints {
		eps[i] = toApiDiscoveryEndpointDTO(e)
	}
	return ApiResourceDTO{
		ApiResourceID:               r.ApiResourceID,
		ApiVersion:                  r.ApiVersion,
		ApiFamilyID:                 r.ApiResourceID,
		FamilyComplete:              r.FamilyComplete,
		ApiCertificationURI:         r.ApiCertificationURI,
		CertificationStatus:         r.CertificationStatus,
		CertificationStartDate:      r.CertificationStartDate,
		CertificationExpirationDate: r.CertificationExpiration,
		ApiFamilyType:               r.ApiFamilyType,
		Status:                      r.Status,
		ApiDiscoveryEndpoints:       eps,
	}
}

func toAuthorisationServerDTO(as domain.AuthorisationServer, orgID string, resources []ApiResourceDTO) AuthorisationServerDTO {
	return AuthorisationServerDTO{
		AutoRegistrationSupported:         as.AutoRegistrationSupported,
		CustomerFriendlyDescription:       as.CustomerFriendlyDescription,
		CustomerFriendlyLogoURI:           as.CustomerFriendlyLogoURI,
		CustomerFriendlyName:              as.CustomerFriendlyName,
		DeveloperPortalURI:                as.DeveloperPortalURI,
		TermsOfServiceURI:                 as.TermsOfServiceURI,
		Issuer:                            as.Issuer,
		OpenIDDiscoveryDocument:           as.OpenIDDiscoveryDocument,
		PayloadSigningCertLocationURI:     as.PayloadSigningCertLocation,
		DcrRegistrationURI:                as.DcrRegistrationURI,
		AuthorisationServerID:             as.AuthorisationServerID,
		OrganisationID:                    orgID,
		SupportsCiba:                      as.SupportsCiba,
		SupportsDCR:                       as.SupportsDCR,
		SupportsRedirect:                  as.SupportsRedirect,
		CreatedAt:                         timeOrNil(as.CreatedAt),
		Status:                            as.Status,
		ApiResources:                      resources,
		AuthorisationServerCertifications: []any{},
		Flags:                             []any{},
	}
}

func toOrganisationDTO(i domain.Institution) OrganisationDTO {
	return OrganisationDTO{
		AddressLine1:                i.AddressLine1,
		AddressLine2:                i.AddressLine2,
		City:                        i.City,
		CompanyRegister:             i.CompanyRegister,
		Country:                     i.Country,
		CountryOfRegistration:       i.CountryOfRegistration,
		CreatedOn:                   timeOrNil(i.CreatedOn),
		LegalEntityName:             i.LegalEntityName,
		OrganisationID:              i.OrganisationID,
		Ispb:                        i.Ispb,
		OrganisationName:            i.OrganisationName,
		JwksURI:                     i.JwksURI,
		RedirectURIs:                i.RedirectURIs,
		Roles:                       i.Roles,
		ParentOrganisationReference: strOrEmpty(i.ParentOrgReference),
		Postcode:                    i.Postcode,
		RegisteredName:              i.RegisteredName,
		RegistrationID:              i.RegistrationID,
		RegistrationNumber:          i.RegistrationNumber,
		Status:                      string(i.Status),
	}
}

func toParticipantDTO(i domain.Institution, servers []AuthorisationServerDTO) ParticipantDTO {
	return ParticipantDTO{
		OrganisationID:              i.OrganisationID,
		Ispb:                        i.Ispb,
		Status:                      string(i.Status),
		OrganisationName:            i.OrganisationName,
		CreatedOn:                   timeOrNil(i.CreatedOn),
		LegalEntityName:             i.LegalEntityName,
		CountryOfRegistration:       i.CountryOfRegistration,
		CompanyRegister:             i.CompanyRegister,
		Flags:                       map[string]any{},
		RegistrationNumber:          i.RegistrationNumber,
		RegistrationID:              i.RegistrationID,
		RegisteredName:              i.RegisteredName,
		AddressLine1:                i.AddressLine1,
		AddressLine2:                i.AddressLine2,
		City:                        i.City,
		Postcode:                    i.Postcode,
		Country:                     i.Country,
		ParentOrganisationReference: strOrEmpty(i.ParentOrgReference),
		AuthorisationServers:        servers,
		OrgDomainClaims:             []any{},
		OrgDomainRoleClaims:         []any{},
		JwksURI:                     i.JwksURI,
	}
}

func toCertificateDTO(c domain.OrganisationCertificate) CertificateDTO {
	var revoked *string
	if c.RevokedAt != nil {
		v := c.RevokedAt.UTC().Format(time.RFC3339)
		revoked = &v
	}
	return CertificateDTO{
		SerialNumber: c.SerialNumber,
		SubjectDN:    c.SubjectDN,
		Status:       string(c.Status),
		Origin:       string(c.Origin),
		Purpose:      string(c.Purpose),
		IssuedAt:     timeOrNil(c.IssuedAt),
		RevokedAt:    revoked,
	}
}

func toSoftwareStatementDTO(s domain.SoftwareStatement) SoftwareStatementDTO {
	return SoftwareStatementDTO{
		ID:        s.ID,
		Jti:       s.Jti,
		IssuedAt:  timeOrNil(s.IssuedAt),
		ExpiresAt: timeOrNil(s.ExpiresAt),
		Expired:   s.IsExpired(),
	}
}
