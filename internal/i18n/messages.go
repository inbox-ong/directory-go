package i18n

// ---- Títulos, um por código de erro estável ----

const (
	titleInternalError        MessageKey = "title.internal_error"
	titleNotFound             MessageKey = "title.not_found"
	titleInvalidParameter     MessageKey = "title.invalid_parameter"
	titleInvalidBody          MessageKey = "title.invalid_body"
	titleUnauthorized         MessageKey = "title.unauthorized"
	titleForbidden            MessageKey = "title.forbidden"
	titleMissingPrerequisites MessageKey = "title.missing_prerequisites"
	titleRateLimited          MessageKey = "title.rate_limited"
	titleServiceUnavailable   MessageKey = "title.service_unavailable"
)

var titleKeyByCode = map[string]MessageKey{
	"INTERNAL_ERROR":        titleInternalError,
	"NOT_FOUND":             titleNotFound,
	"INVALID_PARAMETER":     titleInvalidParameter,
	"INVALID_BODY":          titleInvalidBody,
	"UNAUTHORIZED":          titleUnauthorized,
	"FORBIDDEN":             titleForbidden,
	"MISSING_PREREQUISITES": titleMissingPrerequisites,
	"RATE_LIMITED":          titleRateLimited,
	"SERVICE_UNAVAILABLE":   titleServiceUnavailable,
}

// ---- Mensagens de detalhe — uma chave por texto distinto que já
// existia como literal nos handlers antes deste pacote existir, mais as
// novas de auth multiusuário. ----

const (
	MsgActivatePrereqBasic               MessageKey = "activate.prereq_basic"
	MsgActivatePrereqDcr                 MessageKey = "activate.prereq_dcr"
	MsgFailListAuthServers               MessageKey = "fail.list_auth_servers"
	MsgFailActivateInstitution           MessageKey = "fail.activate_institution"
	MsgFailIssueCertificate              MessageKey = "fail.issue_certificate"
	MsgFailSaveCertificate               MessageKey = "fail.save_certificate"
	MsgCertificateNotFound               MessageKey = "not_found.certificate"
	MsgFailQueryCertificate              MessageKey = "fail.query_certificate"
	MsgCertificateNotFoundForInstitution MessageKey = "not_found.certificate_for_institution"
	MsgFailRevokeCertificate             MessageKey = "fail.revoke_certificate"
	MsgSoftwareStatementNeedsRedirectURI MessageKey = "prereq.software_statement_redirect_uri"
	MsgSoftwareStatementNeedsRole        MessageKey = "prereq.software_statement_role"
	MsgFailSignSoftwareStatement         MessageKey = "fail.sign_software_statement"
	MsgFailSaveSoftwareStatement         MessageKey = "fail.save_software_statement"
	MsgFailQueryDirectory                MessageKey = "fail.query_directory"
	MsgFailQueryCertificates             MessageKey = "fail.query_certificates"
	MsgFailQuerySoftwareStatements       MessageKey = "fail.query_software_statements"
	MsgInstitutionNotFound               MessageKey = "not_found.institution"
	MsgTooManyRegistrations              MessageKey = "rate_limit.registrations"
	MsgTooManyLoginAttempts              MessageKey = "rate_limit.login_attempts"
	MsgOrganisationNameRequired          MessageKey = "required.organisation_name"
	MsgFailGenerateCredential            MessageKey = "fail.generate_credential"
	MsgFailRegisterInstitution           MessageKey = "fail.register_institution"
	MsgOnlyAdminCanCreateDirectly        MessageKey = "forbidden.only_admin_create_directly"
	MsgOrganisationIDMustBeUUID          MessageKey = "invalid.organisation_id_uuid"
	MsgFailCreateInstitution             MessageKey = "fail.create_institution"
	MsgOnlyAdminCanListAll               MessageKey = "forbidden.only_admin_list_all"
	MsgFailListInstitutions              MessageKey = "fail.list_institutions"
	MsgFailListAuditLog                  MessageKey = "fail.list_audit_log"
	MsgFailUpdateInstitution             MessageKey = "fail.update_institution"
	MsgFailDeleteInstitution             MessageKey = "fail.delete_institution"
	MsgMalformedJSON                     MessageKey = "invalid.malformed_json"
	MsgFailQueryInstitution              MessageKey = "fail.query_institution"
	MsgCustomerFriendlyNameRequired      MessageKey = "required.customer_friendly_name"
	MsgFailCreateAuthServer              MessageKey = "fail.create_auth_server"
	MsgFailUpdateAuthServer              MessageKey = "fail.update_auth_server"
	MsgFailDeleteAuthServer              MessageKey = "fail.delete_auth_server"
	MsgApiFamilyTypeAndVersionRequired   MessageKey = "required.api_family_type_and_version"
	MsgFailCreateApiResource             MessageKey = "fail.create_api_resource"
	MsgFailUpdateApiResource             MessageKey = "fail.update_api_resource"
	MsgFailDeleteApiResource             MessageKey = "fail.delete_api_resource"
	MsgApiEndpointRequired               MessageKey = "required.api_endpoint"
	MsgFailCreateDiscoveryEndpoint       MessageKey = "fail.create_discovery_endpoint"
	MsgDiscoveryEndpointNotFound         MessageKey = "not_found.discovery_endpoint"
	MsgFailUpdateDiscoveryEndpoint       MessageKey = "fail.update_discovery_endpoint"
	MsgFailDeleteDiscoveryEndpoint       MessageKey = "fail.delete_discovery_endpoint"
	MsgFailQueryDiscoveryEndpoint        MessageKey = "fail.query_discovery_endpoint"
	MsgAuthServerNotFound                MessageKey = "not_found.auth_server"
	MsgFailQueryAuthServer               MessageKey = "fail.query_auth_server"
	MsgApiResourceNotFound               MessageKey = "not_found.api_resource"
	MsgFailQueryApiResource              MessageKey = "fail.query_api_resource"
	MsgMissingAuthHeader                 MessageKey = "unauthorized.missing_header"
	MsgInvalidToken                      MessageKey = "unauthorized.invalid_token"
	MsgOnlyOwnInstitution                MessageKey = "forbidden.only_own_institution"

	// Auth multiusuário (parte C)
	MsgAdminEmailRequired            MessageKey = "required.admin_email"
	MsgAdminPasswordRequired         MessageKey = "required.admin_password"
	MsgPasswordTooShort              MessageKey = "invalid.password_too_short"
	MsgEmailAlreadyRegistered        MessageKey = "invalid.email_already_registered"
	MsgInvalidCredentials            MessageKey = "unauthorized.invalid_credentials"
	MsgFailHashPassword              MessageKey = "fail.hash_password"
	MsgFailCreateSession             MessageKey = "fail.create_session"
	MsgFailAuthenticate              MessageKey = "fail.authenticate"
	MsgInvalidRole                   MessageKey = "invalid.role"
	MsgCannotRemoveLastAdmin         MessageKey = "invalid.cannot_remove_last_admin"
	MsgUserNotFound                  MessageKey = "not_found.user"
	MsgFailCreateUser                MessageKey = "fail.create_user"
	MsgFailListUsers                 MessageKey = "fail.list_users"
	MsgFailDeleteUser                MessageKey = "fail.delete_user"
	MsgFailGenerateServiceCredential MessageKey = "fail.generate_service_credential"
	MsgOnlyAdminRoleCanWrite         MessageKey = "forbidden.only_admin_role_can_write"

	// Verificação de e-mail e "esqueci minha senha"
	MsgEmailNotVerified          MessageKey = "prereq.email_not_verified"
	MsgInvalidOrExpiredToken     MessageKey = "invalid.token_invalid_or_expired"
	MsgTokenRequired             MessageKey = "required.token"
	MsgEmailRequired             MessageKey = "required.email"
	MsgNewPasswordRequired       MessageKey = "required.new_password"
	MsgFailCreateToken           MessageKey = "fail.create_token"
	MsgFailSendEmail             MessageKey = "fail.send_email"
	MsgFailVerifyEmail           MessageKey = "fail.verify_email"
	MsgFailResetPassword         MessageKey = "fail.reset_password"
	MsgTooManyPasswordResetTries MessageKey = "rate_limit.password_reset"

	// Vínculo de token a certificado mTLS (RFC 8705)
	MsgMTLSCertificateRequired MessageKey = "invalid.mtls_certificate_required"

	// Conglomerados
	MsgConglomerateNameRequired MessageKey = "required.conglomerate_name"
	MsgConglomerateNotFound     MessageKey = "not_found.conglomerate"
	MsgFailCreateConglomerate   MessageKey = "fail.create_conglomerate"
	MsgFailQueryConglomerate    MessageKey = "fail.query_conglomerate"
	MsgFailListConglomerates    MessageKey = "fail.list_conglomerates"
	MsgFailUpdateConglomerate   MessageKey = "fail.update_conglomerate"
	MsgFailDeleteConglomerate   MessageKey = "fail.delete_conglomerate"
	MsgInvalidConglomerateID    MessageKey = "invalid.conglomerate_id"

	// Superadmin (login real, além do token fixo)
	MsgFailCreateSuperadmin MessageKey = "fail.create_superadmin"

	// Domain claims
	MsgDomainClaimDomainRequired MessageKey = "required.domain_claim_domain"
	MsgDomainClaimNotFound       MessageKey = "not_found.domain_claim"
	MsgFailCreateDomainClaim     MessageKey = "fail.create_domain_claim"
	MsgFailListDomainClaims      MessageKey = "fail.list_domain_claims"
	MsgFailRevokeDomainClaim     MessageKey = "fail.revoke_domain_claim"
	MsgDomainClaimAlreadyActive  MessageKey = "invalid.domain_claim_already_active"

	// Authority claims
	MsgAuthorityClaimFunctionRequired MessageKey = "required.authority_claim_function"
	MsgAuthorityClaimNotFound         MessageKey = "not_found.authority_claim"
	MsgFailCreateAuthorityClaim       MessageKey = "fail.create_authority_claim"
	MsgFailListAuthorityClaims        MessageKey = "fail.list_authority_claims"
	MsgFailRevokeAuthorityClaim       MessageKey = "fail.revoke_authority_claim"
	MsgInvalidDomainClaimID           MessageKey = "invalid.domain_claim_id"
	MsgInvalidSoftwareStatementID     MessageKey = "invalid.software_statement_id"

	// Contatos de notificação
	MsgNotificationContactNameRequired  MessageKey = "required.notification_contact_name"
	MsgNotificationContactEmailRequired MessageKey = "required.notification_contact_email"
	MsgNotificationContactNotFound      MessageKey = "not_found.notification_contact"
	MsgFailCreateNotificationContact    MessageKey = "fail.create_notification_contact"
	MsgFailListNotificationContacts     MessageKey = "fail.list_notification_contacts"
	MsgFailDeleteNotificationContact    MessageKey = "fail.delete_notification_contact"

	// Upload de certificado externo
	MsgCertificatePEMRequired    MessageKey = "required.certificate_pem"
	MsgInvalidCertificatePEM     MessageKey = "invalid.certificate_pem"
	MsgInvalidCertificatePurpose MessageKey = "invalid.certificate_purpose"

	// Webhooks
	MsgWebhookTargetURLRequired  MessageKey = "required.webhook_target_url"
	MsgWebhookEventTypesRequired MessageKey = "required.webhook_event_types"
	MsgWebhookInvalidEventType   MessageKey = "invalid.webhook_event_type"
	MsgWebhookNotFound           MessageKey = "not_found.webhook"
	MsgFailCreateWebhook         MessageKey = "fail.create_webhook"
	MsgFailListWebhooks          MessageKey = "fail.list_webhooks"
	MsgFailDeleteWebhook         MessageKey = "fail.delete_webhook"

	MsgSuperAdminHasNoOwnInstitution MessageKey = "invalid.superadmin_has_no_own_institution"

	// Perfil próprio (GET /me, POST /me/password)
	MsgNoProfileForCredential  MessageKey = "invalid.no_profile_for_credential"
	MsgCurrentPasswordRequired MessageKey = "required.current_password"
	MsgInvalidCurrentPassword  MessageKey = "unauthorized.invalid_current_password"
	MsgFailChangePassword      MessageKey = "fail.change_password"

	// Passkeys (WebAuthn)
	MsgWebauthnNotConfigured        MessageKey = "unavailable.webauthn_not_configured"
	MsgFailWebauthnBegin            MessageKey = "fail.webauthn_begin"
	MsgFailWebauthnFinish           MessageKey = "fail.webauthn_finish"
	MsgWebauthnCeremonyInvalid      MessageKey = "invalid.webauthn_ceremony"
	MsgWebauthnCredentialNotFound   MessageKey = "not_found.webauthn_credential"
	MsgFailListWebauthnCredentials  MessageKey = "fail.list_webauthn_credentials"
	MsgFailDeleteWebauthnCredential MessageKey = "fail.delete_webauthn_credential"
)

var catalog = map[Locale]map[MessageKey]string{
	LocaleEN: {
		titleInternalError:        "Internal error",
		titleNotFound:             "Resource not found",
		titleInvalidParameter:     "Invalid parameter",
		titleInvalidBody:          "Invalid body",
		titleUnauthorized:         "Unauthorized",
		titleForbidden:            "Access denied",
		titleMissingPrerequisites: "Missing prerequisites",
		titleRateLimited:          "Rate limit exceeded",
		titleServiceUnavailable:   "Service unavailable",

		MsgActivatePrereqBasic:               "Set redirectUris, roles and jwksUri before activating",
		MsgActivatePrereqDcr:                 "Register at least one authorisation server with dcrRegistrationUri before activating",
		MsgFailListAuthServers:               "Failed to query authorisation servers",
		MsgFailActivateInstitution:           "Failed to activate institution",
		MsgFailIssueCertificate:              "Failed to issue certificate",
		MsgFailSaveCertificate:               "Failed to save certificate",
		MsgCertificateNotFound:               "Certificate not found",
		MsgFailQueryCertificate:              "Failed to query certificate",
		MsgCertificateNotFoundForInstitution: "Certificate not found for this institution",
		MsgFailRevokeCertificate:             "Failed to revoke certificate",
		MsgSoftwareStatementNeedsRedirectURI: "Register at least one redirectUri before issuing a software statement",
		MsgSoftwareStatementNeedsRole:        "Register at least one role before issuing a software statement",
		MsgFailSignSoftwareStatement:         "Failed to sign software statement",
		MsgFailSaveSoftwareStatement:         "Failed to save software statement",
		MsgFailQueryDirectory:                "Failed to query the directory",
		MsgFailQueryCertificates:             "Failed to query certificates",
		MsgFailQuerySoftwareStatements:       "Failed to query software statements",
		MsgInstitutionNotFound:               "Institution not found",
		MsgTooManyRegistrations:              "Too many registrations from this origin — try again later",
		MsgTooManyLoginAttempts:              "Too many login attempts from this origin — try again later",
		MsgOrganisationNameRequired:          "organisationName is required",
		MsgFailGenerateCredential:            "Failed to generate credential",
		MsgFailRegisterInstitution:           "Failed to register institution",
		MsgOnlyAdminCanCreateDirectly:        "Only the admin token can create institutions directly — use POST /register for self-registration",
		MsgOrganisationIDMustBeUUID:          "organisationId must be a valid UUID",
		MsgFailCreateInstitution:             "Failed to create institution",
		MsgOnlyAdminCanListAll:               "Only the admin token can list all institutions",
		MsgFailListInstitutions:              "Failed to list institutions",
		MsgFailListAuditLog:                  "Failed to list audit log",
		MsgFailUpdateInstitution:             "Failed to update institution",
		MsgFailDeleteInstitution:             "Failed to delete institution",
		MsgMalformedJSON:                     "Malformed JSON: %s",
		MsgFailQueryInstitution:              "Failed to query institution",
		MsgCustomerFriendlyNameRequired:      "customerFriendlyName is required",
		MsgFailCreateAuthServer:              "Failed to create authorisation server",
		MsgFailUpdateAuthServer:              "Failed to update authorisation server",
		MsgFailDeleteAuthServer:              "Failed to delete authorisation server",
		MsgApiFamilyTypeAndVersionRequired:   "apiFamilyType and apiVersion are required",
		MsgFailCreateApiResource:             "Failed to create api resource",
		MsgFailUpdateApiResource:             "Failed to update api resource",
		MsgFailDeleteApiResource:             "Failed to delete api resource",
		MsgApiEndpointRequired:               "apiEndpoint is required",
		MsgFailCreateDiscoveryEndpoint:       "Failed to create discovery endpoint",
		MsgDiscoveryEndpointNotFound:         "Discovery endpoint not found",
		MsgFailUpdateDiscoveryEndpoint:       "Failed to update discovery endpoint",
		MsgFailDeleteDiscoveryEndpoint:       "Failed to delete discovery endpoint",
		MsgFailQueryDiscoveryEndpoint:        "Failed to query discovery endpoint",
		MsgAuthServerNotFound:                "Authorisation server not found",
		MsgFailQueryAuthServer:               "Failed to query authorisation server",
		MsgApiResourceNotFound:               "Api resource not found",
		MsgFailQueryApiResource:              "Failed to query api resource",
		MsgMissingAuthHeader:                 "Missing Authorization: Bearer <token> header",
		MsgInvalidToken:                      "Invalid token",
		MsgOnlyOwnInstitution:                "You can only manage your own institution",

		MsgAdminEmailRequired:            "adminEmail is required",
		MsgAdminPasswordRequired:         "adminPassword is required",
		MsgPasswordTooShort:              "Password must be at least 12 characters",
		MsgEmailAlreadyRegistered:        "Email already registered",
		MsgInvalidCredentials:            "Invalid email or password",
		MsgFailHashPassword:              "Failed to process password",
		MsgFailCreateSession:             "Failed to create session",
		MsgFailAuthenticate:              "Failed to authenticate",
		MsgInvalidRole:                   "role must be \"admin\" or \"viewer\"",
		MsgCannotRemoveLastAdmin:         "Cannot remove the last admin of an institution",
		MsgUserNotFound:                  "User not found",
		MsgFailCreateUser:                "Failed to create user",
		MsgFailListUsers:                 "Failed to list users",
		MsgFailDeleteUser:                "Failed to delete user",
		MsgFailGenerateServiceCredential: "Failed to generate service credential",
		MsgOnlyAdminRoleCanWrite:         "Your account has read-only access",

		MsgEmailNotVerified:          "Verify your email before activating — check your inbox for the verification link",
		MsgInvalidOrExpiredToken:     "Invalid or expired token",
		MsgTokenRequired:             "token is required",
		MsgEmailRequired:             "email is required",
		MsgNewPasswordRequired:       "newPassword is required",
		MsgFailCreateToken:           "Failed to create token",
		MsgFailSendEmail:             "Failed to send email",
		MsgFailVerifyEmail:           "Failed to verify email",
		MsgFailResetPassword:         "Failed to reset password",
		MsgTooManyPasswordResetTries: "Too many password reset attempts from this origin — try again later",

		MsgMTLSCertificateRequired: "A client mTLS certificate is required to issue this credential",

		MsgConglomerateNameRequired: "name is required",
		MsgConglomerateNotFound:     "Conglomerate not found",
		MsgFailCreateConglomerate:   "Failed to create conglomerate",
		MsgFailQueryConglomerate:    "Failed to query conglomerate",
		MsgFailListConglomerates:    "Failed to list conglomerates",
		MsgFailUpdateConglomerate:   "Failed to update conglomerate",
		MsgFailDeleteConglomerate:   "Failed to delete conglomerate",
		MsgInvalidConglomerateID:    "conglomerateId does not match any known conglomerate",

		MsgFailCreateSuperadmin: "Failed to create superadmin",

		MsgDomainClaimDomainRequired: "domain is required",
		MsgDomainClaimNotFound:       "Domain claim not found",
		MsgFailCreateDomainClaim:     "Failed to create domain claim",
		MsgFailListDomainClaims:      "Failed to list domain claims",
		MsgFailRevokeDomainClaim:     "Failed to revoke domain claim",
		MsgDomainClaimAlreadyActive:  "This institution already has an active claim for this domain",

		MsgAuthorityClaimFunctionRequired: "function is required",
		MsgAuthorityClaimNotFound:         "Authority claim not found",
		MsgFailCreateAuthorityClaim:       "Failed to create authority claim",
		MsgFailListAuthorityClaims:        "Failed to list authority claims",
		MsgFailRevokeAuthorityClaim:       "Failed to revoke authority claim",
		MsgInvalidDomainClaimID:           "domainClaimId does not match any known domain claim for this institution",
		MsgInvalidSoftwareStatementID:     "softwareStatementId does not match any known software statement for this institution",

		MsgNotificationContactNameRequired:  "name is required",
		MsgNotificationContactEmailRequired: "email is required",
		MsgNotificationContactNotFound:      "Notification contact not found",
		MsgFailCreateNotificationContact:    "Failed to create notification contact",
		MsgFailListNotificationContacts:     "Failed to list notification contacts",
		MsgFailDeleteNotificationContact:    "Failed to delete notification contact",

		MsgCertificatePEMRequired:    "certPem is required",
		MsgInvalidCertificatePEM:     "certPem is not a valid X.509 certificate",
		MsgInvalidCertificatePurpose: "purpose must be \"transport\" or \"signing\"",

		MsgWebhookTargetURLRequired:  "targetUrl is required",
		MsgWebhookEventTypesRequired: "eventTypes must have at least one entry",
		MsgWebhookInvalidEventType:   "eventTypes contains an unknown event type",
		MsgWebhookNotFound:           "Webhook subscription not found",
		MsgFailCreateWebhook:         "Failed to create webhook subscription",
		MsgFailListWebhooks:          "Failed to list webhook subscriptions",
		MsgFailDeleteWebhook:         "Failed to delete webhook subscription",

		MsgSuperAdminHasNoOwnInstitution: "The global admin token does not represent a single institution",

		MsgNoProfileForCredential:  "This credential has no personal profile (bootstrap token or service credential)",
		MsgCurrentPasswordRequired: "currentPassword is required",
		MsgInvalidCurrentPassword:  "Current password is incorrect",
		MsgFailChangePassword:      "Failed to change password",

		MsgWebauthnNotConfigured:        "Passkey login is not configured on this instance",
		MsgFailWebauthnBegin:            "Failed to start the passkey ceremony",
		MsgFailWebauthnFinish:           "Failed to complete the passkey ceremony",
		MsgWebauthnCeremonyInvalid:      "Invalid or expired passkey ceremony",
		MsgWebauthnCredentialNotFound:   "Passkey not found",
		MsgFailListWebauthnCredentials:  "Failed to list passkeys",
		MsgFailDeleteWebauthnCredential: "Failed to remove passkey",
	},
	LocalePTBR: {
		titleInternalError:        "Erro interno",
		titleNotFound:             "Recurso não encontrado",
		titleInvalidParameter:     "Parâmetro inválido",
		titleInvalidBody:          "Corpo inválido",
		titleUnauthorized:         "Não autorizado",
		titleForbidden:            "Acesso negado",
		titleMissingPrerequisites: "Pré-requisitos ausentes",
		titleRateLimited:          "Limite de tentativas excedido",
		titleServiceUnavailable:   "Serviço indisponível",

		MsgActivatePrereqBasic:               "Cadastre redirectUris, roles e jwksUri antes de ativar",
		MsgActivatePrereqDcr:                 "Cadastre ao menos uma authorisation server com dcrRegistrationUri antes de ativar",
		MsgFailListAuthServers:               "Falha ao consultar authorisation servers",
		MsgFailActivateInstitution:           "Falha ao ativar instituição",
		MsgFailIssueCertificate:              "Falha ao emitir certificado",
		MsgFailSaveCertificate:               "Falha ao gravar certificado",
		MsgCertificateNotFound:               "Certificado não encontrado",
		MsgFailQueryCertificate:              "Falha ao consultar certificado",
		MsgCertificateNotFoundForInstitution: "Certificado não encontrado pra esta instituição",
		MsgFailRevokeCertificate:             "Falha ao revogar certificado",
		MsgSoftwareStatementNeedsRedirectURI: "Cadastre ao menos um redirectUri antes de emitir um software statement",
		MsgSoftwareStatementNeedsRole:        "Cadastre ao menos um role antes de emitir um software statement",
		MsgFailSignSoftwareStatement:         "Falha ao assinar software statement",
		MsgFailSaveSoftwareStatement:         "Falha ao gravar software statement",
		MsgFailQueryDirectory:                "Falha ao consultar o diretório",
		MsgFailQueryCertificates:             "Falha ao consultar certificados",
		MsgFailQuerySoftwareStatements:       "Falha ao consultar software statements",
		MsgInstitutionNotFound:               "Instituição não encontrada",
		MsgTooManyRegistrations:              "Muitos cadastros a partir desta origem — tente novamente mais tarde",
		MsgTooManyLoginAttempts:              "Muitas tentativas de login a partir desta origem — tente novamente mais tarde",
		MsgOrganisationNameRequired:          "organisationName é obrigatório",
		MsgFailGenerateCredential:            "Falha ao gerar credencial",
		MsgFailRegisterInstitution:           "Falha ao cadastrar instituição",
		MsgOnlyAdminCanCreateDirectly:        "Somente o token de administrador pode criar instituições diretamente — use POST /register pra auto-cadastro",
		MsgOrganisationIDMustBeUUID:          "organisationId precisa ser um UUID válido",
		MsgFailCreateInstitution:             "Falha ao criar instituição",
		MsgOnlyAdminCanListAll:               "Somente o token de administrador pode listar todas as instituições",
		MsgFailListInstitutions:              "Falha ao listar instituições",
		MsgFailListAuditLog:                  "Falha ao listar log de auditoria",
		MsgFailUpdateInstitution:             "Falha ao atualizar instituição",
		MsgFailDeleteInstitution:             "Falha ao remover instituição",
		MsgMalformedJSON:                     "JSON malformado: %s",
		MsgFailQueryInstitution:              "Falha ao consultar instituição",
		MsgCustomerFriendlyNameRequired:      "customerFriendlyName é obrigatório",
		MsgFailCreateAuthServer:              "Falha ao criar authorisation server",
		MsgFailUpdateAuthServer:              "Falha ao atualizar authorisation server",
		MsgFailDeleteAuthServer:              "Falha ao remover authorisation server",
		MsgApiFamilyTypeAndVersionRequired:   "apiFamilyType e apiVersion são obrigatórios",
		MsgFailCreateApiResource:             "Falha ao criar api resource",
		MsgFailUpdateApiResource:             "Falha ao atualizar api resource",
		MsgFailDeleteApiResource:             "Falha ao remover api resource",
		MsgApiEndpointRequired:               "apiEndpoint é obrigatório",
		MsgFailCreateDiscoveryEndpoint:       "Falha ao criar discovery endpoint",
		MsgDiscoveryEndpointNotFound:         "Discovery endpoint não encontrado",
		MsgFailUpdateDiscoveryEndpoint:       "Falha ao atualizar discovery endpoint",
		MsgFailDeleteDiscoveryEndpoint:       "Falha ao remover discovery endpoint",
		MsgFailQueryDiscoveryEndpoint:        "Falha ao consultar discovery endpoint",
		MsgAuthServerNotFound:                "Authorisation server não encontrado",
		MsgFailQueryAuthServer:               "Falha ao consultar authorisation server",
		MsgApiResourceNotFound:               "Api resource não encontrado",
		MsgFailQueryApiResource:              "Falha ao consultar api resource",
		MsgMissingAuthHeader:                 "Cabeçalho Authorization: Bearer <token> ausente",
		MsgInvalidToken:                      "Token inválido",
		MsgOnlyOwnInstitution:                "Você só pode gerenciar a própria instituição",

		MsgAdminEmailRequired:            "adminEmail é obrigatório",
		MsgAdminPasswordRequired:         "adminPassword é obrigatório",
		MsgPasswordTooShort:              "A senha precisa ter pelo menos 12 caracteres",
		MsgEmailAlreadyRegistered:        "E-mail já cadastrado",
		MsgInvalidCredentials:            "E-mail ou senha inválidos",
		MsgFailHashPassword:              "Falha ao processar senha",
		MsgFailCreateSession:             "Falha ao criar sessão",
		MsgFailAuthenticate:              "Falha ao autenticar",
		MsgInvalidRole:                   "role precisa ser \"admin\" ou \"viewer\"",
		MsgCannotRemoveLastAdmin:         "Não é possível remover o último admin de uma instituição",
		MsgUserNotFound:                  "Usuário não encontrado",
		MsgFailCreateUser:                "Falha ao criar usuário",
		MsgFailListUsers:                 "Falha ao listar usuários",
		MsgFailDeleteUser:                "Falha ao remover usuário",
		MsgFailGenerateServiceCredential: "Falha ao gerar credencial de serviço",
		MsgOnlyAdminRoleCanWrite:         "Sua conta tem acesso só de leitura",

		MsgEmailNotVerified:          "Verifique seu e-mail antes de ativar — confira sua caixa de entrada pelo link de verificação",
		MsgInvalidOrExpiredToken:     "Token inválido ou expirado",
		MsgTokenRequired:             "token é obrigatório",
		MsgEmailRequired:             "email é obrigatório",
		MsgNewPasswordRequired:       "newPassword é obrigatório",
		MsgFailCreateToken:           "Falha ao gerar token",
		MsgFailSendEmail:             "Falha ao enviar e-mail",
		MsgFailVerifyEmail:           "Falha ao verificar e-mail",
		MsgFailResetPassword:         "Falha ao redefinir senha",
		MsgTooManyPasswordResetTries: "Muitas tentativas de redefinição de senha a partir desta origem — tente novamente mais tarde",

		MsgMTLSCertificateRequired: "É necessário apresentar um certificado de cliente mTLS para emitir esta credencial",

		MsgConglomerateNameRequired: "name é obrigatório",
		MsgConglomerateNotFound:     "Conglomerado não encontrado",
		MsgFailCreateConglomerate:   "Falha ao criar conglomerado",
		MsgFailQueryConglomerate:    "Falha ao consultar conglomerado",
		MsgFailListConglomerates:    "Falha ao listar conglomerados",
		MsgFailUpdateConglomerate:   "Falha ao atualizar conglomerado",
		MsgFailDeleteConglomerate:   "Falha ao remover conglomerado",
		MsgInvalidConglomerateID:    "conglomerateId não corresponde a nenhum conglomerado conhecido",

		MsgFailCreateSuperadmin: "Falha ao criar superadmin",

		MsgDomainClaimDomainRequired: "domain é obrigatório",
		MsgDomainClaimNotFound:       "Domain claim não encontrado",
		MsgFailCreateDomainClaim:     "Falha ao criar domain claim",
		MsgFailListDomainClaims:      "Falha ao listar domain claims",
		MsgFailRevokeDomainClaim:     "Falha ao revogar domain claim",
		MsgDomainClaimAlreadyActive:  "Esta instituição já tem um claim ativo pra este domínio",

		MsgAuthorityClaimFunctionRequired: "function é obrigatório",
		MsgAuthorityClaimNotFound:         "Authority claim não encontrado",
		MsgFailCreateAuthorityClaim:       "Falha ao criar authority claim",
		MsgFailListAuthorityClaims:        "Falha ao listar authority claims",
		MsgFailRevokeAuthorityClaim:       "Falha ao revogar authority claim",
		MsgInvalidDomainClaimID:           "domainClaimId não corresponde a nenhum domain claim conhecido desta instituição",
		MsgInvalidSoftwareStatementID:     "softwareStatementId não corresponde a nenhum software statement conhecido desta instituição",

		MsgNotificationContactNameRequired:  "name é obrigatório",
		MsgNotificationContactEmailRequired: "email é obrigatório",
		MsgNotificationContactNotFound:      "Contato de notificação não encontrado",
		MsgFailCreateNotificationContact:    "Falha ao criar contato de notificação",
		MsgFailListNotificationContacts:     "Falha ao listar contatos de notificação",
		MsgFailDeleteNotificationContact:    "Falha ao remover contato de notificação",

		MsgCertificatePEMRequired:    "certPem é obrigatório",
		MsgInvalidCertificatePEM:     "certPem não é um certificado X.509 válido",
		MsgInvalidCertificatePurpose: "purpose precisa ser \"transport\" ou \"signing\"",

		MsgWebhookTargetURLRequired:  "targetUrl é obrigatório",
		MsgWebhookEventTypesRequired: "eventTypes precisa ter pelo menos um item",
		MsgWebhookInvalidEventType:   "eventTypes contém um tipo de evento desconhecido",
		MsgWebhookNotFound:           "Assinatura de webhook não encontrada",
		MsgFailCreateWebhook:         "Falha ao criar assinatura de webhook",
		MsgFailListWebhooks:          "Falha ao listar assinaturas de webhook",
		MsgFailDeleteWebhook:         "Falha ao remover assinatura de webhook",

		MsgSuperAdminHasNoOwnInstitution: "O token global de admin não representa uma instituição específica",

		MsgNoProfileForCredential:  "Esta credencial não tem perfil pessoal (token de bootstrap ou credencial de serviço)",
		MsgCurrentPasswordRequired: "currentPassword é obrigatório",
		MsgInvalidCurrentPassword:  "Senha atual incorreta",
		MsgFailChangePassword:      "Falha ao trocar senha",

		MsgWebauthnNotConfigured:        "Login por chave de acesso não está configurado nesta instância",
		MsgFailWebauthnBegin:            "Falha ao iniciar a cerimônia de chave de acesso",
		MsgFailWebauthnFinish:           "Falha ao concluir a cerimônia de chave de acesso",
		MsgWebauthnCeremonyInvalid:      "Cerimônia de chave de acesso inválida ou expirada",
		MsgWebauthnCredentialNotFound:   "Chave de acesso não encontrada",
		MsgFailListWebauthnCredentials:  "Falha ao listar chaves de acesso",
		MsgFailDeleteWebauthnCredential: "Falha ao remover chave de acesso",
	},
}
