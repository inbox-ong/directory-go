-- name: CreateInstitution :one
INSERT INTO institutions (
    organisation_id, ispb, organisation_name, status, legal_entity_name,
    country_of_registration, company_register, registration_number, registration_id,
    registered_name, address_line1, address_line2, city, postcode, country,
    parent_org_reference, redirect_uris, roles, jwks_uri, admin_credential_hash
) VALUES (
    $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20
) RETURNING *;

-- name: GetInstitutionByID :one
SELECT * FROM institutions WHERE id = $1;

-- name: GetInstitutionByOrganisationID :one
SELECT * FROM institutions WHERE organisation_id = $1;

-- name: GetInstitutionByCredentialHash :one
-- Usada pelo middleware de auth pra resolver o token Bearer de uma
-- instituição auto-cadastrada (ver internal/httpapi/middleware.go).
SELECT * FROM institutions WHERE admin_credential_hash = $1;

-- name: SetInstitutionCredentialHash :one
-- Gera/rotaciona a credencial de serviço de uma instituição — separado
-- de UpdateInstitution de propósito, pra um PUT comum nunca conseguir
-- apagar/trocar a credencial sem querer. cert_thumbprint vem junto
-- porque um certificado só faz sentido vinculado à credencial que ele
-- protege — rotacionar uma sempre rotaciona o vínculo da outra.
UPDATE institutions SET
    admin_credential_hash = $2,
    service_credential_cert_thumbprint_sha256 = $3,
    updated_at = now()
WHERE id = $1 RETURNING *;

-- name: ListInstitutions :many
SELECT * FROM institutions ORDER BY organisation_name;

-- name: ListActiveInstitutions :many
SELECT * FROM institutions WHERE status = 'Active' ORDER BY organisation_name;

-- name: ListInstitutionsPage :many
-- $1 = busca (vazio = sem filtro, por nome ou organisationId), $2 =
-- limit, $3 = offset. Usado por GET /admin/institutions (superadmin) —
-- mesmo idioma de "parâmetro vazio = sem filtro" já usado em
-- ListAuditLog.
SELECT * FROM institutions
WHERE ($1::text = '' OR organisation_name ILIKE '%' || $1 || '%' OR organisation_id ILIKE '%' || $1 || '%')
ORDER BY organisation_name
LIMIT $2 OFFSET $3;

-- name: CountInstitutionsFiltered :one
SELECT count(*) FROM institutions
WHERE ($1::text = '' OR organisation_name ILIKE '%' || $1 || '%' OR organisation_id ILIKE '%' || $1 || '%');

-- name: UpdateInstitution :one
UPDATE institutions SET
    organisation_name = $2,
    status = $3,
    legal_entity_name = $4,
    country_of_registration = $5,
    company_register = $6,
    registration_number = $7,
    registration_id = $8,
    registered_name = $9,
    address_line1 = $10,
    address_line2 = $11,
    city = $12,
    postcode = $13,
    country = $14,
    parent_org_reference = $15,
    redirect_uris = $16,
    roles = $17,
    jwks_uri = $18,
    ispb = $19,
    updated_at = now()
WHERE id = $1
RETURNING *;

-- name: DeleteInstitution :exec
DELETE FROM institutions WHERE id = $1;
