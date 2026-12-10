-- name: CreateAuthorisationServer :one
INSERT INTO authorisation_servers (
    authorisation_server_id, institution_id, customer_friendly_name,
    customer_friendly_description, customer_friendly_logo_uri, developer_portal_uri,
    terms_of_service_uri, issuer, open_id_discovery_document, payload_signing_cert_location,
    status, auto_registration_supported, supports_redirect, supports_dcr, supports_ciba,
    dcr_registration_uri
) VALUES (
    $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16
) RETURNING *;

-- name: GetAuthorisationServerByID :one
SELECT * FROM authorisation_servers WHERE id = $1;

-- name: GetAuthorisationServerByPublicID :one
SELECT * FROM authorisation_servers WHERE authorisation_server_id = $1;

-- name: ListAuthorisationServersByInstitution :many
SELECT * FROM authorisation_servers WHERE institution_id = $1 ORDER BY customer_friendly_name;

-- name: UpdateAuthorisationServer :one
UPDATE authorisation_servers SET
    customer_friendly_name = $2,
    customer_friendly_description = $3,
    customer_friendly_logo_uri = $4,
    developer_portal_uri = $5,
    terms_of_service_uri = $6,
    issuer = $7,
    open_id_discovery_document = $8,
    payload_signing_cert_location = $9,
    status = $10,
    auto_registration_supported = $11,
    supports_redirect = $12,
    supports_dcr = $13,
    supports_ciba = $14,
    dcr_registration_uri = $15,
    updated_at = now()
WHERE id = $1
RETURNING *;

-- name: DeleteAuthorisationServer :exec
DELETE FROM authorisation_servers WHERE id = $1;
