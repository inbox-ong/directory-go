-- name: CreateApiResource :one
INSERT INTO api_resources (
    api_resource_id, authorisation_server_id, api_family_type, api_version,
    family_complete, api_certification_uri, certification_status,
    certification_start_date, certification_expiration_date, status
) VALUES (
    $1, $2, $3, $4, $5, $6, $7, $8, $9, $10
) RETURNING *;

-- name: GetApiResourceByID :one
SELECT * FROM api_resources WHERE id = $1;

-- name: GetApiResourceByPublicID :one
SELECT * FROM api_resources WHERE api_resource_id = $1;

-- name: ListApiResourcesByAuthorisationServer :many
SELECT * FROM api_resources WHERE authorisation_server_id = $1 ORDER BY api_family_type;

-- name: ListApiResourcesByFamilyForInstitution :many
SELECT ar.* FROM api_resources ar
JOIN authorisation_servers a ON a.id = ar.authorisation_server_id
WHERE a.institution_id = $1 AND ar.api_family_type = $2;

-- name: UpdateApiResource :one
UPDATE api_resources SET
    api_family_type = $2,
    api_version = $3,
    family_complete = $4,
    api_certification_uri = $5,
    certification_status = $6,
    certification_start_date = $7,
    certification_expiration_date = $8,
    status = $9,
    updated_at = now()
WHERE id = $1
RETURNING *;

-- name: DeleteApiResource :exec
DELETE FROM api_resources WHERE id = $1;
