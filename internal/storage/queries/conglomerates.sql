-- name: CreateConglomerate :one
INSERT INTO conglomerates (conglomerate_id, name) VALUES ($1, $2) RETURNING *;

-- name: GetConglomerateByPublicID :one
SELECT * FROM conglomerates WHERE conglomerate_id = $1;

-- name: GetConglomerateByID :one
SELECT * FROM conglomerates WHERE id = $1;

-- name: ListConglomerates :many
SELECT * FROM conglomerates ORDER BY name;

-- name: UpdateConglomerate :one
UPDATE conglomerates SET name = $2, updated_at = now() WHERE id = $1 RETURNING *;

-- name: DeleteConglomerate :exec
DELETE FROM conglomerates WHERE id = $1;

-- name: SetInstitutionConglomerate :one
UPDATE institutions SET conglomerate_id = $2, updated_at = now() WHERE id = $1 RETURNING *;

-- name: ListInstitutionsByConglomerate :many
SELECT * FROM institutions WHERE conglomerate_id = $1 ORDER BY organisation_name;
