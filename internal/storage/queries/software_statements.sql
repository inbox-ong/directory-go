-- name: CreateSoftwareStatement :one
INSERT INTO software_statements (institution_id, jti, statement, redirect_uris, roles, issued_at, expires_at)
VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING *;

-- name: ListSoftwareStatementsByInstitution :many
SELECT * FROM software_statements WHERE institution_id = $1 ORDER BY issued_at DESC;

-- name: GetSoftwareStatementByJti :one
SELECT * FROM software_statements WHERE jti = $1;

-- name: GetSoftwareStatementByID :one
SELECT * FROM software_statements WHERE id = $1;
