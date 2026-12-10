-- name: CreateWebauthnCredential :one
INSERT INTO webauthn_credentials (user_id, superadmin_id, credential_id, data, name)
VALUES ($1, $2, $3, $4, $5) RETURNING *;

-- name: GetWebauthnCredentialByCredentialID :one
SELECT * FROM webauthn_credentials WHERE credential_id = $1;

-- name: ListWebauthnCredentialsByUserID :many
SELECT * FROM webauthn_credentials WHERE user_id = $1 ORDER BY created_at;

-- name: ListWebauthnCredentialsBySuperadminID :many
SELECT * FROM webauthn_credentials WHERE superadmin_id = $1 ORDER BY created_at;

-- name: UpdateWebauthnCredentialUsage :exec
UPDATE webauthn_credentials SET data = $2, last_used_at = now() WHERE id = $1;

-- name: GetWebauthnCredentialByID :one
SELECT * FROM webauthn_credentials WHERE id = $1;

-- name: DeleteWebauthnCredential :exec
DELETE FROM webauthn_credentials WHERE id = $1;

-- name: CreateWebauthnCeremony :one
INSERT INTO webauthn_ceremonies (token_hash, purpose, user_id, superadmin_id, email, session_data, expires_at)
VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING *;

-- name: GetWebauthnCeremonyByTokenHash :one
SELECT * FROM webauthn_ceremonies WHERE token_hash = $1;

-- name: MarkWebauthnCeremonyUsed :exec
UPDATE webauthn_ceremonies SET used_at = now() WHERE id = $1;
