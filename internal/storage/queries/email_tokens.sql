-- name: CreateEmailToken :one
INSERT INTO email_tokens (user_id, superadmin_id, purpose, token_hash, expires_at)
VALUES ($1, $2, $3, $4, $5) RETURNING *;

-- name: GetEmailTokenByHash :one
SELECT * FROM email_tokens WHERE token_hash = $1;

-- name: MarkEmailTokenUsed :exec
UPDATE email_tokens SET used_at = now() WHERE id = $1;

-- name: MarkUserEmailVerified :one
UPDATE users SET email_verified_at = now(), updated_at = now() WHERE id = $1 RETURNING *;

-- name: SetUserPasswordHash :one
UPDATE users SET password_hash = $2, updated_at = now() WHERE id = $1 RETURNING *;
