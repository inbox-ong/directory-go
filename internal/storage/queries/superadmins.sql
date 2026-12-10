-- name: CreateSuperadmin :one
INSERT INTO superadmins (email, password_hash) VALUES ($1, $2) RETURNING *;

-- name: GetSuperadminByEmail :one
SELECT * FROM superadmins WHERE email = $1;

-- name: GetSuperadminByID :one
SELECT * FROM superadmins WHERE id = $1;

-- name: SetSuperadminPasswordHash :one
UPDATE superadmins SET password_hash = $2, updated_at = now() WHERE id = $1 RETURNING *;

-- name: CreateSuperadminSession :one
INSERT INTO superadmin_sessions (superadmin_id, token_hash, expires_at)
VALUES ($1, $2, $3) RETURNING *;

-- name: GetSuperadminByValidSessionTokenHash :one
SELECT superadmins.* FROM superadmins
JOIN superadmin_sessions ON superadmin_sessions.superadmin_id = superadmins.id
WHERE superadmin_sessions.token_hash = $1 AND superadmin_sessions.expires_at > now();

-- name: DeleteSuperadminSessionByTokenHash :exec
DELETE FROM superadmin_sessions WHERE token_hash = $1;

-- name: DeleteSuperadminSessionsBySuperadminID :exec
DELETE FROM superadmin_sessions WHERE superadmin_id = $1;
