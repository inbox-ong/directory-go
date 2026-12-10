-- name: CreateUserSession :one
INSERT INTO user_sessions (user_id, token_hash, expires_at, bound_cert_thumbprint_sha256)
VALUES ($1, $2, $3, $4) RETURNING *;

-- name: GetUserByValidSessionTokenHash :one
-- Resolve direto o usuário dono de uma sessão ainda válida — usado pelo
-- middleware de auth a cada request, então já faz o join e o filtro de
-- expiração numa query só. O thumbprint vem junto pra o middleware
-- poder exigir o mesmo certificado mTLS apresentado na emissão da
-- sessão (ver requireInstitutionOrAdminToken).
SELECT users.*, user_sessions.bound_cert_thumbprint_sha256 AS session_bound_cert_thumbprint_sha256 FROM users
JOIN user_sessions ON user_sessions.user_id = users.id
WHERE user_sessions.token_hash = $1 AND user_sessions.expires_at > now();

-- name: DeleteUserSessionByTokenHash :exec
DELETE FROM user_sessions WHERE token_hash = $1;

-- name: DeleteUserSessionsByUserID :exec
DELETE FROM user_sessions WHERE user_id = $1;
