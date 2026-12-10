-- name: CreateUser :one
INSERT INTO users (institution_id, email, password_hash, role)
VALUES ($1, $2, $3, $4) RETURNING *;

-- name: GetUserByID :one
SELECT * FROM users WHERE id = $1;

-- name: GetUserByEmail :one
SELECT * FROM users WHERE email = $1;

-- name: ListUsersByInstitution :many
SELECT * FROM users WHERE institution_id = $1 ORDER BY created_at;

-- name: CountAdminsByInstitution :one
-- "Admin" aqui é qualquer role com permissão de escrita (tudo que não
-- é viewer) — mesma semântica de requireCanWrite, pra garantir que uma
-- instituição nunca fique sem ninguém capaz de administrá-la.
SELECT count(*) FROM users WHERE institution_id = $1 AND role != 'viewer';

-- name: DeleteUser :exec
DELETE FROM users WHERE id = $1;
