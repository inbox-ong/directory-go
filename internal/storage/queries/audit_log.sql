-- name: CreateAuditLogEntry :one
INSERT INTO audit_log (actor, action, institution_id, details)
VALUES ($1, $2, $3, $4) RETURNING *;

-- name: ListAuditLog :many
-- Paginação por cursor (id) — mais simples que offset e não perde
-- nem duplica linhas se novos registros chegarem entre uma página e
-- outra. $1 = actor (vazio = sem filtro), $2 = action (vazio = sem
-- filtro), $3 = before (0 pra pegar a página mais recente), $4 = limit.
SELECT * FROM audit_log
WHERE ($1::text = '' OR actor = $1)
  AND ($2::text = '' OR action = $2)
  AND ($3::bigint = 0 OR id < $3)
ORDER BY id DESC
LIMIT $4;

-- name: ListAuditLogByInstitution :many
SELECT * FROM audit_log
WHERE institution_id = $1
  AND ($2::text = '' OR actor = $2)
  AND ($3::text = '' OR action = $3)
  AND ($4::bigint = 0 OR id < $4)
ORDER BY id DESC
LIMIT $5;
