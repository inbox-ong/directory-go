-- name: CreateDomainClaim :one
INSERT INTO institution_domain_claims (institution_id, domain) VALUES ($1, $2) RETURNING *;

-- name: GetDomainClaimByID :one
SELECT * FROM institution_domain_claims WHERE id = $1;

-- name: ListDomainClaimsByInstitution :many
SELECT * FROM institution_domain_claims WHERE institution_id = $1 ORDER BY created_at;

-- name: ListActiveDomainClaimsByInstitution :many
SELECT * FROM institution_domain_claims WHERE institution_id = $1 AND status = 'ACTIVE' ORDER BY created_at;

-- name: RevokeDomainClaim :one
UPDATE institution_domain_claims SET status = 'REVOKED', revoked_at = now()
WHERE id = $1 RETURNING *;
