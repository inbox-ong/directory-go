-- name: CreateAuthorityClaim :one
INSERT INTO institution_authority_claims (institution_id, domain_claim_id, software_statement_id, function)
VALUES ($1, $2, $3, $4) RETURNING *;

-- name: GetAuthorityClaimByID :one
SELECT * FROM institution_authority_claims WHERE id = $1;

-- name: ListAuthorityClaimsByInstitution :many
SELECT * FROM institution_authority_claims WHERE institution_id = $1 ORDER BY created_at;

-- name: ListActiveAuthorityClaimsByInstitution :many
SELECT * FROM institution_authority_claims WHERE institution_id = $1 AND status = 'ACTIVE' ORDER BY created_at;

-- name: RevokeAuthorityClaim :one
UPDATE institution_authority_claims SET status = 'REVOKED', revoked_at = now()
WHERE id = $1 RETURNING *;
