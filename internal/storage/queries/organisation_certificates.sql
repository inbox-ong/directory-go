-- name: CreateOrganisationCertificate :one
INSERT INTO organisation_certificates (institution_id, serial_number, subject_dn, public_cert, status, issued_at, origin, purpose)
VALUES ($1, $2, $3, $4, 'ACTIVE', now(), $5, $6) RETURNING *;

-- name: GetOrganisationCertificateBySerial :one
SELECT * FROM organisation_certificates WHERE serial_number = $1;

-- name: ListOrganisationCertificatesByInstitution :many
SELECT * FROM organisation_certificates WHERE institution_id = $1 ORDER BY issued_at DESC;

-- name: RevokeOrganisationCertificate :one
UPDATE organisation_certificates SET status = 'REVOKED', revoked_at = now()
WHERE id = $1 AND institution_id = $2
RETURNING *;
