-- name: CreateNotificationContact :one
INSERT INTO institution_notification_contacts (institution_id, name, email) VALUES ($1, $2, $3) RETURNING *;

-- name: GetNotificationContactByID :one
SELECT * FROM institution_notification_contacts WHERE id = $1;

-- name: ListNotificationContactsByInstitution :many
SELECT * FROM institution_notification_contacts WHERE institution_id = $1 ORDER BY created_at;

-- name: DeleteNotificationContact :exec
DELETE FROM institution_notification_contacts WHERE id = $1;
