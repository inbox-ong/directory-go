-- name: CreateWebhookSubscription :one
INSERT INTO webhook_subscriptions (webhook_id, institution_id, target_url, event_types, secret)
VALUES ($1, $2, $3, $4, $5) RETURNING *;

-- name: GetWebhookSubscriptionByPublicID :one
SELECT * FROM webhook_subscriptions WHERE webhook_id = $1;

-- name: ListWebhookSubscriptionsByInstitution :many
SELECT * FROM webhook_subscriptions WHERE institution_id = $1 ORDER BY created_at;

-- name: ListActiveWebhookSubscriptionsForEvent :many
SELECT * FROM webhook_subscriptions
WHERE institution_id = $1 AND status = 'ACTIVE' AND event_types @> $2::jsonb;

-- name: DeleteWebhookSubscription :exec
DELETE FROM webhook_subscriptions WHERE id = $1;
