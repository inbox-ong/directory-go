-- name: CreateApiDiscoveryEndpoint :one
INSERT INTO api_discovery_endpoints (api_discovery_id, api_resource_id, api_endpoint)
VALUES ($1, $2, $3) RETURNING *;

-- name: ListApiDiscoveryEndpointsByApiResource :many
SELECT * FROM api_discovery_endpoints WHERE api_resource_id = $1 ORDER BY id;

-- name: GetApiDiscoveryEndpointByPublicID :one
SELECT * FROM api_discovery_endpoints WHERE api_discovery_id = $1;

-- name: UpdateApiDiscoveryEndpoint :one
UPDATE api_discovery_endpoints SET api_endpoint = $2 WHERE id = $1 RETURNING *;

-- name: DeleteApiDiscoveryEndpoint :exec
DELETE FROM api_discovery_endpoints WHERE id = $1;
