package storage

import (
	"context"

	"github.com/inbox-ong/directory-go/internal/domain"
	"github.com/inbox-ong/directory-go/internal/storage/postgres"
)

func webhookFromRow(row postgres.WebhookSubscription) domain.WebhookSubscription {
	institutionID := int64(0)
	if id := fromInt8(row.InstitutionID); id != nil {
		institutionID = *id
	}
	return domain.WebhookSubscription{
		ID:            row.ID,
		WebhookID:     row.WebhookID,
		InstitutionID: institutionID,
		TargetURL:     row.TargetUrl,
		EventTypes:    fromJSONArray(row.EventTypes),
		Secret:        row.Secret,
		Status:        domain.WebhookStatus(row.Status),
		CreatedAt:     fromTimestamptz(row.CreatedAt),
	}
}

func (s *Store) CreateWebhookSubscription(ctx context.Context, webhookID string, institutionID int64, targetURL string, eventTypes []string, secret string) (domain.WebhookSubscription, error) {
	instID := institutionID
	row, err := s.queries.CreateWebhookSubscription(ctx, postgres.CreateWebhookSubscriptionParams{
		WebhookID:     webhookID,
		InstitutionID: toInt8(&instID),
		TargetUrl:     targetURL,
		EventTypes:    toJSONArray(eventTypes),
		Secret:        secret,
	})
	if err != nil {
		return domain.WebhookSubscription{}, err
	}
	return webhookFromRow(row), nil
}

func (s *Store) GetWebhookSubscriptionByPublicID(ctx context.Context, webhookID string) (domain.WebhookSubscription, error) {
	row, err := s.queries.GetWebhookSubscriptionByPublicID(ctx, webhookID)
	if err != nil {
		return domain.WebhookSubscription{}, err
	}
	return webhookFromRow(row), nil
}

func (s *Store) ListWebhookSubscriptionsByInstitution(ctx context.Context, institutionID int64) ([]domain.WebhookSubscription, error) {
	rows, err := s.queries.ListWebhookSubscriptionsByInstitution(ctx, toInt8(&institutionID))
	if err != nil {
		return nil, err
	}
	out := make([]domain.WebhookSubscription, len(rows))
	for i, r := range rows {
		out[i] = webhookFromRow(r)
	}
	return out, nil
}

// ListActiveWebhookSubscriptionsForEvent devolve as assinaturas ativas
// de uma instituição que escolheram receber este eventType específico.
func (s *Store) ListActiveWebhookSubscriptionsForEvent(ctx context.Context, institutionID int64, eventType string) ([]domain.WebhookSubscription, error) {
	rows, err := s.queries.ListActiveWebhookSubscriptionsForEvent(ctx, postgres.ListActiveWebhookSubscriptionsForEventParams{
		InstitutionID: toInt8(&institutionID),
		Column2:       toJSONArray([]string{eventType}),
	})
	if err != nil {
		return nil, err
	}
	out := make([]domain.WebhookSubscription, len(rows))
	for i, r := range rows {
		out[i] = webhookFromRow(r)
	}
	return out, nil
}

func (s *Store) DeleteWebhookSubscription(ctx context.Context, id int64) error {
	return s.queries.DeleteWebhookSubscription(ctx, id)
}
