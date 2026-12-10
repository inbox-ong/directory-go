package storage

import (
	"context"
	"encoding/json"

	"github.com/inbox-ong/directory-go/internal/domain"
	"github.com/inbox-ong/directory-go/internal/storage/postgres"
)

func auditLogFromRow(row postgres.AuditLog) domain.AuditLogEntry {
	var details map[string]any
	_ = json.Unmarshal(row.Details, &details)
	return domain.AuditLogEntry{
		ID:            row.ID,
		Actor:         row.Actor,
		Action:        row.Action,
		InstitutionID: fromInt8(row.InstitutionID),
		Details:       details,
		CreatedAt:     fromTimestamptz(row.CreatedAt),
	}
}

// CreateAuditLogEntry grava uma linha durável de auditoria. Chamado
// best-effort pelos handlers de escrita — um erro aqui é logado, nunca
// propagado (auditoria não pode derrubar a ação que está registrando).
func (s *Store) CreateAuditLogEntry(ctx context.Context, actor, action string, institutionID *int64, details map[string]any) (domain.AuditLogEntry, error) {
	if details == nil {
		details = map[string]any{}
	}
	raw, err := json.Marshal(details)
	if err != nil {
		return domain.AuditLogEntry{}, err
	}
	row, err := s.queries.CreateAuditLogEntry(ctx, postgres.CreateAuditLogEntryParams{
		Actor:         actor,
		Action:        action,
		InstitutionID: toInt8(institutionID),
		Details:       raw,
	})
	if err != nil {
		return domain.AuditLogEntry{}, err
	}
	return auditLogFromRow(row), nil
}

// ListAuditLog devolve a página mais recente (before=0) ou tudo antes
// do id passado (paginação por cursor). actor/action vazios não
// filtram.
func (s *Store) ListAuditLog(ctx context.Context, actor, action string, before int64, limit int32) ([]domain.AuditLogEntry, error) {
	rows, err := s.queries.ListAuditLog(ctx, postgres.ListAuditLogParams{
		Column1: actor,
		Column2: action,
		Column3: before,
		Limit:   limit,
	})
	if err != nil {
		return nil, err
	}
	out := make([]domain.AuditLogEntry, len(rows))
	for i, r := range rows {
		out[i] = auditLogFromRow(r)
	}
	return out, nil
}

func (s *Store) ListAuditLogByInstitution(ctx context.Context, institutionID int64, actor, action string, before int64, limit int32) ([]domain.AuditLogEntry, error) {
	rows, err := s.queries.ListAuditLogByInstitution(ctx, postgres.ListAuditLogByInstitutionParams{
		InstitutionID: toInt8(&institutionID),
		Column2:       actor,
		Column3:       action,
		Column4:       before,
		Limit:         limit,
	})
	if err != nil {
		return nil, err
	}
	out := make([]domain.AuditLogEntry, len(rows))
	for i, r := range rows {
		out[i] = auditLogFromRow(r)
	}
	return out, nil
}
