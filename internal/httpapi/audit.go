package httpapi

import "context"

// audit grava um registro de auditoria durável (tabela audit_log) e
// também loga uma linha — best-effort: uma falha aqui nunca derruba a
// ação que está sendo registrada, só fica logada como erro. institutionID
// é o id interno (int64) da instituição, nil quando a ação não é
// escopada a uma (login de superadmin, CRUD de conglomerado). details
// deve incluir o organisationId público quando fizer sentido, já que o
// registro precisa sobreviver à própria instituição sendo excluída
// (institution_id vira NULL nesse caso, mas details preserva a
// referência).
func (s *Server) audit(ctx context.Context, actor, action string, institutionID *int64, details map[string]any) {
	if _, err := s.store.CreateAuditLogEntry(ctx, actor, action, institutionID, details); err != nil {
		s.log.Error("gravando log de auditoria", "action", action, "actor", actor, "error", err)
	}
	s.log.Info(action, "audit", true, "actor", actor, "details", details)
}
