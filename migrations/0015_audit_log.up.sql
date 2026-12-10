-- Trilha de auditoria durável — até aqui, toda ação de escrita só
-- gerava uma linha de log (stdout do container), que some quando o
-- log gira ou o container é recriado. institution_id usa ON DELETE
-- SET NULL de propósito: excluir uma instituição é justamente a ação
-- mais importante de manter no histórico, então o registro sobrevive
-- à própria instituição (o organisation_id gravado em details preserva
-- a referência mesmo depois).

CREATE TABLE audit_log (
    id             BIGSERIAL PRIMARY KEY,
    actor          TEXT NOT NULL,
    action         TEXT NOT NULL,
    institution_id BIGINT REFERENCES institutions(id) ON DELETE SET NULL,
    details        JSONB NOT NULL DEFAULT '{}',
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_audit_log_institution_id ON audit_log(institution_id);
CREATE INDEX idx_audit_log_action ON audit_log(action);
CREATE INDEX idx_audit_log_created_at ON audit_log(created_at DESC);
