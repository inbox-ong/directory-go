-- Contatos técnicos primário/secundário: mesmos usuários já existentes
-- (login, senha, sessão), só ganham mais dois valores de role — ainda
-- tratados como admin-equivalente em requireCanWrite (só viewer é
-- bloqueado de escrever). Contatos de notificação são um conceito
-- separado: não logam, não têm senha, são só um destinatário
-- operacional.

ALTER TABLE users DROP CONSTRAINT users_role_check;
ALTER TABLE users ADD CONSTRAINT users_role_check
    CHECK (role IN ('admin', 'viewer', 'technical_primary', 'technical_secondary'));

CREATE TABLE institution_notification_contacts (
    id             BIGSERIAL PRIMARY KEY,
    institution_id BIGINT NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
    name           TEXT NOT NULL,
    email          TEXT NOT NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
