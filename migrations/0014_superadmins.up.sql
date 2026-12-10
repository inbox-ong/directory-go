-- Superadmin de verdade (usuário/senha), mesmo desenho de users/user_sessions
-- (migration 0003) mas sem institution_id — superadmin não pertence a
-- nenhuma instituição. O token fixo (DIRECTORY_ADMIN_TOKEN) continua
-- existindo como credencial de emergência/bootstrap, lado a lado com isto
-- (mesmo padrão AWS/Kubernetes: chave estática + usuários reais).

CREATE TABLE superadmins (
    id            BIGSERIAL PRIMARY KEY,
    email         TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE superadmin_sessions (
    id            BIGSERIAL PRIMARY KEY,
    superadmin_id BIGINT NOT NULL REFERENCES superadmins(id) ON DELETE CASCADE,
    token_hash    TEXT NOT NULL UNIQUE,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at    TIMESTAMPTZ NOT NULL
);

CREATE INDEX idx_superadmin_sessions_token_hash ON superadmin_sessions(token_hash);
CREATE INDEX idx_superadmin_sessions_superadmin_id ON superadmin_sessions(superadmin_id);
