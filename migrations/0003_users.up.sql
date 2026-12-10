-- Autenticação multiusuário: cada instituição pode ter mais de um
-- usuário humano (e-mail + senha), com papel admin (lê e escreve) ou
-- viewer (só lê) — em cima da credencial de serviço que já existia
-- (institutions.admin_credential_hash), que continua existindo pra
-- automação/machine-to-machine, agora emitida por um usuário admin
-- (POST /admin/institutions/{id}/service-credential) em vez de
-- automaticamente no auto-cadastro.

CREATE TABLE users (
    id              BIGSERIAL PRIMARY KEY,
    institution_id  BIGINT NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
    email           TEXT NOT NULL UNIQUE,
    password_hash   TEXT NOT NULL,
    role            TEXT NOT NULL DEFAULT 'admin' CHECK (role IN ('admin', 'viewer')),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_users_institution_id ON users(institution_id);

CREATE TABLE user_sessions (
    id          BIGSERIAL PRIMARY KEY,
    user_id     BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash  TEXT NOT NULL UNIQUE,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at  TIMESTAMPTZ NOT NULL
);

CREATE INDEX idx_user_sessions_token_hash ON user_sessions(token_hash);
CREATE INDEX idx_user_sessions_user_id ON user_sessions(user_id);
