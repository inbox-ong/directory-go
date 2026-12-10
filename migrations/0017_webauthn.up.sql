-- Passkeys (WebAuthn) — autenticação forte de dispositivo pro login
-- humano no console, aditiva à senha (nunca a substitui). Guarda o
-- Credential inteiro da biblioteca go-webauthn como JSON em vez de
-- decompor em colunas — é como a própria biblioteca é desenhada pra
-- ser persistida (inclui campos de Authenticator/Attestation/Extensions
-- aninhados que mudam entre versões dela).
--
-- webauthn_ceremonies é o estado efêmero entre "begin" e "finish" de
-- uma cerimônia (registro ou login) — mesmo espírito show-once/hash de
-- email_tokens/sessões, mas de vida curta (poucos minutos).

CREATE TABLE webauthn_credentials (
    id            BIGSERIAL PRIMARY KEY,
    user_id       BIGINT REFERENCES users(id) ON DELETE CASCADE,
    superadmin_id BIGINT REFERENCES superadmins(id) ON DELETE CASCADE,
    credential_id TEXT NOT NULL UNIQUE,
    data          JSONB NOT NULL,
    name          TEXT,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_used_at  TIMESTAMPTZ,
    CONSTRAINT webauthn_credentials_owner_check
        CHECK ((user_id IS NOT NULL)::int + (superadmin_id IS NOT NULL)::int = 1)
);

CREATE INDEX idx_webauthn_credentials_user_id ON webauthn_credentials(user_id);
CREATE INDEX idx_webauthn_credentials_superadmin_id ON webauthn_credentials(superadmin_id);

CREATE TABLE webauthn_ceremonies (
    id            BIGSERIAL PRIMARY KEY,
    token_hash    TEXT NOT NULL UNIQUE,
    purpose       TEXT NOT NULL CHECK (purpose IN ('registration', 'login')),
    user_id       BIGINT REFERENCES users(id) ON DELETE CASCADE,
    superadmin_id BIGINT REFERENCES superadmins(id) ON DELETE CASCADE,
    email         TEXT,
    session_data  JSONB NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at    TIMESTAMPTZ NOT NULL,
    used_at       TIMESTAMPTZ
);

CREATE INDEX idx_webauthn_ceremonies_token_hash ON webauthn_ceremonies(token_hash);
