-- Domain claims: domínios de capacidade que uma instituição alega
-- operar (ex.: "accounts-data", "payments-initiation") — texto livre
-- de propósito, cada ecossistema define a própria taxonomia (mesmo
-- espírito de institutions.roles, sem CHECK amarrando a valores de um
-- programa regulatório específico).

CREATE TABLE institution_domain_claims (
    id             BIGSERIAL PRIMARY KEY,
    institution_id BIGINT NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
    domain         TEXT NOT NULL,
    status         TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'REVOKED')),
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at     TIMESTAMPTZ
);

CREATE UNIQUE INDEX idx_domain_claims_unique ON institution_domain_claims(institution_id, domain) WHERE status = 'ACTIVE';
