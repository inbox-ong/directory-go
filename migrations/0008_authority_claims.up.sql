-- Authority claims: funções/papéis que uma instituição alega exercer
-- dentro de um domain claim (ex.: "initiator", "holder") — texto livre,
-- mesma filosofia dos domain claims. Escopo desta rodada é a nível de
-- instituição, não por usuário/sistema individual (ver decisão
-- registrada no plano de implementação).

CREATE TABLE institution_authority_claims (
    id              BIGSERIAL PRIMARY KEY,
    institution_id  BIGINT NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
    domain_claim_id BIGINT REFERENCES institution_domain_claims(id) ON DELETE SET NULL,
    function        TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'REVOKED')),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at      TIMESTAMPTZ
);
