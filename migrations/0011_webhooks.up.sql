-- Assinatura de eventos: uma instituição (ou, com institution_id nulo,
-- um monitor de todo o ecossistema) recebe um POST assinado
-- (HMAC-SHA256) sempre que um dos event_types escolhidos acontece.
-- Entrega é melhor-esforço nesta rodada — uma tentativa, sem fila de
-- reenvio persistente nem log de tentativas (ver plano de
-- implementação: evolução natural, não construída agora).

-- secret é gravado em texto puro, deliberadamente — diferente de toda
-- outra credencial deste serviço (sempre só o hash). A diferença: um
-- Bearer token/credencial é algo que o CHAMADOR apresenta de volta pra
-- gente comparar (hash simétrico serve); um segredo de webhook é algo
-- que O PRÓPRIO DIRECTORY usa pra assinar (HMAC-SHA256) cada entrega
-- futura — sem o valor original não dá pra assinar mais nada. É assim
-- que GitHub, Stripe e Slack fazem também.
CREATE TABLE webhook_subscriptions (
    id             BIGSERIAL PRIMARY KEY,
    webhook_id     TEXT NOT NULL UNIQUE,
    institution_id BIGINT REFERENCES institutions(id) ON DELETE CASCADE,
    target_url     TEXT NOT NULL,
    event_types    JSONB NOT NULL DEFAULT '[]',
    secret         TEXT NOT NULL,
    status         TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'DISABLED')),
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_webhook_subscriptions_institution ON webhook_subscriptions(institution_id);
