-- Distingue o propósito do certificado — transporte (mTLS, autentica o
-- client nas chamadas HTTP) vs. assinatura (assina payloads/JWS) — mesma
-- distinção que QWAC/QSeal fazem no UK Open Banking e que a OFB trata
-- como duas etapas separadas no fluxo de certificação. Até aqui
-- `organisation_certificates` tratava as duas coisas como um único tipo.

ALTER TABLE organisation_certificates ADD COLUMN purpose TEXT NOT NULL DEFAULT 'transport'
    CHECK (purpose IN ('transport', 'signing'));
