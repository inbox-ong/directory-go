-- Terceira camada de reivindicação de autoridade: além de instituição
-- (sempre) e domain claim (opcional), um authority claim agora também
-- pode ser escopado a um Software Statement específico — a mesma
-- "aplicação"/client registrado, não a instituição como um todo. Igual
-- ao domain_claim_id, é opcional e não quebra os claims já existentes.

ALTER TABLE institution_authority_claims
    ADD COLUMN software_statement_id BIGINT REFERENCES software_statements(id) ON DELETE SET NULL;
