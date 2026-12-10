-- Auto-cadastro (POST /register) + validação funcional (POST .../activate):
-- status Pending pra instituições que ainda não provaram, na prática, que
-- operam o que alegam; credencial própria pra gerenciar a si mesmas sem
-- precisar do token de admin global; endpoint de DCR explícito (em vez de
-- inferido de um path fixo do Open Finance Brasil).

ALTER TABLE institutions DROP CONSTRAINT institutions_status_check;
ALTER TABLE institutions ADD CONSTRAINT institutions_status_check
    CHECK (status IN ('Active', 'Inactive', 'Withdrawn', 'Pending'));

ALTER TABLE institutions ADD COLUMN admin_credential_hash TEXT UNIQUE;

ALTER TABLE authorisation_servers ADD COLUMN dcr_registration_uri TEXT;
