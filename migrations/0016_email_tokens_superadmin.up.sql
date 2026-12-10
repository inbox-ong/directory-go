-- Generaliza email_tokens (verificação de e-mail e "esqueci minha
-- senha") pra servir superadmin também, não só usuário de instituição
-- — mesmo espírito do login unificado do console (tenta instituição,
-- cai pra superadmin). user_id vira opcional, superadmin_id é o novo
-- dono alternativo; exatamente um dos dois precisa estar presente.

ALTER TABLE email_tokens ALTER COLUMN user_id DROP NOT NULL;
ALTER TABLE email_tokens ADD COLUMN superadmin_id BIGINT REFERENCES superadmins(id) ON DELETE CASCADE;

ALTER TABLE email_tokens ADD CONSTRAINT email_tokens_owner_check
    CHECK ((user_id IS NOT NULL)::int + (superadmin_id IS NOT NULL)::int = 1);

CREATE INDEX idx_email_tokens_superadmin_id ON email_tokens(superadmin_id);
