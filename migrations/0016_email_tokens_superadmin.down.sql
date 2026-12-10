DROP INDEX IF EXISTS idx_email_tokens_superadmin_id;
ALTER TABLE email_tokens DROP CONSTRAINT IF EXISTS email_tokens_owner_check;
ALTER TABLE email_tokens DROP COLUMN IF EXISTS superadmin_id;
ALTER TABLE email_tokens ALTER COLUMN user_id SET NOT NULL;
