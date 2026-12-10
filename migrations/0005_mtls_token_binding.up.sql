-- Vínculo de token a certificado mTLS (sender-constrained, RFC 8705) —
-- uma sessão de usuário ou credencial de serviço passa a poder gravar o
-- thumbprint SHA-256 do certificado de cliente apresentado no momento
-- da emissão, pra exigir o mesmo certificado em todo uso seguinte.
-- Nulo = credencial nunca vinculada (comportamento de hoje, sem quebra).

ALTER TABLE user_sessions ADD COLUMN bound_cert_thumbprint_sha256 TEXT;
ALTER TABLE institutions ADD COLUMN service_credential_cert_thumbprint_sha256 TEXT;
