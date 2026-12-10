-- Certificados podem vir da própria CA do Directory (fluxo existente,
-- útil pra sandbox/demo) ou ser enviados já emitidos por uma CA externa
-- de verdade (fluxo de produção real — a instituição já tem sua
-- própria PKI, o Directory só registra o certificado público).

ALTER TABLE organisation_certificates ADD COLUMN origin TEXT NOT NULL DEFAULT 'directory_ca'
    CHECK (origin IN ('directory_ca', 'uploaded'));
