-- Conglomerados agrupam várias instituições sob uma mesma entidade
-- controladora — parte do modelo real do Diretório Central (Open
-- Finance Brasil), generalizado aqui pra qualquer ecossistema. Emissão
-- é só via superadmin (é uma entidade acima de instituição individual,
-- não algo que uma instituição cadastra sozinha para si mesma).

CREATE TABLE conglomerates (
    id               BIGSERIAL PRIMARY KEY,
    conglomerate_id  TEXT NOT NULL UNIQUE,
    name             TEXT NOT NULL,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);

ALTER TABLE institutions ADD COLUMN conglomerate_id BIGINT REFERENCES conglomerates(id);
