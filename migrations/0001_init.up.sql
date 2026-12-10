CREATE TABLE institutions (
    id                       BIGSERIAL PRIMARY KEY,
    organisation_id          TEXT NOT NULL UNIQUE,
    ispb                      TEXT UNIQUE,
    organisation_name        TEXT NOT NULL,
    status                    TEXT NOT NULL DEFAULT 'Active'
                                  CHECK (status IN ('Active', 'Inactive', 'Withdrawn')),
    legal_entity_name        TEXT,
    country_of_registration  TEXT,
    company_register         TEXT,
    registration_number      TEXT,
    registration_id          TEXT,
    registered_name          TEXT,
    address_line1            TEXT,
    address_line2            TEXT,
    city                      TEXT,
    postcode                  TEXT,
    country                   TEXT,
    parent_org_reference     TEXT,
    redirect_uris             JSONB NOT NULL DEFAULT '[]',
    roles                      JSONB NOT NULL DEFAULT '[]',
    jwks_uri                  TEXT,
    created_on                TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_at                TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at                TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE authorisation_servers (
    id                              BIGSERIAL PRIMARY KEY,
    authorisation_server_id         TEXT NOT NULL UNIQUE,
    institution_id                  BIGINT NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
    customer_friendly_name          TEXT NOT NULL,
    customer_friendly_description   TEXT,
    customer_friendly_logo_uri      TEXT,
    developer_portal_uri            TEXT,
    terms_of_service_uri            TEXT,
    issuer                           TEXT,
    open_id_discovery_document      TEXT,
    payload_signing_cert_location   TEXT,
    status                           TEXT NOT NULL DEFAULT 'Active' CHECK (status IN ('Active', 'Inactive')),
    auto_registration_supported     BOOLEAN NOT NULL DEFAULT false,
    supports_redirect                BOOLEAN NOT NULL DEFAULT true,
    supports_dcr                     BOOLEAN NOT NULL DEFAULT false,
    supports_ciba                    BOOLEAN NOT NULL DEFAULT false,
    created_at                       TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at                       TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_authorisation_servers_institution_id ON authorisation_servers(institution_id);

CREATE TABLE api_resources (
    id                            BIGSERIAL PRIMARY KEY,
    api_resource_id               TEXT NOT NULL UNIQUE,
    authorisation_server_id       BIGINT NOT NULL REFERENCES authorisation_servers(id) ON DELETE CASCADE,
    api_family_type               TEXT NOT NULL,
    api_version                    TEXT NOT NULL,
    family_complete                BOOLEAN NOT NULL DEFAULT true,
    api_certification_uri          TEXT,
    certification_status           TEXT NOT NULL DEFAULT 'Self-Certified'
                                        CHECK (certification_status IN
                                            ('Awaiting Certification', 'Certified', 'Deprecated', 'Rejected', 'Self-Certified')),
    certification_start_date       TEXT,
    certification_expiration_date  TEXT,
    status                          TEXT NOT NULL DEFAULT 'Active' CHECK (status IN ('Active', 'Inactive')),
    created_at                      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at                      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_api_resources_authorisation_server_id ON api_resources(authorisation_server_id);
CREATE INDEX idx_api_resources_family_type ON api_resources(api_family_type);

CREATE TABLE api_discovery_endpoints (
    id                BIGSERIAL PRIMARY KEY,
    api_discovery_id  TEXT NOT NULL UNIQUE,
    api_resource_id   BIGINT NOT NULL REFERENCES api_resources(id) ON DELETE CASCADE,
    api_endpoint      TEXT NOT NULL,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_api_discovery_endpoints_api_resource_id ON api_discovery_endpoints(api_resource_id);

CREATE TABLE organisation_certificates (
    id              BIGSERIAL PRIMARY KEY,
    institution_id  BIGINT NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
    serial_number   TEXT NOT NULL UNIQUE,
    subject_dn      TEXT NOT NULL,
    public_cert     TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'REVOKED')),
    issued_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at      TIMESTAMPTZ
);

CREATE INDEX idx_organisation_certificates_institution_id ON organisation_certificates(institution_id);
CREATE INDEX idx_organisation_certificates_serial_number ON organisation_certificates(serial_number);

CREATE TABLE software_statements (
    id              BIGSERIAL PRIMARY KEY,
    institution_id  BIGINT NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
    jti             TEXT NOT NULL UNIQUE,
    statement       TEXT NOT NULL,
    redirect_uris   JSONB NOT NULL DEFAULT '[]',
    roles           JSONB NOT NULL DEFAULT '[]',
    issued_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at      TIMESTAMPTZ NOT NULL
);

CREATE INDEX idx_software_statements_institution_id ON software_statements(institution_id);
