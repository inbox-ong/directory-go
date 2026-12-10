ALTER TABLE authorisation_servers DROP COLUMN dcr_registration_uri;

ALTER TABLE institutions DROP COLUMN admin_credential_hash;

ALTER TABLE institutions DROP CONSTRAINT institutions_status_check;
ALTER TABLE institutions ADD CONSTRAINT institutions_status_check
    CHECK (status IN ('Active', 'Inactive', 'Withdrawn'));
