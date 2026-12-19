ALTER TABLE discovery_certificate
    ADD COLUMN certificate_type VARCHAR NOT NULL DEFAULT 'X.509';
