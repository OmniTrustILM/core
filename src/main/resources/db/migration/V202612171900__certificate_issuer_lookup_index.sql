-- Backs the issuer lookup of a CMP answer's caPubs, which reads the certificates with content that have a given
-- normalized subject at every issuer of the path. Partial index: requests and registrations, which have no content,
-- are left out. A hash index keeps only a hash of the subject, so a subject of any length can be indexed.
--
-- CREATE INDEX blocks writes to certificate while it builds; Flyway's transaction rules out CONCURRENTLY.
CREATE INDEX IF NOT EXISTS "idx_certificate_issuer_lookup"
    ON "certificate" USING hash ("subject_dn_normalized")
    WHERE "certificate_content_id" IS NOT NULL;
