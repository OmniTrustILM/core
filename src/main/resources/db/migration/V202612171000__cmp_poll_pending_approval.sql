-- The certificate request a waiting CMP transaction submitted. A pollReq is refused once the certificate no longer
-- holds that request: its approval was refused (a registration is restored without a request) or a later attempt
-- replaced it. Nullable: rows created before this migration are polled as before.
ALTER TABLE cmp_transaction
    ADD COLUMN IF NOT EXISTS certificate_request_uuid UUID;

-- Backs the issuer lookup of a CMP answer's caPubs, which reads the certificates with content that have a given
-- normalized subject at every issuer of the path. Partial index: requests and registrations, which have no content,
-- are left out. A hash index keeps only a hash of the subject, so a subject of any length can be indexed.
--
-- CREATE INDEX blocks writes to certificate while it builds; Flyway's transaction rules out CONCURRENTLY.
CREATE INDEX IF NOT EXISTS "idx_certificate_issuer_lookup"
    ON "certificate" USING hash ("subject_dn_normalized")
    WHERE "certificate_content_id" IS NOT NULL;
