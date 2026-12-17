-- The certificate request a waiting CMP transaction submitted. A pollReq is refused once the certificate no longer
-- holds that request: its approval was refused (a registration is restored without a request) or a later attempt
-- replaced it. Nullable: rows created before this migration are polled as before.
ALTER TABLE cmp_transaction
    ADD COLUMN IF NOT EXISTS certificate_request_uuid UUID;
