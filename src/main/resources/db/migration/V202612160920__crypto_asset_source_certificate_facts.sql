-- Combined canonical facts for certificate SHA-256 claims. A source may state facts on
-- several components while retaining just one component's payload for display.
-- Older sources keep NULL and use the facts available in their retained payload.
ALTER TABLE "crypto_asset_source" ADD COLUMN "certificate_identity_facts" JSONB;
