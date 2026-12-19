ALTER TABLE "crypto_asset_source" ADD COLUMN "application" TEXT;

CREATE TABLE "crypto_asset_search_occurrence" (
    "uuid" UUID PRIMARY KEY,
    "source_uuid" UUID NOT NULL,
    "evidence_index" INT,
    "component_ref" TEXT,
    "occurrence_index" INT NOT NULL,
    "location" TEXT,
    "producer_host" TEXT,
    "service" TEXT,
    "port" INT,
    CONSTRAINT "crypto_asset_search_occurrence_to_source_key" FOREIGN KEY ("source_uuid")
        REFERENCES "crypto_asset_source" ("uuid") ON DELETE CASCADE,
    CONSTRAINT "ck_crypto_asset_search_occurrence_port" CHECK ("port" BETWEEN 1 AND 65535)
);

CREATE INDEX "idx_crypto_asset_search_occurrence_source" ON "crypto_asset_search_occurrence" ("source_uuid");

-- Re-offer active contributions through the normal importer. Core needs the exact revision to reconstruct the
-- subject, service endpoints and structured producer observations. Earlier superseded revisions stay untouched.
UPDATE "cbom" c
SET "asset_sync_state" = 'PENDING', "asset_sync_content_refusals" = 0
WHERE c."asset_sync_state" = 'SYNCED'
  AND EXISTS (SELECT 1 FROM "crypto_asset_source" s WHERE s."cbom_uuid" = c."uuid")
  AND NOT EXISTS (
      SELECT 1 FROM "cbom" newer
      WHERE newer."serial_number" = c."serial_number" AND newer."version" > c."version"
        AND newer."asset_sync_state" = 'SYNCED'
  );
