ALTER TABLE "cbom" ADD COLUMN "asset_identity_repair_pending" BOOLEAN NOT NULL DEFAULT FALSE;

-- Before this migration only the shared asset recorded a ruleset. An updated asset can still
-- have older contributions, so also offer certificates and ML-KEM algorithms after restamping.
-- Work already offered for reference backfill uses the same replay.
UPDATE "cbom" c
SET "asset_identity_repair_pending" = TRUE,
    "asset_sync_state" = CASE WHEN c."asset_sync_state" = 'SYNCED' THEN 'PENDING' ELSE c."asset_sync_state" END,
    "asset_sync_content_refusals" = 0
WHERE EXISTS (
    SELECT 1 FROM "crypto_asset_source" s JOIN "crypto_asset" a ON a."uuid" = s."asset_uuid"
    WHERE s."cbom_uuid" = c."uuid"
      AND (a."ruleset_version" < 4 OR a."asset_type" = 'CERTIFICATE'
           OR (a."asset_type" = 'ALGORITHM' AND a."algorithm_family" = 'ml-kem'))
)
AND NOT EXISTS (
    SELECT 1 FROM "cbom" newer
    WHERE newer."serial_number" = c."serial_number" AND newer."version" > c."version"
      AND (newer."asset_sync_state" = 'SYNCED' OR newer."assets_synced_at" IS NOT NULL)
);
