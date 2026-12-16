ALTER TABLE "crypto_asset_reference"
    DROP CONSTRAINT "ck_crypto_asset_reference_kind",
    ADD CONSTRAINT "ck_crypto_asset_reference_kind" CHECK ("kind" IN
        ('SUBJECT_PUBLIC_KEY', 'SIGNATURE_ALGORITHM', 'CIPHER_SUITE_ALGORITHM',
         'KEY_ALGORITHM', 'PROTOCOL_ALGORITHM', 'IKEV2_KEY_EXCHANGE'));

-- Let the sweep restamp keys, their certificates and protocols under the new reference rules.
UPDATE "crypto_asset"
SET "input_revision" = "input_revision" + 1
WHERE "asset_type" IN ('RELATED_CRYPTO_MATERIAL', 'CERTIFICATE', 'PROTOCOL');

-- A replay of the exact document reconstructs the new reference rows. A newer revision may already have been
-- requeued by another migration, so its successful sync timestamp also counts when excluding superseded revisions.
UPDATE "cbom" c
SET "asset_sync_state" = 'PENDING', "asset_sync_content_refusals" = 0
WHERE c."asset_sync_state" = 'SYNCED'
  AND EXISTS (
      SELECT 1 FROM "crypto_asset_source" s JOIN "crypto_asset" a ON a."uuid" = s."asset_uuid"
      WHERE s."cbom_uuid" = c."uuid" AND a."asset_type" IN ('RELATED_CRYPTO_MATERIAL', 'PROTOCOL')
  )
  AND NOT EXISTS (
      SELECT 1 FROM "cbom" newer
      WHERE newer."serial_number" = c."serial_number" AND newer."version" > c."version"
        AND (newer."asset_sync_state" = 'SYNCED' OR newer."assets_synced_at" IS NOT NULL)
  );
