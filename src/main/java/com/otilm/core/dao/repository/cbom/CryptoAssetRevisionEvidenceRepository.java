package com.otilm.core.dao.repository.cbom;

import com.otilm.core.dao.entity.cbom.CryptoAssetRevisionEvidence;
import java.util.Collection;
import java.util.List;
import java.util.UUID;
import org.springframework.data.domain.Limit;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;

public interface CryptoAssetRevisionEvidenceRepository extends JpaRepository<CryptoAssetRevisionEvidence, UUID> {

    // Both queries hash stored source JSON. Canonicalizing only numeric positions preserves the reported evidence.
    String POSITION_HASH = """
            encode(sha256(convert_to(CAST(jsonb_build_array(
                COALESCE(item->>'location', ''),
                CASE WHEN jsonb_typeof(item->'line') = 'number'
                    THEN CAST(trim_scale(CAST(item->>'line' AS numeric)) AS text) ELSE item->>'line' END,
                CASE WHEN jsonb_typeof(item->'offset') = 'number'
                    THEN CAST(trim_scale(CAST(item->>'offset' AS numeric)) AS text) ELSE item->>'offset' END,
                item->>'symbol') AS text), 'UTF8')), 'hex')
            """;

    @Query("SELECT COUNT(c) > 0 FROM Cbom c WHERE c.uuid = :uuid")
    boolean existsCbom(UUID uuid);

    boolean existsByAssetUuid(UUID assetUuid);

    boolean existsByObservedCbomUuidOrAssessedCbomUuid(UUID observed, UUID assessed);

    // Copy only already sanitized evidence and only from a successfully ingested revision.
    @Modifying
    @Query(value = """
            INSERT INTO {h-schema}crypto_asset_revision_evidence
                (uuid, asset_uuid, asset_identity_key, asset_ruleset_version, asset_name, observed_cbom_uuid,
                 assessed_cbom_uuid, location, position_key, evidence, status)
            SELECT gen_random_uuid(), s.asset_uuid, a.identity_key, a.ruleset_version, lower(a.asset_type), older.uuid, :newer,
                COALESCE(item->>'location', ''),
                CASE WHEN occurrence.unknown_remainder THEN 'unknown-remainder'
                    ELSE\s"""
            + POSITION_HASH + """
                        END,
                        COALESCE(item, jsonb_build_object('location', '')), 'UNVERIFIED'
                    FROM {h-schema}crypto_asset_source s
                    JOIN {h-schema}crypto_asset a ON s.asset_uuid = a.uuid
                    JOIN {h-schema}cbom older ON older.uuid = s.cbom_uuid
                    LEFT JOIN LATERAL (
                        SELECT item, FALSE AS unknown_remainder
                        FROM jsonb_array_elements(COALESCE(s.evidence, CAST('[]' AS jsonb))) item
                        UNION ALL
                        SELECT CAST(NULL AS jsonb), TRUE
                        WHERE s.occurrence_count > jsonb_array_length(COALESCE(s.evidence, CAST('[]' AS jsonb)))
                    ) occurrence
                        ON TRUE
                    WHERE s.cbom_uuid = :older AND s.asset_uuid IN (:assets) AND older.assets_synced_at IS NOT NULL
                    ON CONFLICT (asset_uuid, observed_cbom_uuid, position_key) DO NOTHING
                    """, nativeQuery = true)
    void retain(UUID older, UUID newer, Collection<UUID> assets);

    @Query("""
            SELECT DISTINCT e.assetUuid
            FROM CryptoAssetRevisionEvidence e JOIN e.observedCbom observed
            JOIN Cbom assessment ON assessment.uuid = :assessment
            WHERE observed.serialNumber = assessment.serialNumber AND observed.version < assessment.version
              AND e.status = com.otilm.api.model.core.cbom.CbomRevisionEvidenceStatus.UNVERIFIED
            """)
    List<UUID> unverifiedAssetsBefore(UUID assessment);

    // Re-evaluate only still-unverified evidence. A confirmation and a later positive observation explain different
    // transitions and each keeps its own chronology. An omitted or capped new occurrence cannot confirm absence.
    @Modifying
    @Query(value = """
            UPDATE {h-schema}crypto_asset_revision_evidence e
            SET assessed_cbom_uuid = next.uuid,
                status = CASE
                    WHEN e.position_key = 'unknown-remainder' THEN 'UNVERIFIED'
                    WHEN (e.location = '' AND current.uuid IS NOT NULL) OR EXISTS (
                        SELECT 1
                        FROM jsonb_array_elements(COALESCE(current.evidence, CAST('[]' AS jsonb))) item
                        WHERE item->>'location' = e.location
                          AND e.position_key =\s""" + POSITION_HASH + """
                    ) OR EXISTS (
                        SELECT 1
                        FROM {h-schema}crypto_asset_revision_evidence more_recent
                        JOIN {h-schema}cbom recent ON recent.uuid = more_recent.observed_cbom_uuid
                        WHERE (more_recent.asset_uuid = e.asset_uuid
                              OR (identity_match.by_key AND more_recent.asset_identity_key = e.asset_identity_key
                                  AND more_recent.asset_ruleset_version = e.asset_ruleset_version))
                          AND (e.location = '' OR more_recent.position_key = e.position_key)
                          AND recent.serial_number = next.serial_number
                          AND recent.version > observed.version AND recent.version < next.version
                    ) THEN 'HISTORICAL'
                    WHEN e.location = ANY(CAST(:completeLocations AS text[]))
                        AND (previous.uuid IS NOT NULL OR identity_match.by_key)
                        AND (current.uuid IS NULL OR current.occurrence_count <=
                            jsonb_array_length(COALESCE(current.evidence, CAST('[]' AS jsonb))))
                        THEN 'CONFIRMED_REMOVED'
                    ELSE 'UNVERIFIED'
                END
            FROM {h-schema}cbom observed
            JOIN {h-schema}cbom next ON next.uuid = :assessment AND next.serial_number = observed.serial_number
            JOIN {h-schema}crypto_asset_revision_evidence retained ON retained.observed_cbom_uuid = observed.uuid
            LEFT JOIN {h-schema}crypto_asset previous ON previous.uuid = retained.asset_uuid
            LEFT JOIN {h-schema}crypto_asset_alias redirect
                ON previous.uuid IS NULL AND redirect.absorbed_key = retained.asset_identity_key
            LEFT JOIN {h-schema}crypto_asset replacement
                ON previous.uuid IS NULL AND replacement.identity_key = retained.asset_identity_key
            CROSS JOIN LATERAL (
                SELECT previous.uuid IS NULL AND redirect.uuid IS NULL
                    AND retained.asset_ruleset_version = :rulesetVersion
                    AND (replacement.uuid IS NULL OR replacement.ruleset_version = retained.asset_ruleset_version)
                    AS by_key
            ) identity_match
            LEFT JOIN {h-schema}crypto_asset_source current
                ON current.cbom_uuid = next.uuid
                AND current.asset_uuid = COALESCE(previous.uuid,
                    CASE WHEN identity_match.by_key THEN replacement.uuid END)
            WHERE e.uuid = retained.uuid AND observed.version < next.version AND e.status = 'UNVERIFIED'
              AND NOT EXISTS (
                  SELECT 1 FROM {h-schema}cbom later
                  WHERE later.uuid = e.assessed_cbom_uuid AND later.version > next.version
              )
            """, nativeQuery = true)
    void assess(UUID assessment, String[] completeLocations, int rulesetVersion);

    @Query("""
            SELECT DISTINCT e.assetUuid FROM CryptoAssetRevisionEvidence e
            WHERE e.observedCbomUuid = :observed
              AND e.status = com.otilm.api.model.core.cbom.CbomRevisionEvidenceStatus.UNVERIFIED
            """)
    List<UUID> unverifiedAssetsObservedBy(UUID observed);

    @Modifying
    @Query("DELETE FROM CryptoAssetRevisionEvidence e WHERE e.observedCbomUuid = :observed")
    void removeObservations(UUID observed);

    @Modifying
    @Query(value = """
            UPDATE {h-schema}crypto_asset_revision_evidence
            SET assessed_cbom_uuid = NULL,
                status = CASE WHEN status = 'CONFIRMED_REMOVED' THEN 'UNVERIFIED' ELSE status END
            WHERE assessed_cbom_uuid = :assessment
            """, nativeQuery = true)
    void removeAssessment(UUID assessment);

    record RevisionRow(CryptoAssetRevisionEvidence occurrence, int observedVersion, Integer assessedVersion) {
    }

    @Query("""
            SELECT new com.otilm.core.dao.repository.cbom.CryptoAssetRevisionEvidenceRepository$RevisionRow(e, observed.version, assessed.version)
            FROM CryptoAssetRevisionEvidence e JOIN e.observedCbom observed
            LEFT JOIN e.assessedCbom assessed
            WHERE e.assetUuid = :asset
              AND observed.uuid IN :visible AND (assessed.uuid IN :visible OR assessed.uuid IS NULL)
              AND (assessed.assetsSyncedAt IS NOT NULL OR assessed.uuid IS NULL
                   OR e.status = com.otilm.api.model.core.cbom.CbomRevisionEvidenceStatus.UNVERIFIED)
            ORDER BY CASE WHEN e.status = com.otilm.api.model.core.cbom.CbomRevisionEvidenceStatus.HISTORICAL
                         THEN 1 ELSE 0 END, observed.version DESC, e.uuid
            """)
    List<RevisionRow> findByAsset(UUID asset, Collection<UUID> visible, Limit limit);

    @Query("""
            SELECT new com.otilm.core.dao.repository.cbom.CryptoAssetRevisionEvidenceRepository$RevisionRow(e, observed.version, assessed.version)
            FROM CryptoAssetRevisionEvidence e JOIN e.observedCbom observed
            LEFT JOIN e.assessedCbom assessed
            WHERE (observed.uuid = :cbom OR assessed.uuid = :cbom)
              AND (:unrestrictedAssets = true OR e.assetUuid IN :visibleAssets)
              AND observed.uuid IN :visible AND (assessed.uuid IN :visible OR assessed.uuid IS NULL)
              AND (assessed.assetsSyncedAt IS NOT NULL OR assessed.uuid IS NULL
                   OR e.status = com.otilm.api.model.core.cbom.CbomRevisionEvidenceStatus.UNVERIFIED)
            ORDER BY CASE WHEN e.status = com.otilm.api.model.core.cbom.CbomRevisionEvidenceStatus.HISTORICAL
                         THEN 1 ELSE 0 END, observed.version DESC, e.uuid
            """)
    List<RevisionRow> findByCbom(UUID cbom, Collection<UUID> visible, boolean unrestrictedAssets,
            Collection<UUID> visibleAssets, Limit limit);
}
