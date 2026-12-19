package com.otilm.core.dao.repository.cbom;

import com.otilm.core.dao.entity.cbom.CryptoAssetSource;
import com.otilm.core.dao.repository.SecurityFilterRepository;
import com.otilm.core.model.cbom.CertificateFactFields;
import com.otilm.core.model.cbom.CryptoAssetSourceBomRefsRow;
import java.time.OffsetDateTime;
import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.domain.Limit;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

/**
 * Queries and guarded writes for the many-to-many link between a cryptographic asset and the CBOMs that report it.
 *
 * <p>
 * Every {@code @Modifying} statement here is called from {@code CryptoAssetSourceWriter} and from nowhere else.
 */
@Repository
public interface CryptoAssetSourceRepository extends SecurityFilterRepository<CryptoAssetSource, UUID> {

    Optional<CryptoAssetSource> findByAssetUuidAndCbomUuid(UUID assetUuid, UUID cbomUuid);

    List<CryptoAssetSource> findByAssetUuidOrderByFirstSeenAt(UUID assetUuid);

    boolean existsByCbomUuid(UUID cbomUuid);

    /** Projects distinct textual facts from every source. Binary collation preserves exact spellings for Java. */
    @Query(value = """
            SELECT DISTINCT
                CASE WHEN jsonb_typeof(cert -> 'subjectName') = 'string'
                    THEN cert ->> 'subjectName' END COLLATE "C" AS subject_name,
                CASE WHEN jsonb_typeof(cert -> 'issuerName') = 'string'
                    THEN cert ->> 'issuerName' END COLLATE "C" AS issuer_name,
                CASE WHEN jsonb_typeof(cert -> 'serialNumber') = 'string'
                    THEN cert ->> 'serialNumber' END COLLATE "C" AS serial_number,
                CASE WHEN jsonb_typeof(cert -> 'notValidBefore') = 'string'
                    THEN cert ->> 'notValidBefore' END COLLATE "C" AS not_valid_before,
                CASE WHEN jsonb_typeof(cert -> 'notValidAfter') = 'string'
                    THEN cert ->> 'notValidAfter' END COLLATE "C" AS not_valid_after,
                normalized,
                COALESCE(s.certificate_identity_facts -> 'nulEncoding' = '"percent"'::jsonb, FALSE) AS nul_escaped
            FROM {h-schema}crypto_asset_source s
            CROSS JOIN LATERAL (
                SELECT COALESCE(s.certificate_identity_facts, s.original_crypto_properties -> 'certificateProperties')
                    AS cert, s.certificate_identity_facts IS NOT NULL AS normalized
            ) payload
            WHERE s.asset_uuid = :assetUuid AND cert IS NOT NULL
            """, nativeQuery = true)
    List<CertificateFactFields> findCertificateFactsByAssetUuid(UUID assetUuid);

    @Query("""
            SELECT s.assetUuid FROM CryptoAssetSource s WHERE s.cbomUuid = :cbomUuid AND s.asset.assetType =
            com.otilm.api.model.core.cryptoasset.CryptographicAssetType.CERTIFICATE
            """)
    List<UUID> findCertificateAssetUuidsByCbomUuid(UUID cbomUuid);

    /** Checks only the source rows written by this ingest, allowing unrelated rows from earlier attempts. */
    @Query(value = """
            SELECT NOT EXISTS (
                SELECT 1 FROM unnest(CAST(:assetUuids AS uuid[])) AS expected(asset_uuid)
                WHERE NOT EXISTS (
                    SELECT 1 FROM {h-schema}crypto_asset_source s
                    WHERE s.asset_uuid = expected.asset_uuid AND s.cbom_uuid = :cbomUuid))
            """, nativeQuery = true)
    boolean containsAllSources(@Param("cbomUuid") UUID cbomUuid, @Param("assetUuids") UUID[] assetUuids);

    /**
     * The detail endpoint's source list: every CBOM's contribution with its document header, oldest contribution first,
     * uuid as the deterministic tiebreak. The fetch join loads the read-only {@link CryptoAssetSource#getCbom()}
     * association in the same query, so callers can read header fields without a session.
     */
    @Query("""
            SELECT s FROM CryptoAssetSource s
            JOIN FETCH s.cbom
            WHERE s.assetUuid = :assetUuid
            ORDER BY s.firstSeenAt ASC, s.uuid ASC
            """)
    List<CryptoAssetSource> findWithCbomByAssetUuid(@Param("assetUuid") UUID assetUuid);

    /**
     * The assets a CBOM contributes to -- the work list for detaching that CBOM before its row is deleted, since the
     * foreign key is {@code RESTRICT}.
     */
    @Query("SELECT DISTINCT s.assetUuid FROM CryptoAssetSource s WHERE s.cbomUuid = :cbomUuid ORDER BY s.assetUuid")
    List<UUID> findAssetUuidsByCbomUuid(@Param("cbomUuid") UUID cbomUuid);

    /**
     * The same work list, one page of it, for a withdrawal that reads under the cluster lock it withdraws under.
     *
     * <p>
     * A withdrawal cannot read the whole list once and then work through it: the lock is transaction-scoped and
     * released at every batch commit, so a list read before the lock -- or before the previous batch's commit -- misses
     * every source an ingest of the same document attached in the gap. Re-reading a page under the lock is what makes
     * the emptiness the withdrawal finishes on true rather than remembered.
     */
    @Query("SELECT DISTINCT s.assetUuid FROM CryptoAssetSource s WHERE s.cbomUuid = :cbomUuid ORDER BY s.assetUuid")
    List<UUID> findAssetUuidsByCbomUuid(@Param("cbomUuid") UUID cbomUuid, Limit limit);

    /**
     * The refs one CBOM's source rows carry for the given assets -- the page the CBOM-scoped listing has just resolved.
     * Rows come back in no particular order; the caller keys them by asset.
     */
    @Query("""
            SELECT new com.otilm.core.model.cbom.CryptoAssetSourceBomRefsRow(s.assetUuid, s.bomRefs)
            FROM CryptoAssetSource s
            WHERE s.cbomUuid = :cbomUuid AND s.assetUuid IN :assetUuids
            """)
    List<CryptoAssetSourceBomRefsRow> findBomRefsByCbomUuidAndAssetUuids(@Param("cbomUuid") UUID cbomUuid,
            @Param("assetUuids") Collection<UUID> assetUuids);

    /**
     * Records what one CBOM says about one asset, or refreshes it.
     *
     * <p>
     * <b>Concurrency:</b> atomic on the unique {@code (asset_uuid, cbom_uuid)} -- a re-sync of an unchanged document
     * rewrites the row rather than creating a second one.
     *
     * <p>
     * The seen-at pair is merged with {@code LEAST}/{@code GREATEST} rather than assigned, so the row always holds a
     * real window. Keeping {@code first_seen_at} and overwriting {@code last_seen_at} would look equivalent only while
     * events arrive in order: a retry, a replayed document or two nodes ingesting the same CBOM can present an older
     * {@code seenAt} after a newer one, and a plain assignment would then store a {@code last_seen_at} that precedes
     * {@code first_seen_at}. {@code occurrence_count} is the unclipped count, so the gap against the retained
     * {@code evidence} array records that capping happened.
     *
     * <p>
     * <b>The content follows the newest observation, not the newest arrival.</b> The same out-of-order input the window
     * merge exists for would otherwise leave stale content under a window claiming the newer sync: an arrival carrying
     * an older {@code seenAt} would overwrite the payload, the evidence and the counts, and
     * {@link CryptoAssetRepository#recomputeMergeFromSources} would re-elect on it -- so the row would attest "as of
     * {@code last_seen_at} this CBOM said X" at an instant when it said Y. That is a state that was never true, and the
     * wire calls this payload what the source declared. Every content column is therefore gated on the same recency
     * test, so the ones that must move together -- payload with its hash and leaf count, evidence with its count --
     * cannot come apart. A strictly older arrival widens the window and changes nothing else.
     *
     * <p>
     * {@code bom_refs} is a content column like the payload and follows the same gate. It is assigned whole, never
     * appended to: the extractor folds every component of a document into its asset before the write, so the bound
     * value is the complete answer for this pair, and accumulating would keep refs of components a later version of the
     * document no longer carries.
     *
     * <p>
     * Search evidence is replaced for the same accepted observations. The source row's returned timestamp equals the
     * submitted timestamp on inserts, newer observations and ties. Older observations only widen the window.
     *
     * <p>
     * The comparison is {@code >=} rather than {@code >} deliberately. If the ingest path ends up deriving
     * {@code seenAt} from the document rather than from the extraction run, every re-ingest is a tie; under {@code >}
     * the content would then freeze forever and a re-extraction under upgraded code could never refresh the row. Under
     * {@code >=} a tie refreshes, which degrades to the previous behaviour rather than to a silent floor.
     */
    @Modifying
    @Query(value = """
            WITH written_source AS (
              INSERT INTO {h-schema}crypto_asset_source (uuid, asset_uuid, cbom_uuid, original_crypto_properties,
                    certificate_identity_facts,
                    properties_leaf_count, properties_hash, evidence, occurrence_count, bom_refs, application,
                    first_seen_at, last_seen_at)
              VALUES (:uuid, :assetUuid, :cbomUuid, CAST(:properties AS jsonb), CAST(:certificateFacts AS jsonb),
                    :leafCount, :propertiesHash,
                    CAST(:evidence AS jsonb), :occurrenceCount, :bomRefs, :application, :seenAt, :seenAt)
              ON CONFLICT (asset_uuid, cbom_uuid) DO UPDATE SET
                original_crypto_properties = CASE
                    WHEN EXCLUDED.last_seen_at >= crypto_asset_source.last_seen_at
                        THEN EXCLUDED.original_crypto_properties
                    ELSE crypto_asset_source.original_crypto_properties END,
                certificate_identity_facts = CASE
                    WHEN EXCLUDED.last_seen_at >= crypto_asset_source.last_seen_at
                        THEN EXCLUDED.certificate_identity_facts
                    ELSE crypto_asset_source.certificate_identity_facts END,
                properties_leaf_count = CASE
                    WHEN EXCLUDED.last_seen_at >= crypto_asset_source.last_seen_at
                        THEN EXCLUDED.properties_leaf_count
                    ELSE crypto_asset_source.properties_leaf_count END,
                properties_hash = CASE
                    WHEN EXCLUDED.last_seen_at >= crypto_asset_source.last_seen_at
                        THEN EXCLUDED.properties_hash
                    ELSE crypto_asset_source.properties_hash END,
                evidence = CASE
                    WHEN EXCLUDED.last_seen_at >= crypto_asset_source.last_seen_at
                        THEN EXCLUDED.evidence
                    ELSE crypto_asset_source.evidence END,
                occurrence_count = CASE
                    WHEN EXCLUDED.last_seen_at >= crypto_asset_source.last_seen_at
                        THEN EXCLUDED.occurrence_count
                    ELSE crypto_asset_source.occurrence_count END,
                bom_refs = CASE
                    WHEN EXCLUDED.last_seen_at >= crypto_asset_source.last_seen_at
                        THEN EXCLUDED.bom_refs
                    ELSE crypto_asset_source.bom_refs END,
                application = CASE
                    WHEN EXCLUDED.last_seen_at >= crypto_asset_source.last_seen_at
                        THEN EXCLUDED.application
                    ELSE crypto_asset_source.application END,
                first_seen_at = LEAST(crypto_asset_source.first_seen_at, EXCLUDED.first_seen_at),
                last_seen_at = GREATEST(crypto_asset_source.last_seen_at, EXCLUDED.last_seen_at)
              RETURNING uuid, last_seen_at
            ), refreshed_source AS (
              SELECT uuid FROM written_source WHERE last_seen_at = CAST(:seenAt AS timestamptz)
            ), deleted_occurrences AS (
              DELETE FROM {h-schema}crypto_asset_search_occurrence o USING refreshed_source s
              WHERE o.source_uuid = s.uuid
            )
            INSERT INTO {h-schema}crypto_asset_search_occurrence (uuid, source_uuid, evidence_index,
                component_ref, occurrence_index, location, producer_host, service, port)
            SELECT gen_random_uuid(), s.uuid, o."evidenceIndex", o."componentRef", o."occurrenceIndex",
                   o.location, o."producerHost", o.service, o.port
            FROM refreshed_source s
            CROSS JOIN LATERAL jsonb_to_recordset(CAST(:searchOccurrences AS jsonb)) AS
                o("evidenceIndex" int, "componentRef" text, "occurrenceIndex" int, location text,
                   "producerHost" text, service text, port int)
            """, nativeQuery = true)
    void upsertSource(@Param("uuid") UUID uuid, @Param("assetUuid") UUID assetUuid, @Param("cbomUuid") UUID cbomUuid,
            @Param("properties") String properties, @Param("leafCount") int leafCount,
            @Param("propertiesHash") String propertiesHash, @Param("evidence") String evidence,
            @Param("occurrenceCount") int occurrenceCount, @Param("bomRefs") String[] bomRefs,
            @Param("application") String application, @Param("searchOccurrences") String searchOccurrences,
            @Param("seenAt") OffsetDateTime seenAt, @Param("certificateFacts") String certificateFacts);

    @Modifying
    @Query("DELETE FROM CryptoAssetSource s WHERE s.assetUuid = :assetUuid AND s.cbomUuid = :cbomUuid")
    int deleteForAssetAndCbom(@Param("assetUuid") UUID assetUuid, @Param("cbomUuid") UUID cbomUuid);
}
