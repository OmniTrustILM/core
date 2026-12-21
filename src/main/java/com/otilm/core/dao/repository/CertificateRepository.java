package com.otilm.core.dao.repository;

import com.otilm.api.model.client.attribute.RequestAttribute;
import com.otilm.api.model.core.certificate.CertificateDto;
import com.otilm.api.model.core.certificate.CertificateState;
import com.otilm.api.model.core.certificate.CertificateType;
import com.otilm.api.model.core.certificate.CertificateValidationStatus;
import com.otilm.core.aop.CertificateRepositoryCacheEvictionAspect;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.entity.CertificateRequestEntity;
import com.otilm.core.dao.repository.custom.CustomCertificateRepository;
import jakarta.persistence.QueryHint;
import java.time.OffsetDateTime;
import java.util.Collection;
import java.util.Date;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.EntityGraph;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.jpa.repository.QueryHints;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

/**
 * Spring Data repository for {@link Certificate} entities.
 *
 * <p>
 * <strong>Cache eviction:</strong> {@link CertificateRepositoryCacheEvictionAspect} intercepts mutations on this bean
 * and evicts both the certificate-chain cache and the signing-certificate cache automatically — callers do not need to
 * evict manually.
 *
 * <p>
 * The naming convention is the contract: any new mutating method must begin with one of the verb prefixes matched by
 * the aspect's pointcut. Over-matching a read-only method is harmless; under-matching a mutation leaves stale entries
 * cached for up to the TTL.
 */
@Repository
public interface CertificateRepository extends CertificateBaseRepository<Certificate>, CustomCertificateRepository {

    List<String> FETCH_GROUPS_AND_OWNER = List.of("groups", "owner");

    interface IssuanceRequest {
        Certificate getCertificate();

        CertificateRequestEntity getRequest();

        UUID getRaProfileUuid();
    }

    /**
     * Select the request and its profile directly. An enclosing enrolment can still have the certificate managed with
     * the request of an earlier completion, even after its replacement committed.
     */
    @Query("""
            SELECT c AS certificate, r AS request, c.raProfileUuid AS raProfileUuid
              FROM Certificate c JOIN c.certificateRequestEntity r
             WHERE c.uuid = :certificateUuid AND r.uuid = :requestUuid
               AND c.archived = false AND c.certificateContentId IS NULL
            """)
    Optional<IssuanceRequest> findForRequestCompliance(@Param("certificateUuid") UUID certificateUuid,
            @Param("requestUuid") UUID requestUuid);

    /**
     * The certificates with what a renewal information request needs; the refresh calls the connector outside any
     * transaction, so these associations are loaded eagerly.
     */
    @EntityGraph(attributePaths = {
            "certificateContent",
            "raProfile",
            "raProfile.authorityInstanceReference",
            "raProfile.authorityInstanceReference.connectorInterface"})
    List<Certificate> findForRenewalInfoByUuidIn(Collection<UUID> uuids);

    /**
     * Finds the newest certificate, not archived, that the client requested through the EST Profile and the RA Profile
     * with the request of the given fingerprint, which is how a retry of an EST enrolment is recognised: the same
     * request from another client is a new request.
     *
     * @param clientUuid who requested the certificate, as {@link com.otilm.core.model.auth.CertificateProtocolInfo#est}
     * records it
     * @param requestFingerprint SHA-256 of the encoded request in lower-case hexadecimal
     */
    @Query("""
            SELECT c.uuid AS uuid, c.state AS state, c.notAfter AS notAfter, r.fingerprint AS requestFingerprint
              FROM Certificate c
              JOIN c.certificateRequestEntity r
              JOIN c.protocolAssociation a
             WHERE c.raProfileUuid = :raProfileUuid
               AND c.archived = false
               AND a.protocol = com.otilm.api.model.core.enums.CertificateProtocol.EST
               AND a.protocolProfileUuid = :estProfileUuid
               AND a.additionalProtocolUuid = :clientUuid
               AND r.fingerprint = :requestFingerprint
             ORDER BY c.created DESC, c.uuid DESC
             LIMIT 1
            """)
    Optional<EstRequestedCertificate> findLatestRequestedThroughEstByClient(@Param("raProfileUuid") UUID raProfileUuid,
            @Param("estProfileUuid") UUID estProfileUuid, @Param("clientUuid") UUID clientUuid,
            @Param("requestFingerprint") String requestFingerprint);

    /**
     * Finds the newest certificate on the RA Profile that the source was renewed or rekeyed into with the request,
     * whatever the type of the relation, so that a retry of the request through that RA Profile finds it. The request
     * fingerprint is that of the request the successor carries.
     */
    @Query("""
            SELECT s.uuid AS uuid, s.state AS state, s.notAfter AS notAfter, r.fingerprint AS requestFingerprint
              FROM CertificateRelation cr
              JOIN cr.successorCertificate s
              JOIN s.certificateRequestEntity r
             WHERE cr.id.predecessorCertificateUuid = :sourceUuid
               AND s.raProfileUuid = :raProfileUuid
               AND r.fingerprint = :requestFingerprint
               AND s.archived = false
             ORDER BY s.created DESC, s.uuid DESC
             LIMIT 1
            """)
    Optional<EstRequestedCertificate> findSuccessorRequestedWith(@Param("sourceUuid") UUID sourceUuid,
            @Param("raProfileUuid") UUID raProfileUuid, @Param("requestFingerprint") String requestFingerprint);

    /**
     * Whether a certificate uses the key, as its key or alternative key, by itself or through its request, unless it
     * ended without being issued: one that failed or was rejected never used the key. A certificate without a state
     * counts as using it. Each half is answered by the key indexes of one table.
     */
    default boolean existsUsingKey(UUID keyUuid) {
        return existsUsingKeyItself(keyUuid) || existsUsingKeyThroughRequest(keyUuid);
    }

    @Query("""
            SELECT COUNT(c) > 0
              FROM Certificate c
             WHERE (c.keyUuid = :keyUuid OR c.altKeyUuid = :keyUuid)
               AND (c.state IS NULL
                    OR c.state NOT IN (com.otilm.api.model.core.certificate.CertificateState.FAILED,
                                       com.otilm.api.model.core.certificate.CertificateState.REJECTED))
            """)
    boolean existsUsingKeyItself(@Param("keyUuid") UUID keyUuid);

    @Query("""
            SELECT COUNT(c) > 0
              FROM CertificateRequestEntity r
              JOIN Certificate c ON c.certificateRequestUuid = r.uuid
             WHERE (r.keyUuid = :keyUuid OR r.altKeyUuid = :keyUuid)
               AND (c.state IS NULL
                    OR c.state NOT IN (com.otilm.api.model.core.certificate.CertificateState.FAILED,
                                       com.otilm.api.model.core.certificate.CertificateState.REJECTED))
            """)
    boolean existsUsingKeyThroughRequest(@Param("keyUuid") UUID keyUuid);

    @Query("""
            SELECT c.uuid AS uuid, c.keyUuid AS keyUuid
              FROM Certificate c
             WHERE c.uuid IN :uuids
               AND c.keyUuid IS NOT NULL
            """)
    List<CertificateKeyLink> findKeyLinksByUuidIn(@Param("uuids") Collection<UUID> uuids);

    /** A certificate and the key it certifies. */
    interface CertificateKeyLink {

        UUID getUuid();

        UUID getKeyUuid();
    }

    /** Whether the source has a successor that is still waiting to be issued. */
    @Query("""
            SELECT COUNT(cr) > 0
              FROM CertificateRelation cr
              JOIN cr.successorCertificate s
             WHERE cr.id.predecessorCertificateUuid = :sourceUuid
               AND s.archived = false
               AND s.state IN (com.otilm.api.model.core.certificate.CertificateState.REQUESTED,
                               com.otilm.api.model.core.certificate.CertificateState.PENDING_APPROVAL,
                               com.otilm.api.model.core.certificate.CertificateState.PENDING_ISSUE)
            """)
    boolean existsPendingSuccessor(@Param("sourceUuid") UUID sourceUuid);

    /**
     * Finds the registrations of the RA Profile whose request has the given fingerprint, newest first: certificates
     * that are not archived and carry a registration authorization in any state. A request that completed a
     * registration is recognised by this whatever state its certificate has reached since.
     *
     * @param requestFingerprint SHA-256 of the encoded request in lower-case hexadecimal
     */
    @Query("""
            SELECT c.uuid
              FROM Certificate c
              JOIN c.certificateRequestEntity r
             WHERE c.raProfileUuid = :raProfileUuid
               AND c.archived = false
               AND r.fingerprint = :requestFingerprint
               AND EXISTS (SELECT 1 FROM CertificateRegistrationAuthorization a WHERE a.certificateUuid = c.uuid)
             ORDER BY c.created DESC, c.uuid DESC
            """)
    List<UUID> findRegistrationsRequestedWith(@Param("raProfileUuid") UUID raProfileUuid,
            @Param("requestFingerprint") String requestFingerprint);

    /**
     * Reads a certificate as {@link EstRequestedCertificate}; the request fingerprint is {@code null} while no request
     * is attached.
     */
    @Query("""
            SELECT c.uuid AS uuid, c.state AS state, c.notAfter AS notAfter, r.fingerprint AS requestFingerprint
              FROM Certificate c
              LEFT JOIN c.certificateRequestEntity r
             WHERE c.uuid = :uuid
            """)
    Optional<EstRequestedCertificate> findEstRequestedCertificateByUuid(@Param("uuid") UUID uuid);

    /** Fetches a single certificate with all associations required by {@link Certificate#mapToChainDto()}. */
    @EntityGraph("Certificate.chainAssociations")
    Optional<Certificate> findChainWithAssociationsByUuid(UUID uuid);

    /**
     * Batch variant used when preloading a list of chain ancestors in one round-trip for
     * {@link Certificate#mapToChainDto()}.
     */
    @EntityGraph("Certificate.chainAssociations")
    List<Certificate> findChainWithAssociationsByUuidIn(List<UUID> uuids);

    @Query("SELECT c.uuid FROM Certificate c WHERE c.certificateRequestUuid = :certificateRequestUuid")
    List<UUID> findUuidsByCertificateRequestUuid(@Param("certificateRequestUuid") UUID certificateRequestUuid);

    @Query("SELECT DISTINCT signatureAlgorithm FROM Certificate")
    List<String> findDistinctSignatureAlgorithm();

    @Query("SELECT DISTINCT keySize FROM Certificate")
    List<Integer> findDistinctKeySize();

    @Query("SELECT DISTINCT publicKeyAlgorithm FROM Certificate")
    List<String> findDistinctPublicKeyAlgorithm();

    @Query("""
             SELECT COUNT(*) FROM Certificate c LEFT JOIN c.raProfile rp
             WHERE c.certificateContentId IS NOT NULL AND c.validationStatus NOT IN :skipStatuses AND c.archived = false
             AND c.certificateType IN :validatedTypes
             AND ((rp.validationEnabled is NULL AND :platformEnabled = true) OR (rp.validationEnabled = true))
            """)
    Long countCertificatesToCheckStatus(@Param("skipStatuses") List<CertificateValidationStatus> skipStatuses,
            @Param("validatedTypes") List<CertificateType> validatedTypes,
            @Param("platformEnabled") boolean platformEnabled);

    // Select certificates which have content, and they are not revoked, expired (since these statuses cannot change) or
    // archived
    // Select certificates of the types that are validated, since any other would be skipped and selected again
    // Select certificates according to platform settings, this applies to certificates which either do not have RA
    // Profile assigned or certificates which have RA Profile
    // assigned, validation for that RA Profile is null
    // Select certificates which have validation frequency set in RA Profile
    @Query("""
            SELECT c.uuid FROM Certificate c LEFT JOIN c.raProfile rp
                WHERE c.certificateContentId IS NOT NULL AND c.validationStatus NOT IN :skipStatuses AND c.archived = false
                    AND c.certificateType IN :validatedTypes
                    AND
                    (
                ((rp.validationEnabled is NULL AND :platformEnabled = true) AND (c.statusValidationTimestamp IS NULL OR c.statusValidationTimestamp <= :statusValidityEndTimestamp))
                    OR
                ((rp.validationEnabled = true) AND (c.statusValidationTimestamp IS NULL OR c.statusValidationTimestamp <= CURRENT_DATE - rp.validationFrequency DAY))
                    ) ORDER BY c.statusValidationTimestamp ASC NULLS FIRST
            """)
    List<UUID> findCertificatesToCheckStatus(
            @Param("statusValidityEndTimestamp") OffsetDateTime statusValidityEndTimestamp,
            @Param("skipStatuses") List<CertificateValidationStatus> skipStatuses,
            @Param("validatedTypes") List<CertificateType> validatedTypes,
            @Param("platformEnabled") boolean platformEnabled, Pageable pageable);

    /** Whether the certificate carries a pending-issue claim: its synchronous connector call is still running. */
    boolean existsByUuidAndPendingIssueClaimedAtIsNotNull(UUID uuid);

    // Pending-issue reaper: stale claims, i.e. synchronous connector calls that never returned. The poll-row condition
    // leaves a pollable 202 whose claim clear failed to the poller.
    @Query("""
            SELECT c.uuid FROM Certificate c
                WHERE c.state = ?#{T(com.otilm.api.model.core.certificate.CertificateState).PENDING_ISSUE}
                    AND c.pendingIssueClaimedAt IS NOT NULL
                    AND c.pendingIssueClaimedAt < :threshold
                    AND NOT EXISTS (SELECT 1 FROM CertificateStatusPoll p WHERE p.certificateUuid = c.uuid)
                ORDER BY c.pendingIssueClaimedAt ASC
            """)
    List<UUID> findStaleClaimedPendingIssueWithoutPollRow(@Param("threshold") OffsetDateTime threshold,
            Pageable pageable);

    /**
     * Clears the pending-issue claim stamp of a certificate still in {@code PENDING_ISSUE}. Returns the number of rows
     * updated (0 once it left {@code PENDING_ISSUE}).
     */
    @Modifying
    @Query("""
            UPDATE Certificate c SET c.pendingIssueClaimedAt = NULL, c.updated = CURRENT_TIMESTAMP
                WHERE c.uuid = :uuid
                    AND c.state = ?#{T(com.otilm.api.model.core.certificate.CertificateState).PENDING_ISSUE}
            """)
    int clearPendingIssueClaim(@Param("uuid") UUID uuid);

    @Modifying
    @Query("UPDATE Certificate c SET c.keyUuid = ?1 WHERE c.uuid IN ?2")
    void setKeyUuid(UUID keyUuid, List<UUID> uuids);

    @Modifying
    @Query("UPDATE Certificate c SET c.keyUuid = NULL WHERE c.keyUuid = ?1")
    void clearKeyAssociations(UUID keyUuid);

    @Modifying
    @Query("UPDATE Certificate c SET c.keyUuid = NULL WHERE c.keyUuid IN ?1")
    void clearKeyAssociationsIn(List<UUID> keyUuids);

    @Modifying
    @Query("UPDATE Certificate c SET c.altKeyUuid = NULL WHERE c.altKeyUuid = ?1")
    void clearAltKeyAssociations(UUID altKeyUuid);

    @Modifying
    @Query("UPDATE Certificate c SET c.altKeyUuid = NULL WHERE c.altKeyUuid IN ?1")
    void clearAltKeyAssociationsIn(List<UUID> altKeyUuids);

    @Modifying
    @Query("UPDATE Certificate c SET c.archived = ?1 WHERE c.uuid IN ?2")
    void archiveCertificates(boolean archive, List<UUID> uuids);

    /**
     * Sets or clears {@code pending_revoke_attributes} on a single certificate row by UUID, refreshing {@code i_upd}
     * explicitly. The column is written here and not through the entity: it is not updatable through
     * {@link Certificate}.
     */
    @Modifying
    @Query("UPDATE Certificate c SET c.pendingRevokeAttributes = :attributes, c.updated = CURRENT_TIMESTAMP "
            + "WHERE c.uuid = :uuid")
    void updatePendingRevokeAttributes(@Param("uuid") UUID uuid,
            @Param("attributes") List<RequestAttribute> attributes);

    /**
     * Writes the three validation-result columns on a single certificate row, refreshing {@code i_upd} explicitly.
     *
     * <p>
     * {@code clearAutomatically = true} detaches <em>all</em> managed entities in the calling persistence context - not
     * only the updated row. Do not call this method from a transaction that relies on other attached managed entities.
     * </p>
     */
    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query("UPDATE Certificate c " + "SET c.validationStatus = :status, "
            + "    c.statusValidationTimestamp = :timestamp, " + "    c.certificateValidationResult = :result, "
            + "    c.updated = CURRENT_TIMESTAMP " + "WHERE c.uuid = :uuid")
    void updateValidationResult(@Param("uuid") UUID uuid, @Param("status") CertificateValidationStatus status,
            @Param("timestamp") OffsetDateTime timestamp, @Param("result") String result);

    /**
     * Conditionally transitions a single certificate row from {@code ISSUED} to {@code REVOKED}. Returns the number of
     * affected rows:
     * <ul>
     * <li>1 if the transition was successful</li>
     * <li>0 if the transition state was not {@code ISSUED} - some concurrent update has already set the state</li>
     * </ul>
     *
     * <p>
     * {@code clearAutomatically = true} detaches <em>all</em> managed entities in the calling persistence context - not
     * only the updated row. Do not call this method from a transaction that relies on other attached managed entities.
     * </p>
     */
    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query("UPDATE Certificate c "
            + "SET c.state = ?#{T(com.otilm.api.model.core.certificate.CertificateState).REVOKED}, "
            + "    c.updated = CURRENT_TIMESTAMP " + "WHERE c.uuid = :uuid "
            + "  AND c.state = ?#{T(com.otilm.api.model.core.certificate.CertificateState).ISSUED}")
    int transitionIssuedToRevoked(@Param("uuid") UUID uuid);

    /**
     * Reads the current {@code state} of a certificate row by UUID.
     */
    @Query("SELECT c.state FROM Certificate c WHERE c.uuid = :uuid")
    Optional<CertificateState> findStateByUuid(@Param("uuid") UUID uuid);

    /**
     * Reads the certificate request a certificate row holds; empty when it holds none.
     */
    @Query("SELECT r FROM Certificate c JOIN c.certificateRequestEntity r WHERE c.uuid = :uuid")
    Optional<CertificateRequestEntity> findCertificateRequestByCertificateUuid(@Param("uuid") UUID uuid);

    /**
     * Reads the current {@code validationStatus} of a certificate row by UUID. A scalar projection, so it reads the
     * database even when the caller's persistence context already holds the certificate.
     */
    @Query("SELECT c.validationStatus FROM Certificate c WHERE c.uuid = :uuid")
    Optional<CertificateValidationStatus> findValidationStatusByUuid(@Param("uuid") UUID uuid);

    /** Status and diagnostics from the same validation, independent of any already managed entity. */
    record IssuedLeafValidation(CertificateValidationStatus status, String checks) {
    }

    @Query("""
            SELECT new com.otilm.core.dao.repository.CertificateRepository$IssuedLeafValidation(
                c.validationStatus, c.certificateValidationResult)
            FROM X509CertificateEntity c
            WHERE c.uuid = :uuid AND c.archived = false
              AND c.state = com.otilm.api.model.core.certificate.CertificateState.ISSUED
              AND c.subjectType = com.otilm.api.model.core.certificate.CertificateSubjectType.END_ENTITY
              AND :now BETWEEN c.notBefore AND c.notAfter
            """)
    Optional<IssuedLeafValidation> findIssuedLeafValidation(@Param("uuid") UUID uuid, @Param("now") Date now);

    /**
     * Reads the base64 content of the certificate by UUID while its request has the given fingerprint, without loading
     * the entity; empty while the certificate has no content or carries another request.
     *
     * @param requestFingerprint SHA-256 of the encoded request in lower-case hexadecimal
     */
    @Query("""
            SELECT cc.content
              FROM Certificate c
              JOIN c.certificateContent cc
              JOIN c.certificateRequestEntity r
             WHERE c.uuid = :uuid
               AND r.fingerprint = :requestFingerprint
            """)
    Optional<String> findContentByUuidAndRequestFingerprint(@Param("uuid") UUID uuid,
            @Param("requestFingerprint") String requestFingerprint);

    /**
     * Scalar projection of the RA-profile UUID — authorize without managing the full entity (so a later locking read
     * returns fresh state, not an already-managed stale instance).
     */
    @Query("SELECT c.raProfileUuid FROM Certificate c WHERE c.uuid = :uuid")
    Optional<UUID> findRaProfileUuidByUuid(@Param("uuid") UUID uuid);

    /**
     * Inconclusive revocation can mask an expiring validity period. PostgreSQL rejects escaped NULs in JSONB, so
     * normalize them in the query alone, preserving the stored diagnostics.
     */
    @Query("""
             SELECT c.uuid
                FROM Certificate c
                LEFT JOIN CertificateRelation cr
                    ON cr.id.predecessorCertificateUuid = c.uuid
                WHERE (c.validationStatus = ?#{T(com.otilm.api.model.core.certificate.CertificateValidationStatus).EXPIRING}
                    OR (c.validationStatus = ?#{T(com.otilm.api.model.core.certificate.CertificateValidationStatus).FAILED}
                        AND function('jsonb_extract_path_text',
                            text_to_jsonb(replace(c.certificateValidationResult, '\\u0000', '\\uFFFD')),
                            'certificate_validity', 'status') = 'expiring'))
                  AND c.archived = false
                  AND (
                      cr.id.predecessorCertificateUuid IS NULL
                              OR NOT EXISTS (
                                    SELECT 1
                                    FROM CertificateRelation scr
                                    JOIN Certificate sc ON sc.uuid = scr.id.successorCertificateUuid
                                    WHERE scr.id.predecessorCertificateUuid = c.uuid
                                        AND sc.state = ?#{T(com.otilm.api.model.core.certificate.CertificateState).ISSUED}
                              )
                  )
            """)
    List<UUID> findExpiringCertificatesWithoutRenewal();

    /**
     * Not compliant certificates with a reminder due at {@code now} (the run timestamp) for at least one profile. The
     * frequency counts from {@code event_created}, falling back to {@code last_sent_at}, and is inclusive because runs
     * a period apart are exactly a period apart. The listener still checks each profile.
     */
    @Query(value = """
            SELECT DISTINCT c.uuid
              FROM {h-schema}certificate c
              JOIN {h-schema}pending_notification p
                ON p.object_uuid = c.uuid AND p.resource = 'CERTIFICATE' AND p.event = 'CERTIFICATE_NOT_COMPLIANT'
              JOIN {h-schema}notification_profile_version v
                ON v.notification_profile_uuid = p.notification_profile_uuid AND v.version = p.version
             WHERE c.compliance_status = 'NOK'
               AND c.archived = false
               AND c.state = 'ISSUED'
               AND (c.validation_status IS NULL OR c.validation_status <> 'EXPIRED')
               AND (v.frequency IS NOT NULL OR v.repetitions IS NOT NULL)
               AND (v.repetitions IS NULL OR p.repetitions < v.repetitions)
               AND (v.frequency IS NULL OR COALESCE(p.event_created, p.last_sent_at) + v.frequency <= :now)
               AND NOT EXISTS (
                     SELECT 1
                       FROM {h-schema}certificate_relation cr
                       JOIN {h-schema}certificate sc ON sc.uuid = cr.successor_certificate_uuid
                      WHERE cr.predecessor_certificate_uuid = c.uuid
                        AND sc.state = 'ISSUED'
                   )
            """, nativeQuery = true)
    List<UUID> findNonCompliantCertificatesWithReminders(@Param("now") OffsetDateTime now);

    @Query(value = """
                UPDATE {h-schema}certificate
                SET subject_dn = REGEXP_REPLACE(
                         subject_dn,
                         '(^|, )(' || :oldCode || ')(=)',
                         '\\1' || :newCode || '\\3',
                         'g'
                     )
                WHERE subject_dn_normalized ~ ('(^|, )' || :oid || '=') AND uuid IN (:uuids);
            """, nativeQuery = true)
    @Modifying
    void updateCertificateSubjectDN(@Param("oid") String oid, @Param("newCode") String newCode,
            @Param("oldCode") String oldCode, @Param("uuids") Collection<UUID> uuids);

    /**
     * Fetches the UUIDs of an entire certificate ancestor chain in a single recursive CTE query, starting from the
     * certificate identified by {@code startUuid}.
     *
     * <p>
     * The returned list is ordered by traversal depth ascending, so index 0 is always the start certificate itself, and
     * the last element is the topmost ancestor found in the inventory.
     * </p>
     *
     * @param startUuid the UUID of the certificate whose chain is requested
     * @param maxDepth maximum number of hops to follow (safety cap against circular references)
     * @return ordered list of UUID strings (depth 0 = start cert, depth N = root)
     */
    @Query(value = """
            WITH RECURSIVE chain AS (
                SELECT uuid, issuer_certificate_uuid, 0 AS depth
                FROM {h-schema}certificate
                WHERE uuid = :startUuid

                UNION ALL

                SELECT c.uuid, c.issuer_certificate_uuid, chain.depth + 1
                FROM {h-schema}certificate c
                INNER JOIN chain ON chain.issuer_certificate_uuid = c.uuid
                WHERE chain.depth < :maxDepth
            )
            CYCLE uuid SET is_cycle USING cycle_path
            SELECT uuid::text FROM chain WHERE NOT is_cycle ORDER BY depth ASC
            """, nativeQuery = true)
    List<String> findCertificateChainUuids(@Param("startUuid") UUID startUuid, @Param("maxDepth") int maxDepth);

    /**
     * Fetches the base64-encoded DER contents of an entire certificate ancestor chain in a single recursive CTE query.
     * The returned list is ordered by traversal depth ascending (index 0 = start certificate). Certificates whose
     * {@code certificate_content_id} is {@code null} are excluded by the inner join.
     *
     * @param startUuid the UUID of the certificate whose chain is requested
     * @param maxDepth maximum number of hops to follow (safety cap against circular references)
     * @return ordered list of base64-encoded DER contents (depth 0 = start cert, depth N = root)
     */
    @Query(value = """
            WITH RECURSIVE chain AS (
                SELECT uuid, issuer_certificate_uuid, certificate_content_id, 0 AS depth
                FROM {h-schema}certificate
                WHERE uuid = :startUuid

                UNION ALL

                SELECT c.uuid, c.issuer_certificate_uuid, c.certificate_content_id, chain.depth + 1
                FROM {h-schema}certificate c
                INNER JOIN chain ON chain.issuer_certificate_uuid = c.uuid
                WHERE chain.depth < :maxDepth
            )
            CYCLE uuid SET is_cycle USING cycle_path
            SELECT cc.content
            FROM chain
            JOIN {h-schema}certificate_content cc ON cc.id = chain.certificate_content_id
            WHERE NOT chain.is_cycle
            ORDER BY chain.depth ASC
            """, nativeQuery = true)
    List<String> findCertificateChainContents(@Param("startUuid") UUID startUuid, @Param("maxDepth") int maxDepth);

    /**
     * Returns the UUIDs of all certificates issued directly or transitively by the given CA that are eligible for
     * validation, in a single recursive CTE query.
     *
     * <p>
     * Eligibility filters applied:
     * </p>
     * <ul>
     * <li>{@code archived = false} — archived certificates are excluded from all automated validation flows.</li>
     * <li>{@code certificate_content_id IS NOT NULL} — cannot validate without content.</li>
     * <li>{@code validation_status NOT IN ('REVOKED', 'EXPIRED')} — terminal statuses; CA trust cannot change
     * them.</li>
     * <li>{@code (rp.validation_enabled IS NULL AND platformEnabled) OR rp.validation_enabled = true} — mirrors the
     * scheduler's two-branch rule: {@code NULL} defers to the platform default; {@code true} always includes;
     * {@code false} always excludes.</li>
     * </ul>
     *
     * <p>
     * The CA certificate itself is not included in the result; callers are expected to add it separately. The
     * eligibility rules in the {@code WHERE} clause below (not archived, certificate content present, validation status
     * not REVOKED/EXPIRED, RA-profile flag falling back to the platform flag) mirror
     * {@code CertificateServiceImpl.isEligibleForRevalidation}, which applies the same rules to the CA node. Keep both
     * in sync.
     * </p>
     *
     * <p>
     * Traversal is capped at {@code maxDepth} levels. PostgreSQL's native {@code CYCLE} clause detects cycles in
     * corrupt data (e.g. a self-signed root whose {@code issuer_certificate_uuid} points back to itself).
     * </p>
     *
     * @param caUuid UUID of the issuing CA certificate
     * @param platformEnabled value of the platform-level certificate validation {@code enabled} flag; applied to
     * certificates whose RA profile has no explicit {@code validation_enabled} override
     * @param maxDepth maximum number of hops to follow (safety cap against circular references)
     * @return unordered set of UUIDs for all eligible descendants
     */
    @Query(value = """
            WITH RECURSIVE subtree AS (
                SELECT uuid, 0 AS depth
                FROM {h-schema}certificate
                WHERE issuer_certificate_uuid = :caUuid
                UNION ALL
                SELECT c.uuid, subtree.depth + 1
                FROM {h-schema}certificate c
                INNER JOIN subtree ON c.issuer_certificate_uuid = subtree.uuid
                WHERE subtree.depth < :maxDepth
            )
            CYCLE uuid SET is_cycle USING path
            SELECT s.uuid FROM subtree s
            INNER JOIN {h-schema}certificate c ON c.uuid = s.uuid
            LEFT JOIN {h-schema}ra_profile rp ON rp.uuid = c.ra_profile_uuid
            WHERE NOT s.is_cycle
              AND c.archived = false
              AND c.certificate_content_id IS NOT NULL
              AND c.validation_status NOT IN (
                  ?#{T(com.otilm.api.model.core.certificate.CertificateValidationStatus).REVOKED.name()},
                  ?#{T(com.otilm.api.model.core.certificate.CertificateValidationStatus).EXPIRED.name()}
              )
              AND (
                  (rp.validation_enabled IS NULL AND :platformEnabled = true)
                  OR rp.validation_enabled = true
              )
            """, nativeQuery = true)
    Set<UUID> findAllDescendantCertificatesEligibleForValidation(@Param("caUuid") UUID caUuid,
            @Param("platformEnabled") boolean platformEnabled, @Param("maxDepth") int maxDepth);

    @Query(value = """
                UPDATE {h-schema}certificate
                SET issuer_dn = REGEXP_REPLACE(
                        issuer_dn,
                        '(^|, )(' || :oldCode || ')(=)',
                        '\\1' || :newCode || '\\3',
                        'g'
                    )
                WHERE issuer_dn_normalized ~ ('(^|, )' || :oid || '=') AND uuid IN (:uuids);
            """, nativeQuery = true)
    @Modifying
    void updateCertificateIssuerDN(@Param("oid") String oid, @Param("newCode") String newCode,
            @Param("oldCode") String oldCode, @Param("uuids") Collection<UUID> uuids);

    /**
     * Populates almost all of the {@link CertificateDto} properties for the page of certificates the uuid list names.
     *
     * <p>
     * Groups need to be retrieved separately and set to the DTO.
     *
     * <p>
     * Carries no ORDER BY: the ordering the listing asked for lives in the rank of that list, and an ORDER BY here
     * would replace it. Callers rank the result with {@code SortOrderBuilder.rankBy}.
     */
    @Query("""
            SELECT new com.otilm.api.model.core.certificate.CertificateDto(
                c.uuid, c.commonName, c.serialNumber, c.issuerCommonName, c.issuerDn, c.subjectDn, c.notBefore, c.notAfter,
                c.publicKeyAlgorithm, c.altPublicKeyAlgorithm, c.signatureAlgorithm, c.altSignatureAlgorithm, c.hybridCertificate,
                c.keySize, c.altKeySize, c.state, c.validationStatus,
                ra.uuid, ra.name, ra.enabled, ra.authorityInstanceReferenceUuid,
                c.fingerprint, oa.ownerUsername, oa.ownerUuid, c.certificateType, c.issuerSerialNumber, c.complianceStatus,
                c.issuerCertificateUuid,
                (CASE WHEN c.keyUuid IS NOT NULL AND EXISTS
                    (SELECT 1 FROM CryptographicKeyItem i WHERE i.keyUuid = c.keyUuid
                        AND i.type = ?#{T(com.otilm.api.model.common.enums.cryptography.KeyType).PRIVATE_KEY}
                        AND i.state = ?#{T(com.otilm.api.model.core.cryptography.key.KeyState).ACTIVE}
                    )
                    THEN true ELSE false END
                ),
                c.trustedCa, c.archived
            )
            FROM Certificate c
            LEFT JOIN OwnerAssociation oa ON oa.objectUuid = c.uuid
            LEFT JOIN RaProfile ra ON ra.uuid = c.raProfileUuid
            WHERE c.uuid IN ?1
            """)
    List<CertificateDto> findCertificateDtosByUuidsIn(List<UUID> uuids);

    /**
     * The issued, not archived certificates of the RA profile with the serial number, content included. Serial numbers
     * are unique only per issuer, so the caller must still tell the candidates apart by their issuer.
     *
     * @param serialNumber lower-case hexadecimal without leading zeros, as the certificate table stores it
     */
    @Query("""
            SELECT c
              FROM Certificate c
              LEFT JOIN FETCH c.certificateContent
             WHERE c.serialNumber = :serialNumber
               AND c.raProfileUuid = :raProfileUuid
               AND c.state = com.otilm.api.model.core.certificate.CertificateState.ISSUED
               AND c.archived = false
            """)
    List<Certificate> findIssuedNotArchivedBySerialNumberAndRaProfile(@Param("serialNumber") String serialNumber,
            @Param("raProfileUuid") UUID raProfileUuid);

    /** Whether key-generating locations renewed the certificate, or are renewing it. */
    @Query("SELECT COUNT(r) > 0 FROM CertificateRenewalLocation r WHERE r.certificateUuid = :certificateUuid")
    boolean hasLocationRenewals(@Param("certificateUuid") UUID certificateUuid);

    /** Sets the issuer of a certificate of any type, for a type whose issuer is told by its reference alone. */
    @Modifying
    @Query("UPDATE #{#entityName} c SET c.issuerCertificateUuid = :issuerUuid, c.updated = CURRENT_TIMESTAMP "
            + "WHERE c.uuid = :uuid")
    void updateIssuerCertificate(@Param("uuid") UUID uuid, @Param("issuerUuid") UUID issuerUuid);

    /** Sets the signature algorithm of a certificate of any type. */
    @Modifying
    @Query("UPDATE #{#entityName} c SET c.signatureAlgorithm = :signatureAlgorithm, c.updated = CURRENT_TIMESTAMP "
            + "WHERE c.uuid = :uuid")
    void updateSignatureAlgorithm(@Param("uuid") UUID uuid, @Param("signatureAlgorithm") String signatureAlgorithm);

    /**
     * Locks the certificates of the RA Profiles about to be deleted, in UUID order. A certificate moved away while the
     * lock waits is left out, so the deletion does not overwrite the move.
     */
    @Query(value = "SELECT uuid FROM {h-schema}certificate WHERE ra_profile_uuid IN (:raProfileUuids) ORDER BY uuid FOR NO KEY UPDATE",
            nativeQuery = true)
    List<UUID> lockByRaProfileUuids(@Param("raProfileUuids") Collection<UUID> raProfileUuids);

    /**
     * Locks the certificates in UUID order before a statement that writes them all, as every bulk writer of them does.
     */
    @Query(value = "SELECT uuid FROM {h-schema}certificate WHERE uuid IN (:uuids) ORDER BY uuid FOR NO KEY UPDATE",
            nativeQuery = true)
    List<UUID> lockInUuidOrder(@Param("uuids") Collection<UUID> uuids);

    /**
     * Locks the certificates as {@link #lockInUuidOrder} does, for their deletion: {@code FOR UPDATE} also waits for a
     * row that refers to one through a foreign key, such as a trust row being added, which the delete would otherwise
     * wait for while holding the certificate.
     */
    @Query(value = "SELECT uuid FROM {h-schema}certificate WHERE uuid IN (:uuids) ORDER BY uuid FOR UPDATE",
            nativeQuery = true)
    List<UUID> lockForDeletionInUuidOrder(@Param("uuids") Collection<UUID> uuids);

    /**
     * Locks the certificate as a reference to it from another row would. A writer that is about to refer to it takes
     * this before it writes the referring row, so it waits for a deletion of the certificate instead of holding that
     * row while the deletion waits to clear it. It flushes nothing, so a writer may take it once its own entity is
     * changed but not yet written.
     */
    @QueryHints(@QueryHint(name = "org.hibernate.flushMode", value = "MANUAL"))
    @Query(value = "SELECT uuid FROM {h-schema}certificate WHERE uuid = :uuid FOR KEY SHARE", nativeQuery = true)
    List<UUID> lockAsReferenced(@Param("uuid") UUID uuid);

    /**
     * Locks the certificates bound to the keys, as key or alternative key, in UUID order before their associations are
     * cleared, which takes two statements that would otherwise lock them in two different orders.
     */
    @Query(value = "SELECT uuid FROM {h-schema}certificate WHERE key_uuid IN (:keyUuids) OR alt_key_uuid IN (:keyUuids) ORDER BY uuid FOR NO KEY UPDATE",
            nativeQuery = true)
    List<UUID> lockByKeyUuids(@Param("keyUuids") Collection<UUID> keyUuids);

    /** What decides whether the RA Profile of a certificate may be switched, as committed. */
    interface RaProfileSwitchState {
        UUID getRaProfileUuid();

        Boolean getArchived();

        CertificateState getState();
    }

    @Query("SELECT c.raProfileUuid AS raProfileUuid, c.archived AS archived, c.state AS state FROM Certificate c WHERE c.uuid = :uuid")
    Optional<RaProfileSwitchState> findRaProfileSwitchState(@Param("uuid") UUID uuid);

    @Query(value = "SELECT uuid FROM {h-schema}certificate WHERE public_key_fingerprint = :fingerprint OR alt_key_fingerprint = :fingerprint ORDER BY uuid FOR NO KEY UPDATE",
            nativeQuery = true)
    List<UUID> lockByKeyFingerprint(@Param("fingerprint") String fingerprint);

    @Query(value = "SELECT uuid FROM {h-schema}certificate WHERE issuer_dn_normalized ~ ('(^|, )' || :oid || '=') OR subject_dn_normalized ~ ('(^|, )' || :oid || '=') ORDER BY uuid FOR NO KEY UPDATE",
            nativeQuery = true)
    List<UUID> lockByDnAttributeOid(@Param("oid") String oid);
}
