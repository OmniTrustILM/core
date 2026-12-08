package com.otilm.core.dao.repository;

import com.otilm.api.model.client.trustedcertificate.TrustedCertificatePlatformState;
import com.otilm.core.dao.entity.TrustedCertificate;
import com.otilm.core.model.trust.InventoryTrustMatch;
import com.otilm.core.model.trust.TrustRow;
import jakarta.persistence.LockModeType;
import java.time.OffsetDateTime;
import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.EntityGraph;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

@Repository
public interface TrustedCertificateRepository extends SecurityFilterRepository<TrustedCertificate, UUID> {

    Optional<TrustedCertificate> findByCertificateUuid(UUID certificateUuid);

    boolean existsByCertificateUuid(UUID certificateUuid);

    @Query("SELECT t.certificateUuid FROM TrustedCertificate t WHERE t.certificateUuid IN :certificateUuids")
    List<UUID> findCertificateUuidsByCertificateUuidIn(@Param("certificateUuids") Collection<UUID> certificateUuids);

    List<TrustedCertificate> findAllByPlatformTrueOrPlatformRemovalPendingTrue();

    List<TrustedCertificate> findAllByPlatformStateIn(Collection<TrustedCertificatePlatformState> states);

    @Query("""
            SELECT new com.otilm.core.model.trust.TrustRow(t.uuid, c.fingerprint, t.validation, t.platform,
                       t.platformRemovalPending, t.platformUuid)
              FROM TrustedCertificate t JOIN t.certificate c
             WHERE t.platformState IN :states OR t.platformRemovalPending = true
            """)
    List<TrustRow> findWaitingRows(@Param("states") Collection<TrustedCertificatePlatformState> states);

    @Query("""
            SELECT new com.otilm.core.model.trust.TrustRow(t.uuid, c.fingerprint, t.validation, t.platform,
                       t.platformRemovalPending, t.platformUuid)
              FROM TrustedCertificate t JOIN t.certificate c
             WHERE t.platform = true OR t.platformRemovalPending = true
            """)
    List<TrustRow> findPlatformRows();

    /** The inventory certificates that have one of the fingerprints, each with its validation trust. */
    @Query("""
            SELECT new com.otilm.core.model.trust.InventoryTrustMatch(c.fingerprint, c.uuid,
                       COALESCE(t.validation, false))
              FROM Certificate c LEFT JOIN TrustedCertificate t ON t.certificateUuid = c.uuid
             WHERE c.fingerprint IN :fingerprints
            """)
    List<InventoryTrustMatch> findInventoryTrustByFingerprintIn(@Param("fingerprints") Collection<String> fingerprints);

    @EntityGraph(attributePaths = {"certificate", "certificate.certificateContent"})
    List<TrustedCertificate> findAllWithCertificateByPlatformStateIn(
            Collection<TrustedCertificatePlatformState> states);

    @EntityGraph(attributePaths = {"certificate", "certificate.certificateContent", "certificate.raProfile"})
    Optional<TrustedCertificate> findWithCertificateByUuid(UUID uuid);

    @EntityGraph(attributePaths = {"certificate", "certificate.certificateContent"})
    Optional<TrustedCertificate> findByPlatformUuid(String platformUuid);

    /**
     * The rows the platform trusts under a uuid of its own: platform purpose, platform uuid, removal not pending, and
     * not found missing on the platform. The latest expiry comes first, as provisioning listed them.
     */
    @Query("""
            SELECT t FROM TrustedCertificate t JOIN FETCH t.certificate c LEFT JOIN FETCH c.certificateContent
             WHERE t.platform = true AND t.platformUuid IS NOT NULL AND t.platformRemovalPending = false
               AND (t.platformState IS NULL OR t.platformState <> :missing)
             ORDER BY c.notAfter DESC, t.createdAt
            """)
    List<TrustedCertificate> findPlatformTrusted(@Param("missing") TrustedCertificatePlatformState missing);

    /** The rows of one list page, with what a list item shows; in no particular order. */
    @EntityGraph(attributePaths = {"certificate", "certificate.raProfile"})
    List<TrustedCertificate> findAllWithCertificateByUuidIn(Collection<UUID> uuids);

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("SELECT t FROM TrustedCertificate t WHERE t.uuid = :uuid")
    Optional<TrustedCertificate> findByUuidForUpdate(@Param("uuid") UUID uuid);

    /** Keeps each row's checked-at timestamp: it still says when the platform last answered. */
    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query("""
            UPDATE TrustedCertificate t
               SET t.platformState = :unknown, t.platformStateMessage = :message, t.updatedAt = CURRENT_TIMESTAMP
             WHERE t.platform = true AND t.platformRemovalPending = false
               AND (t.platformState IS NULL OR t.platformState <> :missing)
            """)
    int updateUnreachable(@Param("unknown") TrustedCertificatePlatformState unknown,
            @Param("missing") TrustedCertificatePlatformState missing, @Param("message") String message);

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("SELECT t FROM TrustedCertificate t WHERE t.certificateUuid = :certificateUuid")
    Optional<TrustedCertificate> findByCertificateUuidForUpdate(@Param("certificateUuid") UUID certificateUuid);

    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query("""
            UPDATE TrustedCertificate t
               SET t.platformState = :state, t.platformStateMessage = :message, t.platformStateCheckedAt = :checkedAt,
                   t.updatedAt = CURRENT_TIMESTAMP
             WHERE t.uuid = :uuid AND t.platform = :platform AND t.platformRemovalPending = :removalPending
            """)
    int updateObservedIfIntentUnchanged(@Param("uuid") UUID uuid, @Param("platform") boolean platform,
            @Param("removalPending") boolean removalPending, @Param("state") TrustedCertificatePlatformState state,
            @Param("message") String message, @Param("checkedAt") OffsetDateTime checkedAt);

    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query("""
            UPDATE TrustedCertificate t
               SET t.platformState = :removing, t.platformStateMessage = NULL, t.platformStateCheckedAt = :checkedAt,
                   t.updatedAt = CURRENT_TIMESTAMP
             WHERE t.uuid = :uuid AND t.platform = false AND t.platformRemovalPending = true
               AND (t.platformState IS NULL OR t.platformState <> :removalFailed)
            """)
    void updateRemovingUnlessRemovalFailed(@Param("uuid") UUID uuid,
            @Param("removing") TrustedCertificatePlatformState removing,
            @Param("removalFailed") TrustedCertificatePlatformState removalFailed,
            @Param("checkedAt") OffsetDateTime checkedAt);

    /** Records the platform's uuid of a row that held none, while the row still has platform intent. */
    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query("""
            UPDATE TrustedCertificate t
               SET t.platformUuid = :platformUuid, t.updatedAt = CURRENT_TIMESTAMP
             WHERE t.uuid = :uuid AND t.platformUuid IS NULL
               AND (t.platform = true OR t.platformRemovalPending = true)
            """)
    void updatePlatformUuidWhereNone(@Param("uuid") UUID uuid, @Param("platformUuid") String platformUuid);

    /** Replaces a row's platform uuid, unless the row moved on from the one seen or lost its platform intent. */
    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query("""
            UPDATE TrustedCertificate t
               SET t.platformUuid = :platformUuid, t.updatedAt = CURRENT_TIMESTAMP
             WHERE t.uuid = :uuid AND t.platformUuid = :seen
               AND (t.platform = true OR t.platformRemovalPending = true)
            """)
    void updatePlatformUuidWhereSeen(@Param("uuid") UUID uuid, @Param("seen") String seen,
            @Param("platformUuid") String platformUuid);

    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query("""
            UPDATE TrustedCertificate t
               SET t.platformUuid = :platformUuid, t.updatedAt = CURRENT_TIMESTAMP
             WHERE t.uuid = :uuid AND t.platform = true
            """)
    int updatePlatformUuidWhereTrustedForThePlatform(@Param("uuid") UUID uuid,
            @Param("platformUuid") String platformUuid);

    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query("""
            UPDATE TrustedCertificate t
               SET t.platformState = :state, t.platformStateMessage = :message, t.platformStateCheckedAt = :checkedAt,
                   t.updatedAt = CURRENT_TIMESTAMP
             WHERE t.uuid = :uuid
            """)
    void updateObserved(@Param("uuid") UUID uuid, @Param("state") TrustedCertificatePlatformState state,
            @Param("message") String message, @Param("checkedAt") OffsetDateTime checkedAt);
}
