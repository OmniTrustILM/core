package com.otilm.core.dao.repository;

import com.otilm.core.dao.entity.RaProfile;
import jakarta.persistence.LockModeType;
import jakarta.persistence.QueryHint;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.EntityGraph;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.jpa.repository.QueryHints;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

@Repository
public interface RaProfileRepository extends SecurityFilterRepository<RaProfile, UUID> {

    Optional<RaProfile> findByUuid(UUID uuid);

    /**
     * The RA Profile under a row lock, for a write decided on what the row holds: a change committed while the lock was
     * awaited is what the decision is taken on.
     */
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("SELECT r FROM RaProfile r WHERE r.uuid = :uuid")
    Optional<RaProfile> findWithLockByUuid(@Param("uuid") UUID uuid);

    @Lock(LockModeType.PESSIMISTIC_READ)
    @QueryHints(@QueryHint(name = "jakarta.persistence.lock.timeout", value = "0"))
    @Query("""
            SELECT r FROM RaProfile r
            WHERE r.uuid = :uuid AND r.authorityInstanceReferenceUuid = :authorityUuid
                AND (r.enabled = TRUE OR r.enabled IS NULL)
            """)
    Optional<RaProfile> findEnabledUnderAuthorityForShareNoWait(@Param("uuid") UUID uuid,
            @Param("authorityUuid") UUID authorityUuid);

    /** Matches the current row even if the caller already manages an older copy of the RA profile. */
    @Query("""
            SELECT COUNT(r) > 0 FROM RaProfile r
            WHERE r.uuid = :uuid AND r.authorityInstanceReferenceUuid = :authorityUuid
                AND r.authorityBindingRevision IS NOT DISTINCT FROM :revision
            """)
    boolean hasAuthorityBinding(UUID uuid, UUID authorityUuid, UUID revision);

    /** Compares the binding date and inventory creation in the same legacy audit timestamp basis. */
    @Query("""
            SELECT COUNT(c) > 0 FROM Certificate c, RaProfile r
            WHERE c.uuid = :certificateUuid AND r.uuid = c.raProfileUuid
                AND r.uuid = :raProfileUuid AND r.authorityInstanceReferenceUuid = :authorityUuid
                AND COALESCE(r.authorityBoundSince, r.updated) < c.created
            """)
    boolean wasAuthorityBoundBeforeCertificate(UUID raProfileUuid, UUID authorityUuid, UUID certificateUuid);

    /**
     * The RA Profiles with the EST Profile activated, each under a row lock, taken in one order. A row whose lock had
     * to be awaited is matched again as the other transaction committed it, so one that has been activated with another
     * EST Profile meanwhile is left out.
     */
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("SELECT r FROM RaProfile r WHERE r.estProfileUuid = :estProfileUuid ORDER BY r.uuid")
    List<RaProfile> findWithLockByEstProfileUuid(@Param("estProfileUuid") UUID estProfileUuid);

    /**
     * Loads an RA profile with its authority, connector, connector interface and the connector's function groups
     * eagerly. The function groups are fetched so callers that traverse the connector outside an active transaction
     * (e.g. request-attribute resolution under {@code Propagation.NOT_SUPPORTED}) do not depend on open-session-in-view
     * for the lazy collection.
     */
    @EntityGraph(attributePaths = {
            "authorityInstanceReference",
            "authorityInstanceReference.connectorInterface",
            "authorityInstanceReference.connector",
            "authorityInstanceReference.connector.functionGroups"})
    Optional<RaProfile> findWithAuthorityByUuid(UUID uuid);

    /** Scalar projection of the authority, read without managing the entity. */
    @Query("SELECT r.authorityInstanceReferenceUuid FROM RaProfile r WHERE r.uuid = :uuid")
    Optional<UUID> findAuthorityInstanceReferenceUuidByUuid(@Param("uuid") UUID uuid);

    /**
     * Whether a protocol is activated for the RA Profile, read from the row and not from a managed entity, which keeps
     * the activation it was loaded with.
     */
    @Query("SELECT COUNT(r) > 0 FROM RaProfile r WHERE r.uuid = :uuid AND (r.acmeProfileUuid IS NOT NULL "
            + "OR r.scepProfileUuid IS NOT NULL OR r.cmpProfileUuid IS NOT NULL OR r.estProfileUuid IS NOT NULL)")
    boolean isActivatedForAProtocol(@Param("uuid") UUID uuid);

    /** Whether the RA Profile belongs to the ACME Profile, read from the row and not from a managed entity. */
    boolean existsByUuidAndAcmeProfileUuid(UUID uuid, UUID acmeProfileUuid);

    Optional<RaProfile> findByName(String name);

    boolean existsByNameAndEstProfileUuidIsNotNull(String name);

    Optional<RaProfile> findByNameAndEnabledIsTrue(String name);

    Optional<RaProfile> findByUuidAndEnabledIsTrue(UUID uuid);

    List<RaProfile> findAllByAcmeProfileUuid(UUID acmeProfileUuid);

    @Query("SELECT r.uuid FROM RaProfile r WHERE r.acmeProfileUuid = :acmeProfileUuid")
    List<UUID> findUuidsByAcmeProfileUuid(@Param("acmeProfileUuid") UUID acmeProfileUuid);

    /**
     * Deactivates ACME on the RA Profiles that still use the ACME Profile. An RA Profile moved to another ACME Profile
     * by a transaction this statement waits for no longer matches once that transaction commits, and keeps its new
     * profile. The statement bypasses auditing, so the caller passes the author.
     */
    @Modifying(flushAutomatically = true)
    @Query("UPDATE RaProfile r SET r.acmeProfileUuid = NULL, r.author = :author, r.updated = CURRENT_TIMESTAMP "
            + "WHERE r.acmeProfileUuid = :acmeProfileUuid")
    void removeAcmeProfile(@Param("acmeProfileUuid") UUID acmeProfileUuid, @Param("author") String author);

    List<RaProfile> findAllByScepProfileUuid(UUID scepProfileUuid);

    List<RaProfile> findAllByCmpProfileUuid(UUID cmpProfileUuid);

    List<RaProfile> findAllByEstProfileUuid(UUID estProfileUuid);

    boolean existsByEstProfileUuid(UUID estProfileUuid);

    List<RaProfile> findAllByUuidIn(List<UUID> uuids);
}
