package com.otilm.core.dao.repository;

import com.otilm.core.dao.entity.RaProfile;
import jakarta.persistence.LockModeType;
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
public interface RaProfileRepository extends SecurityFilterRepository<RaProfile, UUID> {

    Optional<RaProfile> findByUuid(UUID uuid);

    /**
     * The RA Profile under a row lock, for a write decided on what the row holds: a change committed while the lock was
     * awaited is what the decision is taken on.
     */
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("SELECT r FROM RaProfile r WHERE r.uuid = :uuid")
    Optional<RaProfile> findWithLockByUuid(@Param("uuid") UUID uuid);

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
     * Locks, in UUID order, the RA Profiles that use one of the ACME Profiles, so that a change of several takes them
     * as every other path does. An RA Profile moved to another ACME Profile by a transaction this statement waits for
     * no longer matches once that transaction commits, and is left unlocked.
     */
    @Query(value = """
            SELECT uuid FROM {h-schema}ra_profile
            WHERE acme_profile_uuid IN (:acmeProfileUuids)
            ORDER BY uuid
            FOR NO KEY UPDATE
            """, nativeQuery = true)
    List<UUID> lockByAcmeProfileUuids(@Param("acmeProfileUuids") Collection<UUID> acmeProfileUuids);

    /**
     * Deactivates ACME on the RA Profiles that still use one of the ACME Profiles. The statement bypasses auditing, so
     * the caller passes the author.
     */
    @Modifying(flushAutomatically = true)
    @Query("UPDATE RaProfile r SET r.acmeProfileUuid = NULL, r.author = :author, r.updated = CURRENT_TIMESTAMP "
            + "WHERE r.acmeProfileUuid IN :acmeProfileUuids")
    void removeAcmeProfiles(@Param("acmeProfileUuids") Collection<UUID> acmeProfileUuids,
            @Param("author") String author);

    /**
     * Locks the RA Profiles about to be deleted, in UUID order, so that the ACME Accounts the database deletes with
     * them can be locked after them and before the first is deleted. The lock leaves foreign-key checks of rows that
     * refer to them, such as a certificate moved to one, free to go on until the row itself is deleted, and holds off
     * {@link #lockSharedByUuid}, which every write that adds an ACME Account to an RA Profile takes first.
     */
    @Query(value = "SELECT uuid FROM {h-schema}ra_profile WHERE uuid IN (:uuids) ORDER BY uuid FOR NO KEY UPDATE",
            nativeQuery = true)
    List<UUID> lockForDeletion(@Param("uuids") Collection<UUID> uuids);

    /**
     * Locks the RA Profile for share before an ACME Account is added to it or an order is made under it: the lock waits
     * for a deletion of the RA Profile and for a change of its ACME Profile, and returns nothing once the RA Profile is
     * gone.
     */
    @Query(value = "SELECT uuid FROM {h-schema}ra_profile WHERE uuid = :uuid FOR SHARE", nativeQuery = true)
    List<UUID> lockSharedByUuid(@Param("uuid") UUID uuid);

    boolean existsByUuidAndEnabledTrue(UUID uuid);

    /**
     * Locks the RA Profile as {@link #lockSharedByUuid} does while it still has the given authority, and returns
     * nothing once it is gone or has another authority.
     */
    @Query(value = """
            SELECT uuid FROM {h-schema}ra_profile
             WHERE uuid = :uuid AND authority_instance_ref_uuid IS NOT DISTINCT FROM CAST(:authorityUuid AS uuid)
               FOR SHARE
            """, nativeQuery = true)
    List<UUID> lockSharedWithAuthority(@Param("uuid") UUID uuid, @Param("authorityUuid") UUID authorityUuid);

    /**
     * A digest of the authority of the RA Profile and of the attribute mappings of both. An edit that changes what the
     * authority is sent with the RA Profile replaces a mapping, and a replaced mapping gets a new UUID even when its
     * value returns to an earlier one. Read before an authority is called and again under
     * {@link #lockSharedWithAuthority}, it tells whether the answer still holds for the RA Profile as it stands.
     *
     * @return {@code null} when the RA Profile does not exist
     */
    @Query(value = """
            SELECT md5(COALESCE(CAST(r.authority_instance_ref_uuid AS text), '') || '|' || COALESCE((
                       SELECT string_agg(CAST(a.uuid AS text), ',' ORDER BY a.uuid)
                         FROM {h-schema}attribute_content_2_object a
                        WHERE (a.object_type = 'RA_PROFILE' AND a.object_uuid = r.uuid)
                           OR (a.object_type = 'AUTHORITY' AND a.object_uuid = r.authority_instance_ref_uuid)), ''))
              FROM {h-schema}ra_profile r
             WHERE r.uuid = :uuid
            """, nativeQuery = true)
    String findAttributesFingerprint(@Param("uuid") UUID uuid);

    /** Locks the RA Profiles in UUID order as {@link #lockSharedByUuid} locks one. */
    @Query(value = "SELECT uuid FROM {h-schema}ra_profile WHERE uuid IN (:uuids) ORDER BY uuid FOR SHARE",
            nativeQuery = true)
    List<UUID> lockSharedInUuidOrder(@Param("uuids") Collection<UUID> uuids);

    /** Locks the RA Profile of the given name as {@link #lockSharedByUuid} does. */
    @Query(value = "SELECT uuid FROM {h-schema}ra_profile WHERE name = :name FOR SHARE", nativeQuery = true)
    List<UUID> lockSharedByName(@Param("name") String name);

    List<RaProfile> findAllByScepProfileUuid(UUID scepProfileUuid);

    List<RaProfile> findAllByCmpProfileUuid(UUID cmpProfileUuid);

    List<RaProfile> findAllByEstProfileUuid(UUID estProfileUuid);

    boolean existsByEstProfileUuid(UUID estProfileUuid);

    List<RaProfile> findAllByUuidIn(List<UUID> uuids);
}
