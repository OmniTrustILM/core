package com.otilm.core.dao.repository.acme;

import com.otilm.core.dao.entity.acme.AcmeAccount;
import com.otilm.core.dao.repository.SecurityFilterRepository;
import java.time.OffsetDateTime;
import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.EntityGraph;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

@Repository
public interface AcmeAccountRepository extends SecurityFilterRepository<AcmeAccount, Long> {
    Optional<AcmeAccount> findByUuid(UUID uuid);

    Optional<AcmeAccount> findByAccountId(String accountId);

    /**
     * The profile comes with it: the account is read outside a transaction on the newAccount path, where a lazy
     * association would only resolve while open-in-view happened to be on.
     */
    @EntityGraph(attributePaths = {"acmeProfile"})
    AcmeAccount findByPublicKey(String publicKey);

    boolean existsByAcmeProfileUuidAndIsDefaultRaProfileTrue(UUID acmeProfileUuid);

    /**
     * Locks the account row as an update of it does, for a path that goes on to lock the account's orders: every such
     * path, and a deletion of the account or of what it belongs to, takes the account before its orders.
     */
    @Query(value = "SELECT uuid FROM {h-schema}acme_account WHERE uuid = :uuid FOR NO KEY UPDATE", nativeQuery = true)
    Optional<UUID> lockByUuid(@Param("uuid") UUID uuid);

    /**
     * Locks, in UUID order, the accounts the database deletes with the RA Profiles, before the first of them is
     * deleted: the cascade would take them RA Profile by RA Profile, against the order every other path locks accounts
     * in. Taken after the RA Profile rows.
     */
    @Query(value = """
            SELECT uuid FROM {h-schema}acme_account
            WHERE ra_profile_uuid IN (:raProfileUuids)
            ORDER BY uuid
            FOR UPDATE
            """, nativeQuery = true)
    List<UUID> lockForDeletionByRaProfileUuids(@Param("raProfileUuids") Collection<UUID> raProfileUuids);

    /**
     * Locks, in UUID order, the accounts the database deletes with the ACME Profiles, for the same reason as
     * {@link #lockForDeletionByRaProfileUuids}. Taken after the ACME Profile rows and any RA Profile rows the deletion
     * writes.
     */
    @Query(value = """
            SELECT uuid FROM {h-schema}acme_account
            WHERE acme_profile_uuid IN (:acmeProfileUuids)
            ORDER BY uuid
            FOR UPDATE
            """, nativeQuery = true)
    List<UUID> lockForDeletionByAcmeProfileUuids(@Param("acmeProfileUuids") Collection<UUID> acmeProfileUuids);

    /**
     * Counts one more failed order against the account in the database itself, so that orders of one account failing
     * concurrently cannot lose a count the way a read-modify-write of the entity would.
     */
    @Modifying(flushAutomatically = true)
    @Query("UPDATE AcmeAccount a SET a.failedOrders = a.failedOrders + 1, a.updated = :now WHERE a.uuid = :uuid")
    int incrementFailedOrders(@Param("uuid") UUID uuid, @Param("now") OffsetDateTime now);

    /**
     * Counts one more valid order against the account in the database itself, for the same reason as
     * {@link #incrementFailedOrders(UUID, OffsetDateTime)}.
     */
    @Modifying(flushAutomatically = true)
    @Query("UPDATE AcmeAccount a SET a.validOrders = a.validOrders + 1, a.updated = :now WHERE a.uuid = :uuid")
    int incrementValidOrders(@Param("uuid") UUID uuid, @Param("now") OffsetDateTime now);

    /**
     * Counts several failed orders against the account in one statement, so a caller that settles a batch of orders
     * writes the account once, after it holds every row lock it needs.
     */
    @Modifying(flushAutomatically = true)
    @Query("UPDATE AcmeAccount a SET a.failedOrders = a.failedOrders + :count, a.updated = :now WHERE a.uuid = :uuid")
    int incrementFailedOrdersBy(@Param("uuid") UUID uuid, @Param("count") int count, @Param("now") OffsetDateTime now);

    /**
     * Locks the default accounts of an ACME Profile in UUID order, so that moving them to a new RA Profile takes them
     * as every other path that writes several accounts does.
     */
    @Query(value = """
            SELECT uuid FROM {h-schema}acme_account
            WHERE acme_profile_uuid = :acmeProfileUuid AND is_default_ra_profile
            ORDER BY uuid
            FOR NO KEY UPDATE
            """, nativeQuery = true)
    List<UUID> lockDefaultAccounts(@Param("acmeProfileUuid") UUID acmeProfileUuid);

    /**
     * Moves the default accounts of an ACME Profile to its new RA Profile. Lock the profile row first, as
     * {@code AcmeProfileRepository.findAndLockByUuid} does: its row lock is what makes an account being inserted
     * meanwhile either wait and take the new RA Profile, or commit before this statement and be moved by it.
     */
    @Modifying(flushAutomatically = true, clearAutomatically = true)
    @Query("UPDATE AcmeAccount a SET a.raProfileUuid = :newRaProfileUuid WHERE a.acmeProfileUuid = :acmeProfileUuid AND a.isDefaultRaProfile = true")
    void updateRaProfileForDefaultAccounts(@Param("acmeProfileUuid") UUID acmeProfileUuid,
            @Param("newRaProfileUuid") UUID newRaProfileUuid);
}
