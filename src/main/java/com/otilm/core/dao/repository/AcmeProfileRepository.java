package com.otilm.core.dao.repository;

import com.otilm.core.dao.entity.RaProfile;
import com.otilm.core.dao.entity.acme.AcmeProfile;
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
public interface AcmeProfileRepository extends SecurityFilterRepository<AcmeProfile, Long> {
    Optional<AcmeProfile> findByUuid(UUID uuid);

    boolean existsByName(String name);

    @EntityGraph(attributePaths = {"raProfile"})
    Optional<AcmeProfile> findByName(String name);

    List<AcmeProfile> findByRaProfile(RaProfile raProfile);

    /**
     * The profile under a row lock, for a decision that must not be taken on a copy read earlier: an edit can change
     * what a profile requires while a protocol request is still deciding against it.
     */
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("SELECT p FROM AcmeProfile p WHERE p.uuid = :uuid")
    Optional<AcmeProfile> findAndLockByUuid(UUID uuid);

    /**
     * Locks, in UUID order, the profiles whose default is one of the RA Profiles, as every path that locks several
     * profiles takes them. A profile moved to another RA Profile by a transaction this statement waits for no longer
     * matches once that transaction commits, and is left unlocked.
     */
    @Query(value = """
            SELECT uuid FROM {h-schema}acme_profile
            WHERE ra_profile_uuid IN (:raProfileUuids)
            ORDER BY uuid
            FOR NO KEY UPDATE
            """, nativeQuery = true)
    List<UUID> lockByRaProfileUuids(@Param("raProfileUuids") Collection<UUID> raProfileUuids);

    /**
     * Locks the profile against changes for an order, before its RA Profile and account, as every path that locks those
     * takes them.
     */
    @Query(value = "SELECT uuid FROM {h-schema}acme_profile WHERE uuid = :uuid FOR SHARE", nativeQuery = true)
    List<UUID> lockSharedByUuid(@Param("uuid") UUID uuid);

    /**
     * Removes the RA Profiles as the default of the given profiles, which the caller has locked; a profile moved to
     * another RA Profile keeps it. The statement bypasses auditing, so the caller passes the author and the time.
     */
    @Modifying(flushAutomatically = true)
    @Query("UPDATE AcmeProfile p SET p.raProfileUuid = NULL, p.author = :author, p.updated = :now "
            + "WHERE p.uuid IN :acmeProfileUuids AND p.raProfileUuid IN :raProfileUuids")
    void removeDefaultRaProfiles(@Param("acmeProfileUuids") Collection<UUID> acmeProfileUuids,
            @Param("raProfileUuids") Collection<UUID> raProfileUuids, @Param("author") String author,
            @Param("now") OffsetDateTime now);

    /**
     * The profiles that accept the given secret as an External Account Binding key. Native because the column is a
     * PostgreSQL array and JPQL has no containment operator for one.
     */
    @Query(value = "SELECT p.* FROM {h-schema}acme_profile p WHERE :secretUuid = ANY(p.eab_secret_uuids)",
            nativeQuery = true)
    List<AcmeProfile> findByEabSecretUuid(@Param("secretUuid") UUID secretUuid);
}
