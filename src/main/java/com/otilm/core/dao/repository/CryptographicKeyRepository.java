package com.otilm.core.dao.repository;

import com.otilm.core.dao.entity.CryptographicKey;
import com.otilm.core.model.crypto.CryptographicKeyBasicModel;
import com.otilm.core.model.crypto.CryptographicKeyFullModel;
import com.otilm.core.model.crypto.ImmutableCryptographicKeyBasicModel;
import com.otilm.core.model.crypto.ImmutableCryptographicKeyFullModel;
import com.otilm.core.model.crypto.KeyOperationScope;
import com.otilm.core.model.crypto.KeyRemovalCandidate;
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
public interface CryptographicKeyRepository extends SecurityFilterRepository<CryptographicKey, UUID> {

    Optional<CryptographicKey> findByUuid(UUID uuid);

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("SELECT key FROM CryptographicKey key WHERE key.uuid = :uuid")
    Optional<CryptographicKey> findForUpdateByUuid(@Param("uuid") UUID uuid);

    /**
     * Locks the key for share before certificates are bound to it: taken before the certificates are locked, it waits
     * for a deletion of the key, which locks the key for update before the certificates bound to it, and returns
     * nothing once the key is gone.
     */
    @Query(value = "SELECT uuid FROM {h-schema}cryptographic_key WHERE uuid = :uuid FOR SHARE", nativeQuery = true)
    List<UUID> lockSharedByUuid(@Param("uuid") UUID uuid);

    @EntityGraph(attributePaths = {"groups", "owner", "items"})
    Optional<CryptographicKey> findWithAssociationsByUuid(UUID uuid);

    @EntityGraph(attributePaths = {"groups"})
    Optional<CryptographicKey> findWithGroupsByUuid(UUID uuid);

    @EntityGraph(attributePaths = {
            "groups",
            "owner",
            "items",
            "certificates",
            "altCertificates",
            "tokenProfile",
            "tokenInstanceReference.connectorInterface",
            "tokenInstanceReference.tokenProfiles"})
    Optional<CryptographicKey> findWithModelAssociationsByUuid(UUID uuid);

    default Optional<CryptographicKeyBasicModel> findBasicModelByUuid(UUID uuid) {
        return findWithGroupsByUuid(uuid).map(ImmutableCryptographicKeyBasicModel::from);
    }

    default Optional<CryptographicKeyFullModel> findFullModelByUuid(UUID uuid) {
        return findWithModelAssociationsByUuid(uuid).map(ImmutableCryptographicKeyFullModel::from);
    }

    @EntityGraph(attributePaths = {"groups", "items", "tokenInstanceReference.connectorInterface"})
    List<CryptographicKey> findWithItemsAndTokenConnectorByUuidIn(Collection<UUID> uuids);

    /** The keys as their removal from the inventory reads them, all in one query. */
    default List<KeyRemovalCandidate> findRemovalCandidatesByUuidIn(Collection<UUID> uuids) {
        return findWithItemsAndTokenConnectorByUuidIn(uuids).stream().map(KeyRemovalCandidate::from).toList();
    }

    /**
     * Loads the key with everything the signing path dereferences: its token profile, its key items, and the token
     * instance reference used to resolve the connector. Callers that sign outside a transaction must use this finder
     * rather than {@link #findByUuid(UUID)} so the traversal does not depend on open-session-in-view.
     */
    @EntityGraph(attributePaths = {"tokenProfile", "items", "tokenInstanceReference"})
    Optional<CryptographicKey> findWithKeyItemsAndTokenByUuid(UUID uuid);

    boolean existsByName(String name);

    /** The keys that hold the given public keys, with all their items. */
    @Query("""
            SELECT DISTINCT key FROM CryptographicKey key JOIN FETCH key.items
            WHERE key.uuid IN (SELECT publicKey.keyUuid FROM CryptographicKeyItem publicKey
                               WHERE publicKey.fingerprint IN :fingerprints)
            """)
    List<CryptographicKey> findWithAllItemsByItemFingerprintIn(@Param("fingerprints") Collection<String> fingerprints);

    /** The keys on the token instance that hold the given private key handles, with all their items. */
    @Query("""
            SELECT DISTINCT key FROM CryptographicKey key JOIN FETCH key.items
            WHERE key.tokenInstanceReferenceUuid = :tokenInstanceUuid AND key.handleDigest IN :handleDigests
            """)
    List<CryptographicKey> findWithAllItemsByTokenInstanceAndHandleDigestIn(
            @Param("tokenInstanceUuid") UUID tokenInstanceUuid,
            @Param("handleDigests") Collection<String> handleDigests);

    /**
     * Clears the handle digest of the key the given private key item belongs to. A key the token later keeps under the
     * same handle can then be onboarded.
     */
    @Modifying(flushAutomatically = true, clearAutomatically = true)
    @Query("""
            UPDATE CryptographicKey key
            SET key.handleDigest = NULL, key.updated = CURRENT_TIMESTAMP
            WHERE key.handleDigest IS NOT NULL
              AND key.uuid IN (SELECT item.keyUuid FROM CryptographicKeyItem item
                               WHERE item.uuid = :itemUuid
                                 AND item.type = com.otilm.api.model.common.enums.cryptography.KeyType.PRIVATE_KEY)
            """)
    void clearHandleDigestOfPrivateKey(@Param("itemUuid") UUID itemUuid);

    @Query("SELECT key.name FROM CryptographicKey key WHERE key.name IN :names")
    List<String> findNamesIn(@Param("names") Collection<String> names);

    @EntityGraph(attributePaths = {"tokenProfile", "items"})
    List<CryptographicKey> findByUuidIn(List<UUID> uuids);

    long countByTokenProfileUuid(UUID tokenProfileUuid);

    /** Counts links, including both roles when the same certificate references a key twice. */
    @Query("""
            SELECT key.uuid AS uuid,
                SUM(CASE WHEN certificate.keyUuid = key.uuid THEN 1 ELSE 0 END
                    + CASE WHEN certificate.altKeyUuid = key.uuid THEN 1 ELSE 0 END) AS associations
            FROM CryptographicKey key
            LEFT JOIN Certificate certificate ON certificate.keyUuid = key.uuid OR certificate.altKeyUuid = key.uuid
            WHERE key.uuid IN :uuids
            GROUP BY key.uuid
            """)
    List<KeyCertificateAssociationCount> getCertificateAssociationCounts(@Param("uuids") List<UUID> uuids);

    interface KeyCertificateAssociationCount {
        UUID getUuid();

        long getAssociations();
    }

    @Query("""
            SELECT new com.otilm.core.model.crypto.KeyOperationScope(key.tokenProfileUuid, key.tokenInstanceReferenceUuid)
            FROM CryptographicKey key
            WHERE key.uuid = :uuid
            """)
    Optional<KeyOperationScope> findOperationScopeByUuid(@Param("uuid") UUID uuid);

    /** Returns the connector serving the key's token when that token is on a cryptography provider v2. */
    @Query("""
            SELECT token.connectorUuid
            FROM CryptographicKey key
            JOIN key.tokenInstanceReference token
            WHERE key.uuid = :uuid AND token.connectorInterface IS NOT NULL
            """)
    Optional<UUID> findV2ConnectorUuidByUuid(@Param("uuid") UUID uuid);
}
