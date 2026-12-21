package com.otilm.core.dao.repository.acme;

import com.otilm.core.dao.entity.acme.AcmeOrder;
import com.otilm.core.dao.repository.SecurityFilterRepository;
import jakarta.persistence.LockModeType;
import jakarta.persistence.QueryHint;
import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.jpa.repository.QueryHints;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

@Repository
public interface AcmeOrderRepository extends SecurityFilterRepository<AcmeOrder, Long> {

    Optional<AcmeOrder> findByUuid(UUID uuid);

    Optional<AcmeOrder> findByOrderId(String orderId);

    Optional<AcmeOrder> findByCertificateId(String certificateId);

    boolean existsByCertificateReferenceUuidAndAcmeAccountUuid(UUID certificateUuid, UUID acmeAccountUuid);

    /**
     * Whether a live order of any account replaces the certificate: one that is neither invalid nor a pending or ready
     * order past its expiry, which is only marked invalid when its account is next used.
     */
    @Query("""
            SELECT COUNT(o) > 0 FROM AcmeOrder o
            WHERE o.replacesCertificateUuid = :certificateUuid
              AND o.status <> com.otilm.api.model.core.acme.OrderStatus.INVALID
              AND (o.status NOT IN (com.otilm.api.model.core.acme.OrderStatus.PENDING,
                                    com.otilm.api.model.core.acme.OrderStatus.READY)
                   OR o.expires IS NULL OR o.expires > CURRENT_TIMESTAMP)
            """)
    boolean existsLiveOrderReplacing(@Param("certificateUuid") UUID certificateUuid);

    /**
     * Locks the orders that refer to the certificates in UUID order, as the deactivation of an account takes its
     * orders, before the certificates' deletion clears the references in whatever order the foreign keys reach them.
     */
    @QueryHints(@QueryHint(name = "org.hibernate.flushMode", value = "MANUAL"))
    @Query(value = """
            SELECT uuid FROM {h-schema}acme_order
             WHERE certificate_ref IN (:certificateUuids) OR replaces_certificate_uuid IN (:certificateUuids)
             ORDER BY uuid FOR NO KEY UPDATE
            """, nativeQuery = true)
    List<UUID> lockReferringToCertificates(@Param("certificateUuids") Collection<UUID> certificateUuids);

    @Query("SELECT o.uuid FROM AcmeOrder o WHERE o.acmeAccountUuid = :acmeAccountUuid ORDER BY o.uuid")
    List<UUID> findUuidsByAcmeAccountUuid(@Param("acmeAccountUuid") UUID acmeAccountUuid);

    @Query("SELECT o.acmeAccountUuid FROM AcmeOrder o WHERE o.uuid = :uuid")
    Optional<UUID> findAcmeAccountUuidByUuid(@Param("uuid") UUID uuid);

    /**
     * Locks the order row ({@code SELECT ... FOR UPDATE}) so that every status write to the order, its authorizations
     * and their challenges is serialised on it. Must be called inside an active transaction, otherwise the lock is
     * released as soon as the query completes.
     */
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    Optional<AcmeOrder> findWithLockByUuid(UUID uuid);

    @Modifying
    @Query("""
            UPDATE AcmeOrder o SET o.errorDetail = :errorDetail, o.updated = CURRENT_TIMESTAMP
            WHERE o.certificateReferenceUuid = :certificateUuid
            """)
    void recordErrorDetailByCertificate(UUID certificateUuid, String errorDetail);

    /**
     * Marks the account's orders that expired before they were finalized invalid. Lock the account first, as
     * {@link AcmeAccountRepository#lockByUuid} does. The orders are locked in UUID order before any is written, the
     * order every other path that locks several orders of one account takes them in, so this cannot hold one order
     * while waiting for another that such a path holds.
     *
     * @return the number of orders marked invalid
     */
    @Modifying(flushAutomatically = true)
    @Query(value = """
            WITH expired AS MATERIALIZED (
                SELECT uuid FROM {h-schema}acme_order
                WHERE account_uuid = :accountUuid AND expires <= statement_timestamp() AND status NOT IN ('INVALID', 'VALID')
                ORDER BY uuid
                FOR UPDATE
            )
            UPDATE {h-schema}acme_order SET status = 'INVALID', i_upd = CURRENT_TIMESTAMP
            WHERE uuid IN (SELECT uuid FROM expired)
            """,
            nativeQuery = true)
    int invalidateExpiredOrders(@Param("accountUuid") UUID accountUuid);
}
