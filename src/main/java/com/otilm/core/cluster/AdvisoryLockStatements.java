package com.otilm.core.cluster;

import jakarta.persistence.EntityManager;
import java.util.Collection;

/**
 * {@code AdvisoryLocks} and {@link ClusterOperationSynchronizer} both run these statements, so equal keys address the
 * same lock. A lock lasts until its transaction ends, so outside a transaction it is released within its own statement.
 */
public final class AdvisoryLockStatements {

    private AdvisoryLockStatements() {
    }

    public static void lock(EntityManager entityManager, String key) {
        entityManager
                .createNativeQuery("SELECT pg_advisory_xact_lock(hashtext(:key))")
                .setParameter("key", key)
                .getSingleResult();
    }

    public static boolean tryLock(EntityManager entityManager, String key) {
        return (boolean) entityManager
                .createNativeQuery("SELECT pg_try_advisory_xact_lock(hashtext(:key))")
                .setParameter("key", key)
                .getSingleResult();
    }

    public static void lock(EntityManager entityManager, ClusterOperation operation) {
        entityManager
                .createNativeQuery("SELECT pg_advisory_xact_lock(:key)")
                .setParameter("key", operation.lockKey())
                .getSingleResult();
    }

    public static boolean tryLock(EntityManager entityManager, ClusterOperation operation) {
        return (boolean) entityManager
                .createNativeQuery("SELECT pg_try_advisory_xact_lock(:key)")
                .setParameter("key", operation.lockKey())
                .getSingleResult();
    }

    /**
     * The sort sits in a subquery the planner cannot flatten, so two batches of overlapping keys take their shared
     * locks in the same order.
     */
    public static void lockAll(EntityManager entityManager, Collection<String> keys) {
        if (keys.isEmpty()) {
            return;
        }
        entityManager
                .createNativeQuery("SELECT pg_advisory_xact_lock(id) FROM (SELECT DISTINCT hashtext(k) AS id"
                        + " FROM unnest(CAST(:keys AS text[])) AS k ORDER BY id) AS ids")
                .setParameter("keys", keys.toArray(String[]::new))
                .getResultList();
    }
}
