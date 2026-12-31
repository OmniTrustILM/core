package com.otilm.core.service.store;

import com.otilm.core.cluster.AdvisoryLockStatements;
import com.otilm.core.cluster.ClusterOperation;
import com.otilm.core.cluster.ClusterOperationSynchronizer;
import jakarta.persistence.EntityManager;
import java.util.Collection;

/**
 * PostgreSQL advisory locks held until the writer's transaction ends. Callers scope a lock by composing a stable prefix
 * with the entity identifier, such as {@code "signing-profile:" + uuid}. An orchestrator takes the same lock by passing
 * an equal key to {@link ClusterOperationSynchronizer}.
 */
@Store
public class AdvisoryLocks {

    private final EntityManager entityManager;

    public AdvisoryLocks(EntityManager entityManager) {
        this.entityManager = entityManager;
    }

    /** Waits until the lock is free, for at most the transaction's timeout. */
    public void lock(String key) {
        AdvisoryLockStatements.lock(entityManager, key);
    }

    /** Takes every lock in one fixed order, so two overlapping batches cannot deadlock on each other. */
    public void lockAll(Collection<String> keys) {
        AdvisoryLockStatements.lockAll(entityManager, keys);
    }

    /** Takes the operation's lock only if it is free, so a node skips work that another node is doing. */
    public boolean tryLock(ClusterOperation operation) {
        return AdvisoryLockStatements.tryLock(entityManager, operation);
    }
}
