package com.otilm.core.integration.cluster;

import com.otilm.core.cluster.ClusterOperation;
import com.otilm.core.cluster.ClusterOperationSynchronizer;
import com.otilm.core.util.BaseSpringBootTest;
import jakarta.persistence.PersistenceException;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.BrokenBarrierException;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import static org.assertj.core.api.Assertions.assertThatNoException;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Integration test backed by the real PostgreSQL (Testcontainers) container, since the contract of
 * {@link ClusterOperationSynchronizer} is the behaviour of {@code pg_try_advisory_xact_lock}: a transaction-scoped,
 * connection-bound advisory lock. The {@link Cluster} fixture simulates cluster nodes, each on its own thread (its own
 * pooled connection) holding its transaction open, so the nodes genuinely compete for the lock.
 */
class ClusterOperationSynchronizerITest extends BaseSpringBootTest {

    private static final long AWAIT_TIMEOUT_SECONDS = 15;

    @Autowired
    private ClusterOperationSynchronizer synchronizer;

    @Autowired
    private PlatformTransactionManager transactionManager;

    private Cluster cluster;

    @BeforeEach
    void startCluster() {
        cluster = new Cluster(synchronizer, transactionManager);
    }

    @AfterEach
    void stopCluster() {
        cluster.shutdown();
    }

    @Test
    void tryLock_returnsTrue_whenNoOtherNodeHoldsTheLock() {
        // given
        var retention = ClusterOperation.SIGNING_RECORD_RETENTION;

        // when
        boolean acquired = cluster.newNode().acquireLock(retention);

        // then
        assertTrue(acquired);
    }

    @Test
    void tryLock_returnsFalse_forSecondNode_whenSameOperationLockIsAlreadyHeld() {
        // given
        var retention = ClusterOperation.SIGNING_RECORD_RETENTION;
        cluster.newNode().acquireLock(retention);

        // when
        boolean secondNodeAcquired = cluster.newNode().acquireLock(retention);

        // then
        assertFalse(secondNodeAcquired);
    }

    @Test
    void tryLock_returnsTrue_forBothNodes_whenOperationsDiffer() {
        // given
        var retention = ClusterOperation.SIGNING_RECORD_RETENTION;
        var deleteAfterRetrieval = ClusterOperation.SIGNING_RECORD_DELETE_AFTER_RETRIEVAL;
        cluster.newNode().acquireLock(retention);

        // when
        boolean deleteAfterRetrievalAcquired = cluster.newNode().acquireLock(deleteAfterRetrieval);

        // then
        assertTrue(deleteAfterRetrievalAcquired);
    }

    @Test
    void tryLock_succeeds_forNewNode_afterHolderTransactionEnds() {
        // given
        var retention = ClusterOperation.SIGNING_RECORD_RETENTION;
        Node holder = cluster.newNode();
        holder.acquireLock(retention);
        assertFalse(cluster.newNode().acquireLock(retention), "lock must be contended while held");
        holder.releaseAndAwaitTransactionEnd();

        // when
        boolean reacquired = cluster.newNode().acquireLock(retention);

        // then
        assertTrue(reacquired);
    }

    @Test
    void tryLock_grantsLockToExactlyOneNode_whenManyCompeteConcurrentlyForSameOperation() {
        // given
        var retention = ClusterOperation.SIGNING_RECORD_RETENTION;
        var competingNodes = 8;

        // when
        long nodesThatAcquired = cluster.acquireConcurrently(retention, competingNodes);

        // then
        assertEquals(1, nodesThatAcquired);
    }

    // ── Lock ─────────────────────────────────────────────────────────────────

    @Nested
    class Lock {

        @Test
        void acquiresTheLock_whenTheHolderTransactionEnds() {
            // given
            var reconcile = ClusterOperation.TRUSTED_CERTIFICATE_RECONCILE;
            Node holder = cluster.newNode();
            holder.acquireLock(reconcile);

            // closing the executor waits for the waiter, so the holder is released first, also when a step fails
            try (ExecutorService waiterThread = Executors.newSingleThreadExecutor()) {
                try {
                    // when
                    Future<?> waiter = waiterThread
                            .submit(() -> new TransactionTemplate(transactionManager)
                                    .executeWithoutResult(status -> synchronizer.lock(reconcile)));

                    // then
                    assertThatThrownBy(() -> waiter.get(500, TimeUnit.MILLISECONDS))
                            .isInstanceOf(TimeoutException.class);
                    holder.releaseAndAwaitTransactionEnd();
                    assertThatNoException().isThrownBy(() -> waiter.get(AWAIT_TIMEOUT_SECONDS, TimeUnit.SECONDS));
                } finally {
                    holder.release();
                }
            }
        }

        @Test
        void givesUp_whenTheTransactionTimesOutWhileWaiting() {
            // given
            var reconcile = ClusterOperation.TRUSTED_CERTIFICATE_RECONCILE;
            cluster.newNode().acquireLock(reconcile);
            TransactionTemplate oneSecond = new TransactionTemplate(transactionManager);
            oneSecond.setTimeout(1);

            // when
            ThrowingCallable waitPastTheTimeout = () -> oneSecond
                    .executeWithoutResult(status -> synchronizer.lock(reconcile));

            // then
            assertThatThrownBy(waitPastTheTimeout)
                    .isInstanceOf(PersistenceException.class)
                    .hasMessageContaining("canceling statement");
        }
    }

    /**
     * Simulates a multi-node cluster against the shared database. Hands out {@link Node}s — each on its own thread, and
     * therefore its own pooled connection — and tears them all down on {@link #shutdown()}.
     */
    private static final class Cluster {

        private final ClusterOperationSynchronizer synchronizer;
        private final PlatformTransactionManager transactionManager;
        private final ExecutorService nodeThreads = Executors.newCachedThreadPool();
        private final List<Node> nodes = new ArrayList<>();

        Cluster(ClusterOperationSynchronizer synchronizer, PlatformTransactionManager transactionManager) {
            this.synchronizer = synchronizer;
            this.transactionManager = transactionManager;
        }

        /**
         * A fresh node that can attempt a lock and then hold it open until the cluster shuts down.
         */
        Node newNode() {
            Node node = new Node(synchronizer, transactionManager, nodeThreads);
            nodes.add(node);
            return node;
        }

        /**
         * Starts {@code nodeCount} nodes that all attempt the same lock at the same instant and returns how many won
         * it. The nodes open their transactions, and so borrow their pooled connections, one at a time: a burst of
         * borrowers can get fewer connections from the pool than it asks for, and a node left without one would stall
         * the others holding theirs. Once every transaction is open, the nodes are released together from a shared
         * barrier.
         */
        long acquireConcurrently(ClusterOperation operation, int nodeCount) {
            var allTransactionsOpen = new CyclicBarrier(nodeCount);
            var allNodesAttempted = new CyclicBarrier(nodeCount);
            List<Future<Boolean>> attempts = new ArrayList<>();
            for (int node = 0; node < nodeCount; node++) {
                attempts.add(attemptLockOnceAllCompete(operation, allTransactionsOpen, allNodesAttempted));
            }
            return countWinners(attempts);
        }

        /**
         * Submits one node and returns once its transaction is open. The node then waits at
         * {@code allTransactionsOpen}, grabs the lock and waits at {@code allNodesAttempted} — so it keeps the lock
         * held until every node has attempted, then commits. The returned future tells whether this node won.
         */
        private Future<Boolean> attemptLockOnceAllCompete(ClusterOperation operation, CyclicBarrier allTransactionsOpen,
                CyclicBarrier allNodesAttempted) {
            var transactionOpen = new CountDownLatch(1);
            var attempt = nodeThreads.submit(() -> new TransactionTemplate(transactionManager).execute(status -> {
                transactionOpen.countDown();
                awaitBarrier(allTransactionsOpen);
                boolean acquired = synchronizer.tryLock(operation);
                awaitBarrier(allNodesAttempted);
                return acquired;
            }));
            awaitTransactionOpen(transactionOpen);
            return attempt;
        }

        private static long countWinners(List<Future<Boolean>> attempts) {
            return attempts.stream().filter(ClusterOperationSynchronizerITest::awaitOutcome).count();
        }

        void shutdown() {
            nodes.forEach(Node::release);
            nodeThreads.shutdownNow();
        }
    }

    /**
     * A single simulated cluster node. Runs on its own thread (its own pooled connection) inside one
     * {@link TransactionTemplate}, and — win or lose — keeps that transaction open after attempting, so a lock it holds
     * stays held against other nodes until {@link #release()} or {@link #releaseAndAwaitTransactionEnd()}.
     */
    private static final class Node {

        private final ClusterOperationSynchronizer synchronizer;
        private final PlatformTransactionManager transactionManager;
        private final ExecutorService thread;
        private final CountDownLatch release = new CountDownLatch(1);
        private Future<?> heldTransaction;

        Node(ClusterOperationSynchronizer synchronizer, PlatformTransactionManager transactionManager,
                ExecutorService thread) {
            this.synchronizer = synchronizer;
            this.transactionManager = transactionManager;
            this.thread = thread;
        }

        /**
         * Attempts {@code operation}'s lock and holds the transaction open afterwards; returns whether it won.
         */
        boolean acquireLock(ClusterOperation operation) {
            var acquired = new CompletableFuture<Boolean>();
            heldTransaction = thread.submit(() -> new TransactionTemplate(transactionManager).execute(status -> {
                try {
                    boolean won = synchronizer.tryLock(operation);
                    acquired.complete(won);
                    await(release);
                    return won;
                } catch (RuntimeException e) {
                    acquired.completeExceptionally(e);
                    throw e;
                }
            }));
            return awaitOutcome(acquired);
        }

        /**
         * Commits this node's transaction (releasing any held lock) and waits until it has ended.
         */
        void releaseAndAwaitTransactionEnd() {
            release();
            awaitTransactionEnd(heldTransaction);
        }

        void release() {
            release.countDown();
        }
    }

    private static boolean awaitOutcome(Future<Boolean> acquired) {
        try {
            return Boolean.TRUE.equals(acquired.get(AWAIT_TIMEOUT_SECONDS, TimeUnit.SECONDS));
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("Interrupted while awaiting node lock attempt", e);
        } catch (ExecutionException | TimeoutException e) {
            throw new IllegalStateException("Node lock attempt failed", e);
        }
    }

    private static void await(CountDownLatch latch) {
        try {
            if (!latch.await(AWAIT_TIMEOUT_SECONDS, TimeUnit.SECONDS)) {
                throw new IllegalStateException("Timed out waiting for node to be released");
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("Interrupted while holding cluster lock", e);
        }
    }

    private static void awaitBarrier(CyclicBarrier barrier) {
        try {
            barrier.await(AWAIT_TIMEOUT_SECONDS, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("Interrupted while competing for cluster lock", e);
        } catch (BrokenBarrierException | TimeoutException e) {
            throw new IllegalStateException("Not all competing nodes reached the lock attempt", e);
        }
    }

    private static void awaitTransactionOpen(CountDownLatch transactionOpen) {
        try {
            if (!transactionOpen.await(AWAIT_TIMEOUT_SECONDS, TimeUnit.SECONDS)) {
                throw new IllegalStateException("Node did not open its transaction");
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("Interrupted while awaiting node transaction", e);
        }
    }

    private static void awaitTransactionEnd(Future<?> transaction) {
        try {
            transaction.get(AWAIT_TIMEOUT_SECONDS, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("Interrupted while awaiting holder transaction end", e);
        } catch (ExecutionException | TimeoutException e) {
            throw new IllegalStateException("Holder transaction did not end", e);
        }
    }
}
