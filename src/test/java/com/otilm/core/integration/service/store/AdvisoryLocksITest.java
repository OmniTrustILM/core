package com.otilm.core.integration.service.store;

import com.otilm.core.cluster.ClusterOperation;
import com.otilm.core.cluster.ClusterOperationSynchronizer;
import com.otilm.core.service.store.AdvisoryLocks;
import com.otilm.core.util.BaseSpringBootTest;
import java.util.function.BooleanSupplier;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.transaction.IllegalTransactionStateException;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** PostgreSQL grants an advisory lock per connection, so a second transaction stands in for a second node. */
class AdvisoryLocksITest extends BaseSpringBootTest {

    private static final ClusterOperation SWEEP = ClusterOperation.CRYPTO_ASSET_PQC_SWEEP;

    @Autowired
    private AdvisoryLocks advisoryLocks;

    @Autowired
    private ClusterOperationSynchronizer synchronizer;

    @Autowired
    private PlatformTransactionManager transactionManager;

    @Test
    void takesTheOperation_whenNoOtherNodeHoldsIt() {
        // given — no transaction holds the sweep's lock

        // when
        boolean taken = inNewTransaction(() -> advisoryLocks.tryLock(SWEEP));

        // then
        assertThat(taken).isTrue();
    }

    @Test
    void leavesTheOperation_whenAnotherNodeHoldsItThroughAdvisoryLocks() {
        // given — the sweep's lock starts free

        // when
        boolean taken = whileHeld(() -> advisoryLocks.tryLock(SWEEP), () -> advisoryLocks.tryLock(SWEEP));

        // then
        assertThat(taken).isFalse();
    }

    @Test
    void leavesTheOperation_whenAnotherNodeHoldsItThroughTheSynchronizer() {
        // given — the sweep's lock starts free

        // when
        boolean taken = whileHeld(() -> synchronizer.tryLock(SWEEP), () -> advisoryLocks.tryLock(SWEEP));

        // then
        assertThat(taken).isFalse();
    }

    @Test
    void refusesToLock_whenNoTransactionIsActive() {
        // given — no transaction is active

        // when
        ThrowingCallable lockOutsideATransaction = () -> advisoryLocks.tryLock(SWEEP);

        // then
        assertThatThrownBy(lockOutsideATransaction).isInstanceOf(IllegalTransactionStateException.class);
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private boolean whileHeld(BooleanSupplier holder, BooleanSupplier contender) {
        return inNewTransaction(() -> {
            assertThat(holder.getAsBoolean()).as("the first node takes the free lock").isTrue();
            return inNewTransaction(contender);
        });
    }

    private boolean inNewTransaction(BooleanSupplier attempt) {
        var transaction = new TransactionTemplate(transactionManager);
        transaction.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
        return Boolean.TRUE.equals(transaction.execute(status -> attempt.getAsBoolean()));
    }
}
