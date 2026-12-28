package com.otilm.core.events.transaction;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;

/**
 * Runs follow-up on the caller's thread once the caller's transaction commits, and drops it on rollback. Without a
 * transaction the follow-up runs at once. A writer called from follow-up commits its own rows.
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class AfterCommit {

    private final FollowUpRunner followUpRunner;

    /** Runs follow-up that may be lost, such as a notification: its failure is logged and the caller continues. */
    public void run(Runnable followUp) {
        runOrDefer(new FollowUp(null, followUp));
    }

    /**
     * Runs follow-up that carries the caller's work, such as an action message. Its failure reaches the caller after
     * the other follow-up has run, while the commit stands.
     *
     * @param subject names the lost work in the log
     */
    public void runRequired(Object subject, Runnable followUp) {
        runOrDefer(new FollowUp(Objects.requireNonNull(subject), followUp));
    }

    /** Runs follow-up as {@link #run} does, unless the transaction already registered some under an equal key. */
    public void runOnce(Object key, Runnable followUp) {
        if (!defersFollowUp() || pendingFollowUps().keys.add(key)) {
            run(followUp);
        }
    }

    /** Runs follow-up as {@link #run} does, after everything registered through the other methods. */
    public void runLast(Runnable followUp) {
        FollowUp last = new FollowUp(null, followUp);
        if (defersFollowUp()) {
            pendingFollowUps().last.add(last);
        } else {
            runAll(List.of(last));
        }
    }

    /** Requires the current transaction to be active and to accept callbacks. */
    public boolean defersFollowUp() {
        boolean insideTransaction = TransactionSynchronizationManager.isActualTransactionActive();
        boolean acceptsCallbacks = TransactionSynchronizationManager.isSynchronizationActive();
        return insideTransaction && acceptsCallbacks;
    }

    private void runOrDefer(FollowUp followUp) {
        if (defersFollowUp()) {
            pendingFollowUps().ordinary.add(followUp);
        } else {
            runAll(List.of(followUp));
        }
    }

    /** One synchronization serves the whole transaction, because each suspension visits every registered one. */
    private PendingFollowUps pendingFollowUps() {
        for (TransactionSynchronization registered : TransactionSynchronizationManager.getSynchronizations()) {
            if (registered instanceof PendingFollowUps pending) {
                return pending;
            }
        }
        PendingFollowUps pending = new PendingFollowUps();
        TransactionSynchronizationManager.registerSynchronization(pending);
        return pending;
    }

    private void runAll(List<FollowUp> followUps) {
        RuntimeException requiredFailure = null;
        for (FollowUp followUp : followUps) {
            try {
                followUpRunner.runWithoutTransaction(followUp.action());
            } catch (RuntimeException e) {
                if (followUp.isRequired()) {
                    log.error("Required follow-up failed: {}", followUp.subject(), e);
                    requiredFailure = requiredFailure == null ? e : requiredFailure;
                } else {
                    log.error("Follow-up failed; its caller continues", e);
                }
            }
        }
        if (requiredFailure != null) {
            throw requiredFailure;
        }
    }

    private record FollowUp(Object subject, Runnable action) {

        boolean isRequired() {
            return subject != null;
        }
    }

    private final class PendingFollowUps implements TransactionSynchronization {

        private final List<FollowUp> ordinary = new ArrayList<>();
        private final List<FollowUp> last = new ArrayList<>();
        private final Set<Object> keys = new HashSet<>();

        @Override
        public void afterCommit() {
            runAll(ordinary);
        }

        @Override
        public void afterCompletion(int status) {
            if (status == STATUS_COMMITTED) {
                runAll(last);
            }
        }
    }
}
