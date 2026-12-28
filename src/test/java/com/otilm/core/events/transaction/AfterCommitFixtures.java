package com.otilm.core.events.transaction;

/** Builds the port for tests without a Spring context. Follow-up runs inside whatever transaction is open. */
public final class AfterCommitFixtures {

    private AfterCommitFixtures() {
    }

    public static AfterCommit afterCommit() {
        return new AfterCommit(new FollowUpRunner());
    }
}
