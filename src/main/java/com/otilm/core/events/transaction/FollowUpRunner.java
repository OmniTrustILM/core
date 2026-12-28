package com.otilm.core.events.transaction;

import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

/**
 * Lets {@link AfterCommit} suspend a transaction. It is a bean of its own because Spring applies {@code @Transactional}
 * only to calls that go through a bean's proxy.
 */
@Component
class FollowUpRunner {

    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    public void runWithoutTransaction(Runnable followUp) {
        followUp.run();
    }
}
