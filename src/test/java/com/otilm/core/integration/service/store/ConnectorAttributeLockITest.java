package com.otilm.core.integration.service.store;

import com.otilm.core.dao.repository.ConnectorRepository;
import com.otilm.core.service.store.ConnectorAttributeLock;
import com.otilm.core.util.BaseSpringBootTest;
import java.time.Duration;
import java.util.UUID;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.OptimisticLockingFailureException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;

import static com.otilm.core.util.builders.ConnectorBuilder.aConnector;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class ConnectorAttributeLockITest extends BaseSpringBootTest {

    @Autowired
    private ConnectorAttributeLock lock;
    @Autowired
    private ConnectorRepository connectorRepository;
    @Autowired
    private JdbcTemplate jdbcTemplate;
    @Autowired
    private PlatformTransactionManager transactionManager;

    private UUID connectorUuid;

    @BeforeEach
    void createConnector() {
        connectorUuid = connectorRepository
                .saveAndFlush(aConnector().withName("locked").withUrl("http://locked").build())
                .getUuid();
    }

    @Test
    void givesUp_whenAnotherTransactionOutlastsTheWaitLimit() {
        // given
        var shortLimit = Duration.ofMillis(200);

        // when
        ThrowingCallable acquire = () -> runInTransaction(() -> {
            keepConnectorInUse();
            runInTransaction(() -> lock.acquire(connectorUuid, shortLimit));
        });

        // then
        assertThatThrownBy(acquire)
                .isInstanceOf(OptimisticLockingFailureException.class)
                .hasMessageContaining(connectorUuid.toString());
    }

    @Test
    void stopsWaiting_whenTheThreadIsInterrupted() {
        // given
        var longLimit = Duration.ofMinutes(5);

        // when
        ThrowingCallable acquire = () -> runInTransaction(() -> {
            keepConnectorInUse();
            runInTransaction(() -> {
                Thread.currentThread().interrupt();
                lock.acquire(connectorUuid, longLimit);
            });
        });

        // then
        assertThatThrownBy(acquire)
                .isInstanceOf(IllegalStateException.class)
                .hasCauseInstanceOf(InterruptedException.class);
        assertThat(Thread.interrupted()).isTrue();
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    /** Takes the lock a new row referencing the connector takes. */
    private void keepConnectorInUse() {
        jdbcTemplate.queryForList("SELECT uuid FROM connector WHERE uuid = ? FOR KEY SHARE", connectorUuid);
    }

    private void runInTransaction(Runnable work) {
        TransactionTemplate own = new TransactionTemplate(transactionManager);
        own.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
        own.executeWithoutResult(status -> work.run());
    }
}
