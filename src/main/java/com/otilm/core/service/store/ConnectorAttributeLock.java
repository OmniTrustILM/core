package com.otilm.core.service.store;

import jakarta.persistence.EntityManager;
import java.sql.Connection;
import java.sql.Savepoint;
import java.time.Duration;
import java.util.List;
import java.util.UUID;
import org.hibernate.Session;
import org.springframework.dao.OptimisticLockingFailureException;

/** Locks everything the removal of a connector's attributes changes, so that the removal itself never waits. */
@Store
public class ConnectorAttributeLock {

    private static final Duration RETRY_INTERVAL = Duration.ofMillis(50);

    private static final String DATA_ITEMS = """
            attribute_definition_uuid IN (
                SELECT uuid FROM {h-schema}attribute_definition
                WHERE connector_uuid = :connectorUuid AND type = 'DATA')
            """;

    /** Each table comes before those that reference it: a locked row can gain no new references. */
    private static final List<String> LOCK_ATTEMPTS = List
            .of(attemptToLock("connector", "uuid = :connectorUuid"),
                    attemptToLock("attribute_definition", "connector_uuid = :connectorUuid"),
                    attemptToLock("attribute_content_item", DATA_ITEMS), attemptToLock("attribute_content_2_object", """
                            connector_uuid = :connectorUuid OR attribute_content_item_uuid IN (
                                SELECT uuid FROM {h-schema}attribute_content_item WHERE %s)
                            """.formatted(DATA_ITEMS)));

    private final EntityManager entityManager;

    public ConnectorAttributeLock(EntityManager entityManager) {
        this.entityManager = entityManager;
    }

    /**
     * Takes all the locks at once. While another transaction holds one of the rows, this waits without keeping any of
     * the locks, so that transaction can write whatever it still needs.
     *
     * @throws OptimisticLockingFailureException when some row is still in use after the wait limit
     */
    public void acquire(UUID connectorUuid, Duration waitLimit) {
        entityManager.flush();
        Session session = entityManager.unwrap(Session.class);
        Savepoint unlocked = session.doReturningWork(Connection::setSavepoint);
        long deadline = System.nanoTime() + waitLimit.toNanos();
        while (!lockAll(connectorUuid)) {
            session.doWork(connection -> connection.rollback(unlocked));
            if (System.nanoTime() >= deadline) {
                throw new OptimisticLockingFailureException(
                        "The attributes of connector %s are in use by another transaction".formatted(connectorUuid));
            }
            pause();
        }
        session.doWork(connection -> connection.releaseSavepoint(unlocked));
    }

    private boolean lockAll(UUID connectorUuid) {
        return LOCK_ATTEMPTS
                .stream()
                .allMatch(attempt -> (Boolean) entityManager
                        .createNativeQuery(attempt, Boolean.class)
                        .setParameter("connectorUuid", connectorUuid)
                        .getSingleResult());
    }

    /** Builds a query that locks the matching rows not in use, and returns whether those were all of them. */
    private static String attemptToLock(String table, String condition) {
        return """
                WITH locked AS (SELECT uuid FROM {h-schema}%1$s WHERE %2$s FOR UPDATE SKIP LOCKED)
                SELECT (SELECT count(*) FROM locked) = (SELECT count(*) FROM {h-schema}%1$s WHERE %2$s)
                """.formatted(table, condition);
    }

    private static void pause() {
        try {
            Thread.sleep(RETRY_INTERVAL);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("Interrupted while waiting for the attributes of a connector", e);
        }
    }
}
