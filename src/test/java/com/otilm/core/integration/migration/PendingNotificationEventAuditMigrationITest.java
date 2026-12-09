package com.otilm.core.integration.migration;

import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.other.ResourceEvent;
import com.otilm.core.dao.entity.notifications.PendingNotification;
import com.otilm.core.dao.repository.notifications.PendingNotificationRepository;
import com.otilm.core.service.writer.PendingNotificationWriter;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.OffsetDateTime;
import java.util.UUID;
import javax.sql.DataSource;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.core.io.ClassPathResource;

import static org.assertj.core.api.Assertions.assertThat;

class PendingNotificationEventAuditMigrationITest extends BaseMigrationTest {

    private static final String MIGRATION_RESOURCE = "db/migration/V202612071300__pending_notification_event_audit.sql";

    private static final UUID PROFILE_UUID = UUID.randomUUID();
    private static final UUID OBJECT_UUID = UUID.randomUUID();

    @Autowired
    private DataSource dataSource;
    @Autowired
    private PendingNotificationWriter pendingNotificationWriter;
    @Autowired
    private PendingNotificationRepository pendingNotificationRepository;

    @Test
    void keepsTheRecordedSendAndRecordsTheEventTimeOnTheNextSend_whenRowPredatesTheMigration() throws Exception {
        // given
        try (Connection connection = dataSource.getConnection()) {
            simulatePreMigrationSchemaWithARecordedSend(connection);
            String migrationSql = new ClassPathResource(MIGRATION_RESOURCE).getContentAsString(StandardCharsets.UTF_8);
            try (Statement statement = connection.createStatement()) {
                statement.execute(migrationSql);
            }
        }
        var eventCreated = OffsetDateTime.parse("2026-12-07T11:00:00Z");
        var eventRead = eventCreated.plusSeconds(2);

        // when
        pendingNotificationWriter
                .recordSent(PROFILE_UUID, Resource.CERTIFICATE, OBJECT_UUID, ResourceEvent.CERTIFICATE_EXPIRING, 1,
                        eventCreated, eventRead);

        // then
        try (Connection connection = dataSource.getConnection()) {
            assertThat(columnType(connection, "event_created")).isEqualTo(columnType(connection, "last_sent_at"));
            assertThat(columnType(connection, "event_read")).isEqualTo(columnType(connection, "last_sent_at"));
        }
        PendingNotification row = pendingNotificationRepository
                .findByNotificationProfileUuidAndResourceAndObjectUuidAndEvent(PROFILE_UUID, Resource.CERTIFICATE,
                        OBJECT_UUID, ResourceEvent.CERTIFICATE_EXPIRING);
        assertThat(row.getRepetitions()).isEqualTo(2);
        assertThat(row.getEventCreated()).isAtSameInstantAs(eventCreated);
        assertThat(row.getEventRead()).isAtSameInstantAs(eventRead);
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    /**
     * The test schema comes from Hibernate, which maps {@code last_sent_at} as {@code timestamp with time zone}; the
     * migrations created it as {@code TIMESTAMP}, so it is set back to the type production has.
     */
    private static void simulatePreMigrationSchemaWithARecordedSend(Connection connection) throws SQLException {
        try (Statement statement = connection.createStatement()) {
            statement.execute("ALTER TABLE pending_notification DROP COLUMN event_created, DROP COLUMN event_read");
            statement.execute("ALTER TABLE pending_notification ALTER COLUMN last_sent_at TYPE TIMESTAMP");
            statement.execute("""
                    INSERT INTO notification_profile (uuid, name, version_lock, created_at)
                    VALUES ('%s', 'pre-migration-profile', 0, now())
                    """.formatted(PROFILE_UUID));
            statement.execute("""
                    INSERT INTO pending_notification (uuid, notification_profile_uuid, version, resource, object_uuid,
                                                      event, last_sent_at, repetitions)
                    VALUES ('%s', '%s', 1, 'CERTIFICATE', '%s', 'CERTIFICATE_EXPIRING', now(), 1)
                    """.formatted(UUID.randomUUID(), PROFILE_UUID, OBJECT_UUID));
        }
    }

    private static String columnType(Connection connection, String column) throws SQLException {
        try (Statement statement = connection.createStatement(); ResultSet resultSet = statement.executeQuery("""
                SELECT data_type FROM information_schema.columns
                WHERE table_schema = current_schema()
                  AND table_name = 'pending_notification'
                  AND column_name = '%s'
                """.formatted(column))) {
            return resultSet.next() ? resultSet.getString(1) : null;
        }
    }
}
