package com.otilm.core.dao.repository.notifications;

import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.other.ResourceEvent;
import com.otilm.core.dao.entity.notifications.PendingNotification;
import com.otilm.core.dao.repository.SecurityFilterRepository;
import java.time.OffsetDateTime;
import java.util.Collection;
import java.util.UUID;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

@Repository
public interface PendingNotificationRepository extends SecurityFilterRepository<PendingNotification, UUID> {

    PendingNotification findByNotificationProfileUuidAndResourceAndObjectUuidAndEvent(UUID notificationProfileUuid,
            Resource resource, UUID objectUuid, ResourceEvent event);

    /**
     * Records a successful send atomically: the first send inserts the suppression row with one repetition, every
     * conflicting send increments the count and refreshes {@code last_sent_at}. The pinned profile {@code version} is
     * deliberately never updated on conflict -- it anchors monitoring-stream continuity. {@code event_created} and
     * {@code event_read} take the creation time of the event the recorded notification stems from and the time the
     * notification listener read its message. A send recorded after one for a later event, as when concurrent consumers
     * finish out of order, keeps the later event and its read time ({@code GREATEST}), so the frequency baseline never
     * moves back while the count still includes the send. The frequency check counts from {@code event_created}, which
     * the clock of the node that created the event wrote, and falls back to {@code last_sent_at} only on a row without
     * it. {@code last_sent_at} is therefore bound by the caller from the application clock, not database time, so the
     * fallback compares two application times. In a cluster, both instants may come from another node than the one
     * deciding, so the nodes' clock skew shifts the suppression window either way.
     */
    @Modifying
    @Query(value = """
            INSERT INTO {h-schema}pending_notification (uuid, notification_profile_uuid, resource, object_uuid, event, version, repetitions, last_sent_at, event_created, event_read)
            VALUES (:uuid, :profileUuid, :resource, :objectUuid, :event, :version, 1, :lastSentAt, :eventCreated, :eventRead)
            ON CONFLICT (notification_profile_uuid, resource, object_uuid, event)
            DO UPDATE SET repetitions = pending_notification.repetitions + 1, last_sent_at = EXCLUDED.last_sent_at,
                          event_created = GREATEST(pending_notification.event_created, EXCLUDED.event_created),
                          event_read = CASE
                              WHEN pending_notification.event_created IS NULL
                                   OR EXCLUDED.event_created >= pending_notification.event_created
                              THEN EXCLUDED.event_read
                              ELSE pending_notification.event_read
                          END
            """,
            nativeQuery = true)
    void upsertSent(@Param("uuid") UUID uuid, @Param("profileUuid") UUID profileUuid,
            @Param("resource") String resource, @Param("objectUuid") UUID objectUuid, @Param("event") String event,
            @Param("version") int version, @Param("lastSentAt") OffsetDateTime lastSentAt,
            @Param("eventCreated") OffsetDateTime eventCreated, @Param("eventRead") OffsetDateTime eventRead);

    @Modifying
    @Query("DELETE FROM PendingNotification p WHERE p.resource = :resource AND p.objectUuid = :objectUuid AND p.event = :event")
    void deleteForObjectAndEvent(@Param("resource") Resource resource, @Param("objectUuid") UUID objectUuid,
            @Param("event") ResourceEvent event);

    @Modifying
    @Query("DELETE FROM PendingNotification p WHERE p.resource = :resource AND p.objectUuid = :objectUuid")
    void deleteForObject(@Param("resource") Resource resource, @Param("objectUuid") UUID objectUuid);

    @Modifying
    @Query("DELETE FROM PendingNotification p WHERE p.resource = :resource AND p.objectUuid IN :objectUuids")
    void deleteForObjects(@Param("resource") Resource resource, @Param("objectUuids") Collection<UUID> objectUuids);

}
