package com.otilm.core.service.writer;

import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.other.ResourceEvent;
import com.otilm.core.dao.repository.notifications.PendingNotificationRepository;
import java.time.OffsetDateTime;
import java.util.Collection;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Writer half of the notification listener's orchestrator/writer pair. Writes the suppression rows: records a
 * successful notification delivery -- external, internal, or both -- as an atomic upsert so concurrent notification
 * consumers cannot create duplicate rows for one (profile, resource, object, event), and deletes an object's rows when
 * the object is reset or deleted. REQUIRED propagation so it composes: joins an ambient transaction when present,
 * starts a short one otherwise.
 */
@Service
public class PendingNotificationWriter {

    private final PendingNotificationRepository pendingNotificationRepository;

    @Autowired
    public PendingNotificationWriter(PendingNotificationRepository pendingNotificationRepository) {
        this.pendingNotificationRepository = pendingNotificationRepository;
    }

    /**
     * @param eventCreated when the event the recorded notification stems from was created
     * @param eventRead when the notification listener read the notification message from its queue
     */
    @Transactional
    public void recordSent(UUID notificationProfileUuid, Resource resource, UUID objectUuid, ResourceEvent event,
            int pinnedVersion, OffsetDateTime eventCreated, OffsetDateTime eventRead) {
        // Application clock, not database time: the frequency check compares last_sent_at, for a row without
        // event_created, against the application clock of the deciding node.
        pendingNotificationRepository
                .upsertSent(UUID.randomUUID(), notificationProfileUuid, resource.name(), objectUuid, event.name(),
                        pinnedVersion, OffsetDateTime.now(), eventCreated, eventRead);
    }

    @Transactional
    public void deleteForObjectAndEvent(Resource resource, UUID objectUuid, ResourceEvent event) {
        pendingNotificationRepository.deleteForObjectAndEvent(resource, objectUuid, event);
    }

    @Transactional
    public void deleteForObject(Resource resource, UUID objectUuid) {
        pendingNotificationRepository.deleteForObject(resource, objectUuid);
    }

    @Transactional
    public void deleteForObjects(Resource resource, Collection<UUID> objectUuids) {
        if (!objectUuids.isEmpty()) {
            pendingNotificationRepository.deleteForObjects(resource, objectUuids);
        }
    }
}
