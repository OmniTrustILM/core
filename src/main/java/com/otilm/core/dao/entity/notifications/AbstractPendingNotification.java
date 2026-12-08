package com.otilm.core.dao.entity.notifications;

import com.otilm.core.dao.entity.ResourceObjectAssociation;
import jakarta.persistence.Column;
import jakarta.persistence.MappedSuperclass;
import java.time.OffsetDateTime;
import lombok.Getter;
import lombok.ToString;

/**
 * Audit information of the notification whose send a suppression row last recorded.
 *
 * <p>
 * {@code eventCreated} is the instant the event the notification stems from was created, and {@code eventRead} the
 * instant the notification listener read the notification message from its queue. When sends finish out of order, the
 * row keeps the latest event and its read time. Both are null on a row recorded before they existed. Only
 * {@code PendingNotificationRepository.upsertSent} writes them.
 */
@Getter
@ToString
@MappedSuperclass
public abstract class AbstractPendingNotification extends ResourceObjectAssociation {

    @Column(name = "event_created")
    private OffsetDateTime eventCreated;

    @Column(name = "event_read")
    private OffsetDateTime eventRead;

    @Override
    public boolean equals(Object o) {
        return super.equals(o);
    }

    @Override
    public int hashCode() {
        return super.hashCode();
    }
}
