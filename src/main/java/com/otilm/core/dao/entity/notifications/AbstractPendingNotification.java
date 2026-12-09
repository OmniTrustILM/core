package com.otilm.core.dao.entity.notifications;

import com.otilm.core.dao.entity.ResourceObjectAssociation;
import jakarta.persistence.Column;
import jakarta.persistence.MappedSuperclass;
import java.time.OffsetDateTime;
import lombok.Getter;
import lombok.ToString;

/**
 * Audit timestamps of the last recorded notification: when its event was created and when the listener read its
 * message. Null on rows recorded before they existed; written only by {@code PendingNotificationRepository.upsertSent}.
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
