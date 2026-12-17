package com.otilm.core.dao.entity.workflows;

import com.otilm.api.model.core.workflows.NotificationDeliveryStatus;
import com.otilm.core.dao.entity.UniquelyIdentified;
import com.otilm.core.dao.entity.notifications.NotificationProfile;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.FetchType;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.Table;
import java.util.Objects;
import java.util.UUID;
import lombok.Getter;
import lombok.RequiredArgsConstructor;
import lombok.Setter;
import lombok.ToString;
import org.hibernate.proxy.HibernateProxy;

/**
 * Outcome of one notification a trigger run sends: one row per notification profile of a send-notification execution,
 * created as pending when the notification is dispatched and resolved once it has been processed.
 */
@Getter
@Setter
@ToString
@RequiredArgsConstructor
@Entity
@Table(name = "trigger_history_notification")
public class TriggerHistoryNotification extends UniquelyIdentified {

    @Column(name = "trigger_history_uuid", nullable = false)
    private UUID triggerHistoryUuid;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "trigger_history_uuid", insertable = false, updatable = false)
    @ToString.Exclude
    private TriggerHistory triggerHistory;

    @Column(name = "execution_uuid")
    private UUID executionUuid;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "execution_uuid", insertable = false, updatable = false)
    @ToString.Exclude
    private Execution execution;

    @Column(name = "notification_profile_uuid")
    private UUID notificationProfileUuid;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "notification_profile_uuid", insertable = false, updatable = false)
    @ToString.Exclude
    private NotificationProfile notificationProfile;

    @Column(name = "status", nullable = false)
    @Enumerated(EnumType.STRING)
    private NotificationDeliveryStatus status;

    @Column(name = "message", columnDefinition = "TEXT")
    private String message;

    @Override
    public final boolean equals(Object o) {
        if (this == o) {
            return true;
        }
        if (o == null) {
            return false;
        }
        Class<?> oEffectiveClass = o instanceof HibernateProxy proxy
                ? proxy.getHibernateLazyInitializer().getPersistentClass()
                : o.getClass();
        Class<?> thisEffectiveClass = this instanceof HibernateProxy proxy
                ? proxy.getHibernateLazyInitializer().getPersistentClass()
                : this.getClass();
        if (thisEffectiveClass != oEffectiveClass) {
            return false;
        }
        TriggerHistoryNotification that = (TriggerHistoryNotification) o;
        return getUuid() != null && Objects.equals(getUuid(), that.getUuid());
    }

    @Override
    public final int hashCode() {
        return this instanceof HibernateProxy proxy
                ? proxy.getHibernateLazyInitializer().getPersistentClass().hashCode()
                : getClass().hashCode();
    }
}
