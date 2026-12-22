package com.otilm.core.dao.entity.workflows;

import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.other.ResourceEvent;
import com.otilm.api.model.core.workflows.TriggerHistoryDto;
import com.otilm.core.dao.entity.UniquelyIdentified;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.FetchType;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.OneToMany;
import jakarta.persistence.Table;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import lombok.Getter;
import lombok.RequiredArgsConstructor;
import lombok.Setter;
import lombok.ToString;
import org.hibernate.annotations.BatchSize;
import org.hibernate.proxy.HibernateProxy;

@Getter
@Setter
@ToString
@RequiredArgsConstructor
@Entity
@Table(name = "trigger_history")
public class TriggerHistory extends UniquelyIdentified {

    @Column(name = "trigger_uuid")
    private UUID triggerUuid;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "trigger_uuid", nullable = false, insertable = false, updatable = false)
    @ToString.Exclude
    private Trigger trigger;

    @Column(name = "trigger_association_uuid")
    private UUID triggerAssociationUuid;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "trigger_association_uuid", insertable = false, updatable = false)
    @ToString.Exclude
    private TriggerAssociation triggerAssociation;

    @Column(name = "object_resource")
    @Enumerated(EnumType.STRING)
    private Resource objectResource;

    @Column(name = "event")
    @Enumerated(EnumType.STRING)
    private ResourceEvent event;

    @Column(name = "object_uuid")
    private UUID objectUuid;

    @Column(name = "reference_object_uuid")
    private UUID referenceObjectUuid;

    @Column(name = "conditions_matched", nullable = false)
    private boolean conditionsMatched;

    @Column(name = "actions_performed", nullable = false)
    private boolean actionsPerformed;

    @Column(name = "triggered_at", nullable = false)
    private OffsetDateTime triggeredAt;

    @Column(name = "triggered_by")
    private UUID triggeredBy;

    @Column(name = "message", columnDefinition = "TEXT")
    private String message;

    @OneToMany(mappedBy = "triggerHistory", fetch = FetchType.LAZY)
    @ToString.Exclude
    private List<TriggerHistoryRecord> records = new ArrayList<>();

    // Loaded in batches rather than joined with the records: a join would repeat every record once per notification.
    @OneToMany(mappedBy = "triggerHistory", fetch = FetchType.LAZY)
    @BatchSize(size = 100)
    @ToString.Exclude
    private Set<TriggerHistoryNotification> notifications = new HashSet<>();

    @Column(name = "event_history_uuid")
    private UUID eventHistoryUuid;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "event_history_uuid", insertable = false, updatable = false)
    @ToString.Exclude
    private EventHistory eventHistory;

    public TriggerHistoryDto mapToDto() {
        TriggerHistoryDto triggerHistoryDto = new TriggerHistoryDto();
        triggerHistoryDto.setUuid(String.valueOf(uuid));
        triggerHistoryDto.setConditionsMatched(conditionsMatched);
        triggerHistoryDto.setActionsPerformed(actionsPerformed);
        if (objectUuid != null) {
            triggerHistoryDto.setObjectUuid(objectUuid.toString());
        }
        if (referenceObjectUuid != null) {
            triggerHistoryDto.setReferenceObjectUuid(referenceObjectUuid.toString());
        }
        triggerHistoryDto.setTriggeredAt(triggeredAt);
        triggerHistoryDto.setMessage(message);
        triggerHistoryDto.setRecords(records.stream().map(TriggerHistoryRecord::mapToDto).toList());
        return triggerHistoryDto;
    }

    @Override
    public final boolean equals(Object o) {
        if (this == o) {
            return true;
        }
        if (o == null) {
            return false;
        }
        Class<?> oEffectiveClass = o instanceof HibernateProxy
                ? ((HibernateProxy) o).getHibernateLazyInitializer().getPersistentClass()
                : o.getClass();
        Class<?> thisEffectiveClass = this instanceof HibernateProxy
                ? ((HibernateProxy) this).getHibernateLazyInitializer().getPersistentClass()
                : this.getClass();
        if (thisEffectiveClass != oEffectiveClass) {
            return false;
        }
        TriggerHistory that = (TriggerHistory) o;
        return getUuid() != null && Objects.equals(getUuid(), that.getUuid());
    }

    @Override
    public final int hashCode() {
        return this instanceof HibernateProxy
                ? ((HibernateProxy) this).getHibernateLazyInitializer().getPersistentClass().hashCode()
                : getClass().hashCode();
    }

    public void setEventHistory(EventHistory eventHistory) {
        if (eventHistory == null) {
            return;
        }
        this.eventHistoryUuid = eventHistory.getUuid();
        this.eventHistory = eventHistory;
    }
}
