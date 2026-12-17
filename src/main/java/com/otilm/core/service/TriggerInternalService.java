package com.otilm.core.service;

import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.other.ResourceEvent;
import com.otilm.api.model.core.workflows.NotificationDeliveryStatus;
import com.otilm.core.dao.entity.workflows.EventHistory;
import com.otilm.core.dao.entity.workflows.TriggerAssociation;
import com.otilm.core.dao.entity.workflows.TriggerHistory;
import com.otilm.core.dao.entity.workflows.TriggerHistoryRecord;

import java.util.List;
import java.util.Map;
import java.util.UUID;

public interface TriggerInternalService {

    Map<ResourceEvent, List<UUID>> getTriggersAssociations(Resource resource, UUID associationObjectUuid);

    void deleteTriggerAssociations(Resource resource, UUID associationObjectUuid);

    TriggerHistory createTriggerHistory(UUID triggerUuid, TriggerAssociation triggerAssociation, UUID objectUuid,
            UUID referenceObjectUuid, EventHistory eventHistory, Resource objectResource);

    TriggerHistoryRecord createTriggerHistoryRecord(UUID triggerHistoryUuid, UUID conditionUuid, UUID executionUuid,
            String message);

    void setTriggerHistoryActionsPerformedFalse(UUID triggerHistoryUuid);

    /**
     * Records one pending notification per profile a trigger run dispatches, so the run shows how many notifications it
     * is to send before any of them has been processed.
     */
    void createPendingTriggerHistoryNotifications(UUID triggerHistoryUuid, UUID executionUuid,
            List<UUID> notificationProfileUuids);

    /**
     * Resolves the pending notification of the profile, or records the outcome anew when the run dispatched the
     * notification without recording it as pending.
     */
    void recordTriggerHistoryNotificationOutcome(UUID triggerHistoryUuid, UUID executionUuid,
            UUID notificationProfileUuid, NotificationDeliveryStatus status, String message);
}
