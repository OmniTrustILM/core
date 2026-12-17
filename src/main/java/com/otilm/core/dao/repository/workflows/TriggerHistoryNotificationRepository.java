package com.otilm.core.dao.repository.workflows;

import com.otilm.api.model.core.workflows.NotificationDeliveryStatus;
import com.otilm.core.dao.entity.workflows.TriggerHistoryNotification;
import com.otilm.core.dao.repository.SecurityFilterRepository;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.stereotype.Repository;

@Repository
public interface TriggerHistoryNotificationRepository
        extends
            SecurityFilterRepository<TriggerHistoryNotification, UUID> {

    Optional<TriggerHistoryNotification> findFirstByTriggerHistoryUuidAndExecutionUuidAndNotificationProfileUuidAndStatus(
            UUID triggerHistoryUuid, UUID executionUuid, UUID notificationProfileUuid,
            NotificationDeliveryStatus status);

    List<TriggerHistoryNotification> findByTriggerHistoryUuid(UUID triggerHistoryUuid);
}
