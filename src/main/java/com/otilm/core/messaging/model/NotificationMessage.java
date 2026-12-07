package com.otilm.core.messaging.model;

import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.other.ResourceEvent;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.UUID;
import lombok.AccessLevel;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.ToString;

@Getter
@ToString(callSuper = true)
@NoArgsConstructor(access = AccessLevel.PRIVATE)
public class NotificationMessage extends AbstractMessage {

    private ResourceEvent event;

    private Resource resource;

    private UUID objectUuid;

    private List<UUID> notificationProfileUuids;

    private List<NotificationRecipient> recipients;

    private UUID triggerHistoryUuid;

    private UUID executionUuid;

    private Object data;

    /** A notification that does not stem from an event: its event timestamp is the instant it is created. */
    public NotificationMessage(ResourceEvent event, Resource resource, UUID objectUuid,
            List<UUID> notificationProfileUuids, List<NotificationRecipient> recipients, Object data) {
        this(event, resource, objectUuid, notificationProfileUuids, recipients, data, (OffsetDateTime) null);
    }

    /**
     * A notification raised while handling an event created at {@code eventTimestamp}, so the frequency of a
     * notification profile counts from the event rather than from when this message was created.
     */
    public NotificationMessage(ResourceEvent event, Resource resource, UUID objectUuid,
            List<UUID> notificationProfileUuids, List<NotificationRecipient> recipients, Object data,
            OffsetDateTime eventTimestamp) {
        super(eventTimestamp);
        this.event = event;
        this.resource = resource;
        this.objectUuid = objectUuid;
        this.notificationProfileUuids = notificationProfileUuids;
        this.recipients = recipients;
        this.data = data;
    }

    public NotificationMessage(ResourceEvent event, Resource resource, UUID objectUuid,
            List<UUID> notificationProfileUuids, List<NotificationRecipient> recipients, Object data,
            UUID triggerHistoryUuid, UUID executionUuid, OffsetDateTime eventTimestamp) {
        this(event, resource, objectUuid, notificationProfileUuids, recipients, data, eventTimestamp);
        this.triggerHistoryUuid = triggerHistoryUuid;
        this.executionUuid = executionUuid;
    }

}
