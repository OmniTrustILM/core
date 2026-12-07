package com.otilm.core.messaging.model;

import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.other.ResourceEvent;
import com.otilm.core.tasks.ScheduledJobInfo;
import java.time.OffsetDateTime;
import java.util.UUID;
import lombok.AccessLevel;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.ToString;

@Getter
@ToString(callSuper = true)
@AllArgsConstructor
@NoArgsConstructor(access = AccessLevel.PRIVATE)
public class EventMessage extends AbstractMessage {

    private ResourceEvent event;
    private Resource resource;
    private UUID objectUuid;
    private Resource overrideResource;
    private UUID overrideObjectUuid;
    private Object data;
    private UUID userUuid;
    private ScheduledJobInfo scheduledJobInfo;

    public EventMessage(ResourceEvent event, Resource resource, UUID objectUuid, Object data) {
        this(event, resource, objectUuid, data, null);
    }

    /**
     * An event that counts as raised at {@code eventTimestamp} rather than when this message is created, such as one
     * raised by a scheduled run on behalf of the run's scheduled instant.
     */
    public EventMessage(ResourceEvent event, Resource resource, UUID objectUuid, Object data,
            OffsetDateTime eventTimestamp) {
        super(eventTimestamp);
        this.event = event;
        this.resource = resource;
        this.objectUuid = objectUuid;
        this.data = data;
    }
}
