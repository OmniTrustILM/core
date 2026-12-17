package com.otilm.core.events.handlers;

import com.otilm.api.exception.EventException;
import com.otilm.api.model.common.events.data.DiscoveryFinishedEventData;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.discovery.DiscoveryStatus;
import com.otilm.api.model.core.other.ResourceEvent;
import com.otilm.core.dao.entity.Discovery;
import com.otilm.core.dao.repository.DiscoveryRepository;
import com.otilm.core.evaluator.TriggerEvaluator;
import com.otilm.core.events.EventContext;
import com.otilm.core.events.EventHandler;
import com.otilm.core.events.data.DiscoveryResult;
import com.otilm.core.events.data.EventDataBuilder;
import com.otilm.core.events.transaction.ScheduledJobFinishedEvent;
import com.otilm.core.messaging.model.EventMessage;
import com.otilm.core.messaging.model.NotificationMessage;
import com.otilm.core.messaging.model.NotificationRecipient;
import com.otilm.core.model.ScheduledTaskResult;
import com.otilm.core.model.discovery.DiscoveryRunLifecycle;
import com.otilm.core.tasks.ScheduledJobInfo;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.UUID;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

@Transactional
@Component(ResourceEvent.Codes.DISCOVERY_FINISHED)
public class DiscoveryFinishedEventHandler extends EventHandler<Discovery> {

    private final DiscoveryRepository discoveryRepository;

    protected DiscoveryFinishedEventHandler(DiscoveryRepository repository, TriggerEvaluator<Discovery> ruleEvaluator) {
        super(repository, ruleEvaluator);
        discoveryRepository = repository;
    }

    @Override
    protected EventContext<Discovery> prepareContext(EventMessage eventMessage) throws EventException {
        // Locked read: the listener delivers concurrently, and two deliveries observing a non-terminal status
        // would each apply a terminal transition — the row lock serializes them so the guard below holds.
        Discovery discovery = discoveryRepository
                .findWithLockByUuid(eventMessage.getObjectUuid())
                .orElseThrow(() -> new EventException(eventMessage.getEvent(),
                        "Discovery with UUID %s not found".formatted(eventMessage.getObjectUuid())));
        DiscoveryResult discoveryResult = objectMapper.convertValue(eventMessage.getData(), DiscoveryResult.class);

        // Certificate post-processing reports back once the discovered certificates have been handled, signalling
        // PROCESSING on a clean run or WARNING when some certificates failed; only then is the top-level status
        // finalized. COMPLETED/FAILED payloads originate from the discovery service, which has already persisted
        // that terminal state, so they are ignored here. The not-yet-terminal guard makes only this persisted
        // write idempotent on redelivery; the base handler still dispatches follow-up notifications either way.
        DiscoveryStatus reportedStatus = discoveryResult.getDiscoveryStatus();
        if (!DiscoveryRunLifecycle.isTerminal(discovery.getStatus()) && isPostProcessingFinishSignal(reportedStatus)) {
            DiscoveryStatus finalStatus = reportedStatus == DiscoveryStatus.PROCESSING
                    ? DiscoveryStatus.COMPLETED
                    : reportedStatus;
            discovery.setStatus(finalStatus);
            discovery.setEndTime(OffsetDateTime.now(ZoneOffset.UTC));
            discovery.setMessage(buildFinishedMessage(finalStatus, discoveryResult.getMessage()));
            discoveryRepository.save(discovery);
        }

        DiscoveryFinishedEventData eventData = getEventData(discovery, eventMessage.getData());
        // A notification profile's Default recipient: the user who ran the discovery, who also receives the
        // built-in notification.
        eventData.setDiscoveryUserUuid(eventMessage.getUserUuid());
        EventContext<Discovery> context = new EventContext<>(eventMessage, triggerEvaluator, discovery, eventData);
        fetchEventTriggers(context, null, null); // triggers without resource and its UUID are platform ones

        return context;
    }

    @Override
    protected DiscoveryFinishedEventData getEventData(Discovery discovery, Object eventMessageData) {
        return EventDataBuilder.getDiscoveryFinishedEventData(discovery);
    }

    @Override
    protected void sendFollowUpEventsNotifications(EventContext<Discovery> eventContext) {
        Discovery discovery = eventContext.getResourceObjects().getFirst();
        Object eventData = eventContext.getResourceObjectsEventData().getFirst();
        NotificationMessage notificationMessage = new NotificationMessage(eventContext.getEvent(), Resource.DISCOVERY,
                discovery.getUuid(), null,
                NotificationRecipient.buildUserNotificationRecipient(eventContext.getUserUuid()), eventData,
                eventContext.getEventTimestamp());
        applicationEventPublisher.publishEvent(notificationMessage);

        // if discovery was scheduled, raise application event to notify that scheduled discovery has finished
        if (eventContext.getScheduledJobInfo() != null) {
            // The run's own outcome, so the scheduler's execution history tells a failed or cancelled discovery from a
            // clean one.
            ScheduledTaskResult scheduledTaskResult = new ScheduledTaskResult(
                    DiscoveryRunLifecycle.executionStatusOf(discovery.getStatus(), endedByUser(eventContext)),
                    discovery.getMessage(), Resource.DISCOVERY, discovery.getUuid().toString());
            applicationEventPublisher
                    .publishEvent(
                            new ScheduledJobFinishedEvent(eventContext.getScheduledJobInfo(), scheduledTaskResult));
        }
    }

    public static EventMessage constructEventMessage(UUID discoveryUuid, UUID userUuid,
            ScheduledJobInfo scheduledJobInfo, DiscoveryResult discoveryResult) {
        return new EventMessage(ResourceEvent.DISCOVERY_FINISHED, Resource.DISCOVERY, discoveryUuid, null, null,
                discoveryResult, userUuid, scheduledJobInfo);
    }

    /** The status alone cannot tell a user's cancel from the others, so the ending says so itself. */
    private boolean endedByUser(EventContext<Discovery> eventContext) {
        return eventContext.getData() != null
                && objectMapper.convertValue(eventContext.getData(), DiscoveryResult.class).isEndedByUser();
    }

    private static boolean isPostProcessingFinishSignal(DiscoveryStatus reportedStatus) {
        return reportedStatus == DiscoveryStatus.PROCESSING || reportedStatus == DiscoveryStatus.WARNING;
    }

    private static String buildFinishedMessage(DiscoveryStatus finalStatus, String detail) {
        String summary = finalStatus == DiscoveryStatus.WARNING
                ? "Discovery completed with warnings."
                : "Discovery completed successfully.";
        return detail == null ? summary : summary + " " + detail;
    }

}
