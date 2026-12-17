package com.otilm.core.messaging.jms.listeners;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.otilm.api.clients.ApiClientConnectorInfo;
import com.otilm.api.exception.ConnectorEntityNotFoundException;
import com.otilm.api.exception.ConnectorException;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.exception.NotSupportedException;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.client.attribute.RequestAttribute;
import com.otilm.api.model.client.attribute.ResponseAttribute;
import com.otilm.api.model.client.notification.NotificationDto;
import com.otilm.api.model.common.NameAndUuidDto;
import com.otilm.api.model.common.attribute.common.DataAttribute;
import com.otilm.api.model.common.events.data.ApprovalEventData;
import com.otilm.api.model.common.events.data.CbomSyncedEventData;
import com.otilm.api.model.common.events.data.CertificateActionPerformedEventData;
import com.otilm.api.model.common.events.data.CertificateDiscoveredEventData;
import com.otilm.api.model.common.events.data.CertificateEventData;
import com.otilm.api.model.common.events.data.CertificateExpiringEventData;
import com.otilm.api.model.common.events.data.CertificateNotCompliantEventData;
import com.otilm.api.model.common.events.data.CertificateRegisteredEventData;
import com.otilm.api.model.common.events.data.CertificateRenewalDueEventData;
import com.otilm.api.model.common.events.data.CertificateStatusChangedEventData;
import com.otilm.api.model.common.events.data.CommentEventData;
import com.otilm.api.model.common.events.data.CryptoAssetPqcNotReadyEventData;
import com.otilm.api.model.common.events.data.DiscoveryFinishedEventData;
import com.otilm.api.model.common.events.data.EventData;
import com.otilm.api.model.common.events.data.InternalNotificationEventData;
import com.otilm.api.model.common.events.data.ScheduledJobFinishedEventData;
import com.otilm.api.model.connector.notification.NotificationEventObjectDataDto;
import com.otilm.api.model.connector.notification.NotificationProviderNotifyRequestDto;
import com.otilm.api.model.connector.notification.NotificationRecipientDto;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.auth.RoleDetailDto;
import com.otilm.api.model.core.auth.UserDetailDto;
import com.otilm.api.model.core.notification.NotificationDataCategory;
import com.otilm.api.model.core.notification.RecipientType;
import com.otilm.api.model.core.other.ResourceEvent;
import com.otilm.api.model.core.workflows.NotificationDeliveryStatus;
import com.otilm.core.aop.ReadTimestamped;
import com.otilm.core.attribute.engine.AttributeEngine;
import com.otilm.core.attribute.engine.AttributeVersionHelper;
import com.otilm.core.client.ConnectorApiFactory;
import com.otilm.core.dao.entity.Comment;
import com.otilm.core.dao.entity.Group;
import com.otilm.core.dao.entity.notifications.NotificationInstanceMappedAttributes;
import com.otilm.core.dao.entity.notifications.NotificationInstanceReference;
import com.otilm.core.dao.entity.notifications.NotificationProfile;
import com.otilm.core.dao.entity.notifications.NotificationProfileVersion;
import com.otilm.core.dao.entity.notifications.PendingNotification;
import com.otilm.core.dao.repository.CommentRepository;
import com.otilm.core.dao.repository.GroupRepository;
import com.otilm.core.dao.repository.notifications.NotificationInstanceReferenceRepository;
import com.otilm.core.dao.repository.notifications.NotificationProfileVersionRepository;
import com.otilm.core.dao.repository.notifications.PendingNotificationRepository;
import com.otilm.core.events.transaction.TransactionHandler;
import com.otilm.core.messaging.model.NotificationMessage;
import com.otilm.core.messaging.model.NotificationRecipient;
import com.otilm.core.model.auth.ResourceAction;
import com.otilm.core.model.notification.NotificationSubject;
import com.otilm.core.security.authn.client.RoleManagementApiClient;
import com.otilm.core.security.authn.client.UserManagementApiClient;
import com.otilm.core.security.authz.AuthorizationEnforcer;
import com.otilm.core.security.authz.SecuredUUID;
import com.otilm.core.service.NotificationInternalService;
import com.otilm.core.service.ResourceObjectAssociationService;
import com.otilm.core.service.TriggerInternalService;
import com.otilm.core.service.notifications.NotificationObjectDataService;
import com.otilm.core.service.notifications.NotificationSubjectResolver;
import com.otilm.core.service.v2.ConnectorInternalService;
import com.otilm.core.service.writer.PendingNotificationWriter;
import java.time.Duration;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import lombok.AllArgsConstructor;
import org.apache.commons.lang3.StringUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

@Component
@AllArgsConstructor
@Transactional(propagation = Propagation.NOT_SUPPORTED, rollbackFor = Exception.class)
public class NotificationListener implements MessageProcessor<NotificationMessage> {

    private static final Logger logger = LoggerFactory.getLogger(NotificationListener.class);
    private static final String EMAIL_NOTIFICATION_PROVIDER_KIND = "EMAIL";
    private static final Set<Resource> OBJECT_RECIPIENT_SUBJECT_RESOURCES = Set.of(Resource.CERTIFICATE);
    private static final Set<ResourceEvent> SUBJECT_LINKED_EVENTS = EnumSet
            .of(ResourceEvent.COMMENT_CREATED, ResourceEvent.COMMENT_RESOLVED);

    private ObjectMapper mapper;
    private AttributeEngine attributeEngine;

    private NotificationInternalService notificationService;
    private TriggerInternalService triggerService;
    private ConnectorApiFactory connectorApiFactory;
    private ConnectorInternalService connectorService;
    private PendingNotificationRepository pendingNotificationRepository;
    private NotificationProfileVersionRepository notificationProfileVersionRepository;
    private NotificationInstanceReferenceRepository notificationInstanceReferenceRepository;

    private GroupRepository groupRepository;
    private UserManagementApiClient userManagementApiClient;
    private RoleManagementApiClient roleManagementApiClient;
    private ResourceObjectAssociationService resourceObjectAssociationService;
    private TransactionHandler transactionHandler;
    private PendingNotificationWriter pendingNotificationWriter;
    private NotificationObjectDataService notificationObjectDataService;
    private CommentRepository commentRepository;
    private AuthorizationEnforcer authorizationEnforcer;

    private static final Map<ResourceEvent, String> eventToLegacyNotificationTypeMapping = new EnumMap<>(
            ResourceEvent.class);

    static {
        eventToLegacyNotificationTypeMapping
                .put(ResourceEvent.CERTIFICATE_STATUS_CHANGED, "certificate_status_changed");
        eventToLegacyNotificationTypeMapping
                .put(ResourceEvent.CERTIFICATE_ACTION_PERFORMED, "certificate_action_performed");
        eventToLegacyNotificationTypeMapping.put(ResourceEvent.APPROVAL_REQUESTED, "approval_requested");
        eventToLegacyNotificationTypeMapping.put(ResourceEvent.APPROVAL_CLOSED, "approval_closed");
        eventToLegacyNotificationTypeMapping.put(ResourceEvent.SCHEDULED_JOB_FINISHED, "scheduled_job_completed");
    }

    @Override
    @ReadTimestamped
    public void processMessage(NotificationMessage message) {
        // Log only identifiers, never the whole message: after the JMS round-trip `data` is an untyped map, so
        // a payload secret (e.g. a registration credential) would print in cleartext despite the DTO's toString
        // exclusion.
        logger
                .debug("Received notification message: event={} resource={} object={}", message.getEvent(),
                        message.getResource(), message.getObjectUuid());

        if (message.getNotificationProfileUuids() == null) {
            try {
                InternalNotificationOutcome outcome = sendInternalNotifications(recipientsOf(message),
                        getInternalNotificationData(message), message.getResource(), message.getObjectUuid());
                reportInternalNotificationGap(outcome,
                        "Event %s on %s %s"
                                .formatted(message.getEvent(), message.getResource(), message.getObjectUuid()),
                        message, new ArrayList<>());
            } catch (Exception e) {
                logger.error("Error in internal notification: {}", e.toString());
            }
        } else {
            for (UUID notificationProfileUuid : message.getNotificationProfileUuids()) {
                List<String> problems = new ArrayList<>();
                NotificationDeliveryStatus status;
                try {
                    status = sendByNotificationProfile(notificationProfileUuid, message, problems);
                } catch (Exception e) {
                    handleNotificationErrorWithErrorLog(
                            "Error in sending notifications based on notification profile %s: %s"
                                    .formatted(notificationProfileUuid, e.getMessage()),
                            message, problems);
                    status = NotificationDeliveryStatus.FAILED;
                }
                recordNotificationOutcomeOnTriggerHistory(notificationProfileUuid, status, problems, message);
            }

        }

        logger.debug("Notification message handled");
    }

    // A message that asks for the default recipients gets them when it is consumed, not when it was published.
    private List<NotificationRecipient> recipientsOf(NotificationMessage message) {
        List<NotificationRecipient> recipients = message.getRecipients();
        boolean wantsDefaults = recipients != null
                && recipients.stream().anyMatch(recipient -> recipient.getRecipientType() == RecipientType.DEFAULT);
        return wantsDefaults
                ? getDefaultRecipients(message.getEvent(), message.getData(), message.getResource(),
                        message.getObjectUuid())
                : recipients;
    }

    /**
     * @param problems collects what went wrong for the profile, whether or not its notification still went out
     * @return delivered when the notification reached the connector or at least one internal recipient, suppressed when
     * the profile's frequency or repetition settings withheld it, failed otherwise
     */
    private NotificationDeliveryStatus sendByNotificationProfile(UUID notificationProfileUuid,
            NotificationMessage message, List<String> problems) throws NotFoundException {
        PendingNotification pendingNotification = message.getEvent().isMonitoring()
                ? pendingNotificationRepository
                        .findByNotificationProfileUuidAndResourceAndObjectUuidAndEvent(notificationProfileUuid,
                                message.getResource(), message.getObjectUuid(), message.getEvent())
                : null;
        NotificationProfileVersion notificationProfileVersion = resolveProfileVersion(notificationProfileUuid,
                pendingNotification);
        if (pendingNotification == null) {
            pendingNotification = getNewPendingNotification(message, notificationProfileVersion, null);
        }

        boolean sendInternalNotifications = notificationProfileVersion.isInternalNotification()
                && (notificationProfileVersion.getRecipientType() != RecipientType.DEFAULT
                        || message.getEvent().isMonitoring());
        if (!sendInternalNotifications && notificationProfileVersion.getNotificationInstanceRefUuid() == null) {
            handleNotificationErrorWithWarnLog(
                    "Notification profile %s in event %s does not have assigned notification instance and internal notification is not enabled, notification cannot be sent."
                            .formatted(notificationProfileVersion.getNotificationProfile().getName(),
                                    message.getEvent()),
                    message, problems);
            return NotificationDeliveryStatus.FAILED;
        }

        if (!proceedWithNotifying(message, notificationProfileVersion, pendingNotification)) {
            logger
                    .debug("Notification suppressed for {} with UUID {} by configuration of notification profile {} for event {}. Last recorded notification: event created at {}, message read at {}, sent at {}, repeated {} times.",
                            pendingNotification.getResource().getLabel(), pendingNotification.getObjectUuid(),
                            notificationProfileVersion.getNotificationProfile().getName(), message.getEvent(),
                            pendingNotification.getEventCreated(), pendingNotification.getEventRead(),
                            pendingNotification.getLastSentAt(), pendingNotification.getRepetitions());
            return NotificationDeliveryStatus.SUPPRESSED;
        }

        EventData eventData = convertEventDataBestEffort(message);
        NotificationSubjectResolver.SubjectRef subject = NotificationSubjectResolver
                .resolveSubject(message.getResource(), message.getObjectUuid(), eventData);
        List<NotificationRecipient> recipients = getRecipients(notificationProfileVersion.getRecipientType(),
                notificationProfileVersion.getRecipientUuids(), message, subject);

        // send external notification
        boolean notificationSent = sendExternalNotificationsForProfile(message, notificationProfileVersion, recipients,
                subject, eventData, problems);

        // send internal notification when not Default recipient type. Default internal notifications for events are
        // sent in corresponding event handlers
        if (sendInternalNotifications) {
            try {
                NotificationSubjectResolver.SubjectRef target = internalNotificationTarget(message.getEvent(),
                        message.getResource(), message.getObjectUuid(), subject);
                InternalNotificationOutcome outcome = sendInternalNotifications(recipients,
                        getInternalNotificationData(message), target.resource(), target.objectUuid());
                notificationSent = notificationSent || outcome.notified() > 0;
                String context = "Notification profile %s in event %s"
                        .formatted(notificationProfileVersion.getNotificationProfile().getName(), message.getEvent());
                if (outcome.total() == 0 && !notificationSent) {
                    // Nothing went out on any channel, so the failed outcome needs its reason.
                    handleNotificationErrorWithWarnLog(
                            "%s notified no one; it has no recipient to notify.".formatted(context), message, problems);
                } else {
                    reportInternalNotificationGap(outcome, context, message, problems);
                }
            } catch (Exception e) {
                // Whatever fails here must not undo the result of the external send above.
                handleNotificationErrorWithErrorLog("Error in internal notification: %s".formatted(e.toString()),
                        message, problems);
            }
        }

        // For the event that reminds, a failed attempt counts as one as well, so a send that keeps failing is retried
        // only as often and as many times as the profile allows.
        if (pendingNotification != null
                && (notificationSent || message.getEvent().isSingleNotificationWithoutReminders())) {
            recordSuppressionState(notificationProfileUuid, message, pendingNotification.getVersion());
        }
        return notificationSent ? NotificationDeliveryStatus.DELIVERED : NotificationDeliveryStatus.FAILED;
    }

    /**
     * The profile version this send runs under: an existing suppression row pins the version that was current when its
     * monitoring stream started (frequency and repetition accounting stay consistent across profile edits); everything
     * else takes the latest version.
     */
    private NotificationProfileVersion resolveProfileVersion(UUID notificationProfileUuid,
            PendingNotification pendingNotification) throws NotFoundException {
        if (pendingNotification != null) {
            return notificationProfileVersionRepository
                    .findByNotificationProfileUuidAndVersion(notificationProfileUuid, pendingNotification.getVersion())
                    .orElseThrow(() -> new NotFoundException(NotificationProfile.class, notificationProfileUuid));
        }
        return notificationProfileVersionRepository
                .findTopByNotificationProfileUuidOrderByVersionDesc(notificationProfileUuid)
                .orElseThrow(() -> new NotFoundException(NotificationProfile.class, notificationProfileUuid));
    }

    /**
     * Records the successful delivery in the suppression row. A write failure is logged and swallowed: the notification
     * was already delivered -- to the connector, internally, or both -- so suppression state stays as-is and the next
     * occurrence may send one extra notification. Rolling anything back or reporting a delivery failure would put local
     * state behind a delivery that already happened.
     */
    private void recordSuppressionState(UUID notificationProfileUuid, NotificationMessage message, int pinnedVersion) {
        try {
            pendingNotificationWriter
                    .recordSent(notificationProfileUuid, message.getResource(), message.getObjectUuid(),
                            message.getEvent(), pinnedVersion, message.getEventTimestamp(), message.getReadTimestamp());
        } catch (RuntimeException e) {
            logger
                    .error("Notification for profile {} event {} on {} {} was sent but recording suppression state failed",
                            notificationProfileUuid, message.getEvent(), message.getResource(), message.getObjectUuid(),
                            e);
        }
    }

    private boolean sendExternalNotificationsForProfile(NotificationMessage message,
            NotificationProfileVersion notificationProfileVersion, List<NotificationRecipient> recipients,
            NotificationSubjectResolver.SubjectRef subject, EventData eventData, List<String> problems) {
        boolean notificationSent = false;
        if (notificationProfileVersion.getNotificationInstanceRefUuid() != null) {
            UUID notificationInstanceUUID = notificationProfileVersion.getNotificationInstanceRefUuid();
            logger
                    .debug("Sending notification message externally. Notification instance UUID: {}",
                            notificationInstanceUUID);
            NotificationEventObjectDataDto objectData = buildObjectData(message, notificationProfileVersion, eventData);
            try {
                if (!sendExternalNotifications(notificationInstanceUUID, recipients, message.getData(),
                        message.getEvent(), message.getResource(), objectRecipientResource(message, subject),
                        objectData)) {
                    // The connector still received the notification -- reported so a recipient that never resolves
                    // is visible, rather than the notification quietly reaching fewer people than configured.
                    handleNotificationErrorWithWarnLog(
                            "Notification profile %s in event %s could not prepare all of its recipients for delivery."
                                    .formatted(notificationProfileVersion.getNotificationProfile().getName(),
                                            message.getEvent()),
                            message, problems);
                }
                logger.debug("Sending notification message externally successful.");
                notificationSent = true;
            } catch (ConnectorEntityNotFoundException e) {
                handleNotificationErrorWithWarnLog(
                        "Notification instance %s configured for notification profile %s in event %s was not found."
                                .formatted(notificationInstanceUUID,
                                        notificationProfileVersion.getNotificationProfile().getName(),
                                        message.getEvent()),
                        message, problems);
            } catch (ValidationException e) {
                handleNotificationErrorWithWarnLog(
                        "Validation error in sending notification to connector of notification instance %s configured for notification profile %s in event %s: %s"
                                .formatted(notificationInstanceUUID,
                                        notificationProfileVersion.getNotificationProfile().getName(),
                                        message.getEvent(), e.getMessage()),
                        message, problems);
            } catch (Exception e) {
                handleNotificationErrorWithErrorLog(
                        "Error in external notification with notification instance %s configured for notification profile %s in event %s: %s"
                                .formatted(notificationInstanceUUID,
                                        notificationProfileVersion.getNotificationProfile().getName(),
                                        message.getEvent(), e.toString()),
                        message, problems);
            }
        }
        return notificationSent;
    }

    /**
     * Builds the enriched object data once per profile send, only when the parent profile has categories enabled -- the
     * parent field is read so a category change applies immediately, including to monitoring streams pinned to older
     * profile versions. Enrichment is best-effort: any failure yields a data-less send, never a suppressed one. The
     * result exists only in the outbound connector request; internal notifications never carry it.
     */
    private NotificationEventObjectDataDto buildObjectData(NotificationMessage message,
            NotificationProfileVersion notificationProfileVersion, EventData eventData) {
        try {
            List<NotificationDataCategory> categories = notificationProfileVersion
                    .getNotificationProfile()
                    .getEventDataCategories();
            if (categories.isEmpty()) {
                return null;
            }
            return notificationObjectDataService
                    .getObjectData(message.getEvent(), message.getResource(), message.getObjectUuid(), eventData,
                            EnumSet.copyOf(categories));
        } catch (Exception e) {
            logger
                    .warn("Notification object data could not be built for profile version {} in event {}; sending without it",
                            notificationProfileVersion.getUuid(), message.getEvent(), e);
            return null;
        }
    }

    /**
     * The typed event payload is needed only for subject resolution (approval events carry their target's coordinates
     * in it); a malformed payload therefore falls back to the event object as the subject instead of disabling every
     * enrichment category.
     */
    private EventData convertEventDataBestEffort(NotificationMessage message) {
        try {
            return getEventData(message.getEvent(), message.getData());
        } catch (Exception e) {
            logger
                    .warn("Event data of {} for {} {} could not be converted; the enrichment subject falls back to the event object: {}",
                            message.getEvent(), message.getResource(), message.getObjectUuid(), e.getMessage());
            return null;
        }
    }

    /**
     * Reports what the internal notification did not manage to do, so a recipient that never gets notified is visible
     * on trigger history rather than only in a log line. Recipients that failed are reported even when others succeeded
     * -- the external path reports its equivalent gap the same way.
     */
    private void reportInternalNotificationGap(InternalNotificationOutcome outcome, String context,
            NotificationMessage message, List<String> problems) {
        if (outcome.failed() > 0) {
            handleNotificationErrorWithWarnLog("%s could not notify %d of its %d internal recipient(s)."
                    .formatted(context, outcome.failed(), outcome.total()), message, problems);
        } else if (outcome.notifiedNoOne()) {
            handleNotificationErrorWithWarnLog(
                    "%s notified no one internally; its %d recipient(s) resolved to no users."
                            .formatted(context, outcome.total()),
                    message, problems);
        }
    }

    private void handleNotificationErrorWithErrorLog(String errorMessage, NotificationMessage message,
            List<String> problems) {
        logger.error(errorMessage);
        problems.add(errorMessage);
        recordNotificationFailureOnTriggerHistory(errorMessage, message);
    }

    private void handleNotificationErrorWithWarnLog(String errorMessage, NotificationMessage message,
            List<String> problems) {
        logger.warn(errorMessage);
        problems.add(errorMessage);
        recordNotificationFailureOnTriggerHistory(errorMessage, message);
    }

    /**
     * Written in its own transaction, as the failure records are. A write that fails leaves the notification pending on
     * the trigger history: the delivery already happened or failed, and neither can be undone from here.
     */
    private void recordNotificationOutcomeOnTriggerHistory(UUID notificationProfileUuid,
            NotificationDeliveryStatus status, List<String> problems, NotificationMessage message) {
        if (message.getTriggerHistoryUuid() == null) {
            return;
        }

        String outcomeMessage = problems.isEmpty() ? null : String.join("\n", problems);
        try {
            transactionHandler
                    .runInNewTransaction(() -> triggerService
                            .recordTriggerHistoryNotificationOutcome(message.getTriggerHistoryUuid(),
                                    message.getExecutionUuid(), notificationProfileUuid, status, outcomeMessage));
        } catch (Exception e) {
            logger
                    .error("Could not record the {} outcome of notification profile {} on trigger history {}: {}",
                            status, notificationProfileUuid, message.getTriggerHistoryUuid(), e.getMessage(), e);
        }
    }

    /**
     * Written in its own transaction: the listener runs without an ambient one, and the two history writes must land
     * atomically -- this record is the only durable trace of why the trigger's notification did not go out. The trigger
     * history row it references is committed well before this runs -- the notification message is dispatched from an
     * {@code AFTER_COMMIT} listener on the transaction that created it.
     */
    private void recordNotificationFailureOnTriggerHistory(String errorMessage, NotificationMessage message) {
        if (message.getTriggerHistoryUuid() == null) {
            return;
        }

        try {
            transactionHandler.runInNewTransaction(() -> {
                triggerService
                        .createTriggerHistoryRecord(message.getTriggerHistoryUuid(), null, message.getExecutionUuid(),
                                errorMessage);
                triggerService.setTriggerHistoryActionsPerformedFalse(message.getTriggerHistoryUuid());
            });
        } catch (Exception e) {
            // The last place the failure could have been recorded, so the log is all that is left.
            logger
                    .error("Could not record the notification failure on trigger history {}: {}",
                            message.getTriggerHistoryUuid(), e.getMessage(), e);
        }
    }

    private static PendingNotification getNewPendingNotification(NotificationMessage message,
            NotificationProfileVersion notificationProfileVersion, PendingNotification pendingNotification) {
        if (message.getEvent().isMonitoring() && (notificationProfileVersion.getFrequency() != null
                || notificationProfileVersion.getRepetitions() != null
                || message.getEvent().isSingleNotificationWithoutReminders())) {
            pendingNotification = new PendingNotification();
            pendingNotification.setNotificationProfileUuid(notificationProfileVersion.getNotificationProfileUuid());
            pendingNotification.setVersion(notificationProfileVersion.getVersion());
            pendingNotification.setEvent(message.getEvent());
            pendingNotification.setResource(message.getResource());
            pendingNotification.setObjectUuid(message.getObjectUuid());
        }
        return pendingNotification;
    }

    private boolean proceedWithNotifying(NotificationMessage message,
            NotificationProfileVersion notificationProfileVersion, PendingNotification pendingNotification) {
        if (pendingNotification == null) {
            return true;
        }

        if (message.getEvent().isSingleNotificationWithoutReminders()
                && notificationProfileVersion.getFrequency() == null
                && notificationProfileVersion.getRepetitions() == null) {
            return pendingNotification.getRepetitions() < 1;
        }

        return frequencyElapsed(message, notificationProfileVersion.getFrequency(), pendingNotification)
                && (notificationProfileVersion.getRepetitions() == null
                        || pendingNotification.getRepetitions() < notificationProfileVersion.getRepetitions());
    }

    /**
     * Whether the frequency has passed since the last recorded notification. Compares the two events' timestamps, so a
     * message delayed in the queues is judged by when its event was raised. Rows without {@code event_created} fall
     * back to {@code last_sent_at} against now.
     */
    private static boolean frequencyElapsed(NotificationMessage message, Duration frequency,
            PendingNotification pendingNotification) {
        if (frequency == null || pendingNotification.getLastSentAt() == null) {
            return true;
        }

        OffsetDateTime recordedEventTimestamp = pendingNotification.getEventCreated();
        if (recordedEventTimestamp != null) {
            return Duration.between(recordedEventTimestamp, message.getEventTimestamp()).compareTo(frequency) >= 0;
        }

        return Duration.between(pendingNotification.getLastSentAt(), OffsetDateTime.now()).compareTo(frequency) > 0;
    }

    private List<NotificationRecipient> getRecipients(RecipientType recipientType, List<UUID> recipientUuids,
            NotificationMessage message, NotificationSubjectResolver.SubjectRef subject) {
        if (recipientType == RecipientType.OBJECT) {
            return List.of(new NotificationRecipient(RecipientType.OBJECT, objectRecipientUuid(message, subject)));
        }

        if (recipientType != RecipientType.OWNER && recipientType != RecipientType.DEFAULT) {
            return explicitRecipients(recipientType, recipientUuids);
        }

        if (recipientType == RecipientType.OWNER) {
            // The subject's owner, not the event object's: for approval events this is the owner
            // of the object awaiting approval -- the approval record itself has no owner.
            NameAndUuidDto ownerInfo = resourceObjectAssociationService
                    .getOwner(subject.resource(), subject.objectUuid());
            if (ownerInfo == null) {
                return List.of();
            }
            return List.of(new NotificationRecipient(RecipientType.USER, UUID.fromString(ownerInfo.getUuid())));
        }

        // Defaults resolve against the subject for the same reason OWNER does: comment events carry the comment,
        // but their natural audience belongs to the host object.
        return getDefaultRecipients(message.getEvent(), message.getData(), subject.resource(), subject.objectUuid());
    }

    /**
     * The object an OBJECT recipient resolves its mapped attributes from. Subject redirection is whitelisted per
     * resource, mirroring the content-exporter philosophy: the mapped-attribute channel carries raw attribute content
     * with neither the enrichment protection filters nor a category gate, and approval targets are polymorphic -- a
     * secret's attribute content must not become exportable as a side effect of recipient resolution. Non-whitelisted
     * subjects resolve against the event object.
     */
    private static UUID objectRecipientUuid(NotificationMessage message,
            NotificationSubjectResolver.SubjectRef subject) {
        return OBJECT_RECIPIENT_SUBJECT_RESOURCES.contains(subject.resource())
                ? subject.objectUuid()
                : message.getObjectUuid();
    }

    private static Resource objectRecipientResource(NotificationMessage message,
            NotificationSubjectResolver.SubjectRef subject) {
        return OBJECT_RECIPIENT_SUBJECT_RESOURCES.contains(subject.resource())
                ? subject.resource()
                : message.getResource();
    }

    /**
     * Maps an explicit recipient type (USER / GROUP / ROLE) to its recipients. A misconfigured profile may carry a null
     * or empty UUID list; return no recipients rather than dereferencing null. The caller logs the empty outcome with
     * profile and event context.
     */
    static List<NotificationRecipient> explicitRecipients(RecipientType recipientType, List<UUID> recipientUuids) {
        if (recipientUuids == null || recipientUuids.isEmpty()) {
            return List.of();
        }
        return recipientUuids.stream().map(uuid -> new NotificationRecipient(recipientType, uuid)).toList();
    }

    /**
     * The notification targets the host object, which is the page that exists; naming the comment as well is what lets
     * the reader be taken to it rather than to the top of a busy thread list. The body stays out: the notification
     * points at the comment, it does not mirror user-authored text.
     */
    private static InternalNotificationEventData commentNotification(String text, CommentEventData data) {
        InternalNotificationEventData notificationData = new InternalNotificationEventData(text, null);
        notificationData.setSubjectObjectType(Resource.COMMENT);
        notificationData.setSubjectObjectIdentification(uuidText(data.getCommentUuid()));
        notificationData.setSubjectParentIdentification(uuidText(data.getParentUuid()));
        return notificationData;
    }

    // The host object's name is not guaranteed; its UUID still tells two notifications apart
    private static String hostObjectLabel(CommentEventData data) {
        return StringUtils.isBlank(data.getObjectName()) ? uuidText(data.getObjectUuid()) : data.getObjectName();
    }

    private static String uuidText(UUID uuid) {
        return uuid == null ? null : uuid.toString();
    }

    private static NotificationSubject subjectOf(InternalNotificationEventData notificationData) {
        if (notificationData.getSubjectObjectType() == null) {
            return null;
        }
        return new NotificationSubject(notificationData.getSubjectObjectType(),
                notificationData.getSubjectObjectIdentification(), notificationData.getSubjectParentIdentification());
    }

    /**
     * Which object the persisted notification points the reader at. Almost every event names the record the reader acts
     * on -- an approval notification must open the approval, not the object awaiting it -- so the message's own
     * coordinates win. A comment has no page of its own, so its notification points at the host object instead,
     * matching what the comment handlers publish for their follow-ups.
     */
    static NotificationSubjectResolver.SubjectRef internalNotificationTarget(ResourceEvent event,
            Resource messageResource, UUID messageObjectUuid, NotificationSubjectResolver.SubjectRef subject) {
        return SUBJECT_LINKED_EVENTS.contains(event)
                ? subject
                : new NotificationSubjectResolver.SubjectRef(messageResource, messageObjectUuid);
    }

    List<NotificationRecipient> getDefaultRecipients(ResourceEvent event, Object data, Resource resource,
            UUID objectUuid) {
        List<NotificationRecipient> recipients = new ArrayList<>();
        switch (event) {
            case CERTIFICATE_STATUS_CHANGED, CERTIFICATE_ACTION_PERFORMED, CERTIFICATE_EXPIRING,
                    CERTIFICATE_RENEWAL_DUE, CERTIFICATE_NOT_COMPLIANT, CERTIFICATE_UPLOADED, COMMENT_CREATED,
                    COMMENT_RESOLVED -> {
                NameAndUuidDto ownerInfo = resourceObjectAssociationService.getOwner(resource, objectUuid);
                if (ownerInfo != null) {
                    recipients.add(new NotificationRecipient(RecipientType.USER, UUID.fromString(ownerInfo.getUuid())));
                }

                for (UUID groupUuid : resourceObjectAssociationService.getGroupUuids(resource, objectUuid)) {
                    recipients.add(new NotificationRecipient(RecipientType.GROUP, groupUuid));
                }

                if (event == ResourceEvent.COMMENT_CREATED) {
                    findRepliedToAuthor(data, resource, objectUuid, ownerInfo)
                            .ifPresent(author -> recipients.add(new NotificationRecipient(RecipientType.USER, author)));
                }
            }
            case CERTIFICATE_DISCOVERED -> {
                CertificateDiscoveredEventData eventData = (CertificateDiscoveredEventData) getEventData(event, data);
                if (eventData.getDiscoveryUserUuid() != null) {
                    recipients.add(new NotificationRecipient(RecipientType.USER, eventData.getDiscoveryUserUuid()));
                }
            }
            case DISCOVERY_FINISHED -> {
                DiscoveryFinishedEventData eventData = (DiscoveryFinishedEventData) getEventData(event, data);
                if (eventData.getDiscoveryUserUuid() != null) {
                    recipients.add(new NotificationRecipient(RecipientType.USER, eventData.getDiscoveryUserUuid()));
                }
            }
            case APPROVAL_REQUESTED -> {
                ApprovalEventData eventData = (ApprovalEventData) getEventData(event, data);
                recipients.add(new NotificationRecipient(eventData.getRecipientType(), eventData.getRecipientUuid()));
            }
            case APPROVAL_CLOSED -> {
                ApprovalEventData eventData = (ApprovalEventData) getEventData(event, data);
                recipients.add(new NotificationRecipient(RecipientType.USER, eventData.getCreatorUuid()));
            }
            case SCHEDULED_JOB_FINISHED -> {
                ScheduledJobFinishedEventData eventData = (ScheduledJobFinishedEventData) getEventData(event, data);
                if (eventData.getUserUuid() != null) {
                    recipients.add(new NotificationRecipient(RecipientType.USER, eventData.getUserUuid()));
                }
            }
            case CERTIFICATE_REGISTERED -> {
                // Owner only by default (no groups) — a credential-bearing event; a profile can override.
                NameAndUuidDto ownerInfo = resourceObjectAssociationService.getOwner(resource, objectUuid);
                if (ownerInfo != null) {
                    recipients.add(new NotificationRecipient(RecipientType.USER, UUID.fromString(ownerInfo.getUuid())));
                }
            }
            // Events without a natural default audience resolve to nobody; the profile has to name recipients.
            default -> {
            }
        }

        return recipients;
    }

    /**
     * The author of the comment a reply answers, who asked and so waits for the answer without necessarily owning the
     * object. Left out when they wrote the reply themselves or already receive the notification as the owner, and when
     * they can no longer read the host object: a notification names the object and who acts on it.
     */
    private Optional<UUID> findRepliedToAuthor(Object data, Resource resource, UUID objectUuid,
            NameAndUuidDto ownerInfo) {
        CommentEventData eventData = (CommentEventData) getEventData(ResourceEvent.COMMENT_CREATED, data);
        if (eventData == null || eventData.getParentUuid() == null) {
            return Optional.empty();
        }
        UUID ownerUuid = ownerInfo == null ? null : UUID.fromString(ownerInfo.getUuid());
        return commentRepository
                .findById(eventData.getParentUuid())
                .map(Comment::getAuthorUuid)
                .filter(author -> !author.equals(eventData.getAuthorUuid()) && !author.equals(ownerUuid))
                .filter(author -> authorizationEnforcer
                        .isAuthorizedAs(author, resource, ResourceAction.DETAIL, SecuredUUID.fromUUID(objectUuid)));
    }

    /**
     * Whether every named recipient was prepared for delivery. The notification is handed to the connector either way:
     * only the provider knows whether it can deliver without recipients -- a webhook posts to the URL on its own
     * instance and ignores them, while an e-mail provider has no address and rejects the request, saying so. Deciding
     * that here would mean guessing from the instance's kind, which is a string the connector chooses, and guessing
     * "cannot deliver" wrongly loses the notification silently.
     *
     * @return false when some named recipient could not be prepared, so the caller can report the gap.
     */
    private boolean sendExternalNotifications(UUID notificationInstanceUUID, List<NotificationRecipient> recipients,
            Object notificationData, ResourceEvent event, Resource resource, Resource objectRecipientResource,
            NotificationEventObjectDataDto objectData)
            throws ConnectorException, ValidationException, NotFoundException {
        // Fetch-join the mapped attributes: the listener runs without an ambient transaction, so the
        // entity is detached the moment the repository call returns and lazy loading would fail.
        NotificationInstanceReference notificationInstanceReference = notificationInstanceReferenceRepository
                .findWithMappedAttributesByUuid(notificationInstanceUUID)
                .orElseThrow(
                        () -> new NotFoundException(NotificationInstanceReference.class, notificationInstanceUUID));
        if (notificationInstanceReference.getConnectorUuid() == null) {
            throw new ValidationException("Notification instance does not have assigned connector");
        }

        List<DataAttribute> mappingAttributes;
        ApiClientConnectorInfo connector = connectorService
                .getConnectorForApiClient(notificationInstanceReference.getConnectorUuid());
        try {
            mappingAttributes = connectorApiFactory
                    .getNotificationInstanceApiClient(connector)
                    .listMappingAttributes(connector, notificationInstanceReference.getKind());
        } catch (ConnectorException e) {
            logger.error("Cannot retrieve mapping attributes from connector: {}", e.getMessage());
            throw e;
        }

        List<NotificationRecipientDto> recipientsDto = new ArrayList<>();
        int skippedByDesign = 0; // NONE recipients resolve to no delivery DTO on purpose, not a gap to report
        for (NotificationRecipient recipient : recipients) {
            logger
                    .debug("Processing recipient {} of type {}.", recipient.getRecipientUuid(),
                            recipient.getRecipientType());
            try {
                // construct recipient DTO
                // The OBJECT recipient's label must name the resource its mapped attributes resolve from.
                NotificationRecipientDto recipientDto = constructNotificationRecipientDto(recipient,
                        notificationInstanceReference.getKind(), objectRecipientResource);
                if (recipientDto == null) {
                    // this should happen only in case of recipient type NONE
                    ++skippedByDesign;
                    continue;
                }

                Resource customAttributeResource = recipient.getRecipientType() == RecipientType.OBJECT
                        ? objectRecipientResource
                        : recipient.getRecipientType().getRecipientResource();
                // Unauthenticated lookup is correct here, since the access to the custom attributes has been resolved
                // when defining mapping attributes.
                List<ResponseAttribute> recipientCustomAttributes = attributeEngine
                        .getObjectCustomAttributesContentForSystemContext(customAttributeResource,
                                recipient.getRecipientUuid());
                // prepare mapped attributes
                List<RequestAttribute> mappedAttributes = getMappedAttributes(notificationInstanceReference,
                        mappingAttributes, recipientCustomAttributes);
                if (recipient.getRecipientType() == RecipientType.OBJECT && mappedAttributes.isEmpty()) {
                    logger
                            .warn("Notification recipient with OBJECT type does not have any mapped attributes resolved, notification cannot be sent for the OBJECT recipient ({} object with UUID {}).",
                                    customAttributeResource.getLabel(), recipient.getRecipientUuid());
                    continue;
                }
                recipientDto.setMappedAttributes(mappedAttributes);
                recipientsDto.add(recipientDto);
            } catch (Exception e) {
                logger
                        .warn("{} with UUID {} was not found or retrieval of its attributes failed: {}. Notification was not sent for this recipient.",
                                recipient.getRecipientType().getLabel(), recipient.getRecipientUuid(), e.getMessage());
            }
        }

        NotificationProviderNotifyRequestDto notificationProviderNotifyRequestDto = new NotificationProviderNotifyRequestDto();
        notificationProviderNotifyRequestDto.setNotificationData(notificationData);
        notificationProviderNotifyRequestDto.setResource(resource);
        notificationProviderNotifyRequestDto.setEvent(event);
        notificationProviderNotifyRequestDto
                .setEventType(eventToLegacyNotificationTypeMapping.getOrDefault(event, "other")); // legacy
        notificationProviderNotifyRequestDto.setRecipients(recipientsDto);
        notificationProviderNotifyRequestDto.setObjectData(objectData);

        try {
            connectorApiFactory
                    .getNotificationInstanceApiClient(connector)
                    .sendNotification(connector, notificationInstanceReference.getNotificationInstanceUuid().toString(),
                            notificationProviderNotifyRequestDto);
        } catch (ConnectorException e) {
            logger.error("Cannot send notification to connector: {}", e.getMessage());
            throw e;
        }
        return recipientsDto.size() + skippedByDesign == recipients.size();
    }

    private NotificationRecipientDto constructNotificationRecipientDto(NotificationRecipient recipient,
            String notificationProviderKind, Resource resource) {
        NotificationRecipientDto recipientDto;
        switch (recipient.getRecipientType()) {
            case USER -> {
                UserDetailDto userDetailDto = userManagementApiClient
                        .getUserDetail(recipient.getRecipientUuid().toString());
                recipientDto = new NotificationRecipientDto();
                recipientDto.setEmail(userDetailDto.getEmail());
                recipientDto.setName(userDetailDto.getUsername());
            }
            case ROLE -> {
                RoleDetailDto roleDetailDto = roleManagementApiClient
                        .getRoleDetail(recipient.getRecipientUuid().toString());
                String email = roleDetailDto.getEmail();
                if (notificationProviderKind.equals(EMAIL_NOTIFICATION_PROVIDER_KIND)
                        && (email == null || email.isBlank())) {
                    throw new NotSupportedException("Role does not have specified email");
                }
                recipientDto = new NotificationRecipientDto();
                recipientDto.setEmail(email);
                recipientDto.setName(roleDetailDto.getName());
            }
            case GROUP -> {
                Group group = groupRepository.findByUuid(recipient.getRecipientUuid()).orElseThrow();
                String email = group.getEmail();
                if (notificationProviderKind.equals(EMAIL_NOTIFICATION_PROVIDER_KIND)
                        && (email == null || email.isBlank())) {
                    throw new NotSupportedException("Group does not have specified email");
                }
                recipientDto = new NotificationRecipientDto();
                recipientDto.setName(group.getName());
                recipientDto.setEmail(email);
            }
            case NONE -> {
                if (notificationProviderKind.equals(EMAIL_NOTIFICATION_PROVIDER_KIND)) {
                    throw new NotSupportedException("Notification recipient type None is not supported for kind "
                            + EMAIL_NOTIFICATION_PROVIDER_KIND);
                }

                recipientDto = null;
            }
            case OBJECT -> {
                // The connector resolves contact details via mapped attributes — no email to set here
                recipientDto = new NotificationRecipientDto();
                recipientDto
                        .setName("Object recipient for %s with object UUID %s"
                                .formatted(resource.getLabel(), recipient.getRecipientUuid()));
            }
            default -> throw new NotSupportedException("Notification recipient type %s is not supported"
                    .formatted(recipient.getRecipientType().getLabel()));
        }
        return recipientDto;
    }

    private List<RequestAttribute> getMappedAttributes(NotificationInstanceReference notificationInstanceReference,
            List<DataAttribute> mappingAttributes, List<ResponseAttribute> recipientCustomAttributes)
            throws ValidationException {
        List<RequestAttribute> mappedAttributes = new ArrayList<>();
        HashMap<String, ResponseAttribute> mappedContent = new HashMap<>();
        for (NotificationInstanceMappedAttributes mappedAttribute : notificationInstanceReference
                .getMappedAttributes()) {
            Optional<ResponseAttribute> recipientCustomAttribute = recipientCustomAttributes
                    .stream()
                    .filter(c -> c.getUuid().equals(mappedAttribute.getAttributeDefinitionUuid()))
                    .findFirst();
            recipientCustomAttribute
                    .ifPresent(responseAttributeDto -> mappedContent
                            .put(mappedAttribute.getMappingAttributeUuid().toString(), responseAttributeDto));
        }

        for (DataAttribute mappingAttribute : mappingAttributes) {
            ResponseAttribute recipientCustomAttribute = mappedContent.get(mappingAttribute.getUuid());

            if (recipientCustomAttribute == null) {
                if (mappingAttribute.getProperties().isRequired()) {
                    throw new ValidationException(String
                            .format("Missing mapping attribute %s with UUID %s in recipient custom attributes.",
                                    mappingAttribute.getName(), mappingAttribute.getUuid()));
                }
                continue;
            }

            if (!mappingAttribute.getContentType().equals(recipientCustomAttribute.getContentType())) {
                throw new ValidationException(String
                        .format("Mapped custom attribute %s with UUID %s has different content type (%s) as mapping attribute %s with UUID %s (%s).",
                                recipientCustomAttribute.getName(), recipientCustomAttribute.getUuid(),
                                recipientCustomAttribute.getContentType().getLabel(), mappingAttribute.getName(),
                                mappingAttribute.getUuid(), mappingAttribute.getContentType().getLabel()));
            }

            RequestAttribute requestAttribute = AttributeVersionHelper
                    .getRequestAttribute(UUID.fromString(mappingAttribute.getUuid()), mappingAttribute.getName(),
                            recipientCustomAttribute.getContent(), mappingAttribute.getContentType(),
                            mappingAttribute.getVersion());
            mappedAttributes.add(requestAttribute);
        }

        return mappedAttributes;
    }

    /**
     * What became of each recipient of one event. A recipient that resolved to no users is neither notified nor failed
     * -- an empty group is configuration, while a failure is something the operator has to act on -- so the two are
     * counted apart and reported differently.
     */
    private record InternalNotificationOutcome(int notified, int failed, int total) {
        boolean notifiedNoOne() {
            return notified == 0 && total > 0;
        }
    }

    private InternalNotificationOutcome sendInternalNotifications(List<NotificationRecipient> recipients,
            InternalNotificationEventData notificationData, Resource resource, UUID objectUuid) {
        logger
                .debug("Sending internal notification. Message: {}. Detail: {}", notificationData.getText(),
                        notificationData.getDetail());
        int notified = 0;
        int failed = 0;
        for (NotificationRecipient recipient : recipients) {
            try {
                // Each recipient commits on its own: the listener runs without an ambient transaction, so
                // every notification-service call opens and commits its own short transaction.
                if (createInternalNotification(recipient, notificationData, resource, objectUuid) != null) {
                    ++notified;
                }
            } catch (Exception e) {
                // Recipients are independent, so one that cannot be notified must not cost the rest their notification.
                ++failed;
                logger
                        .warn("Internal notification could not be created for {} with UUID {}: {}",
                                recipient.getRecipientType().getLabel(), recipient.getRecipientUuid(), e.getMessage());
            }
        }
        return new InternalNotificationOutcome(notified, failed, recipients.size());
    }

    /**
     * @return the created notification, or {@code null} when the recipient resolved to no users -- a group or role with
     * no members, which is configuration rather than a failure.
     */
    private NotificationDto createInternalNotification(NotificationRecipient recipient,
            InternalNotificationEventData notificationData, Resource resource, UUID objectUuid) {
        String targetUuid = objectUuid != null ? objectUuid.toString() : null;
        String recipientUuid = recipient.getRecipientUuid().toString();
        NotificationSubject subject = subjectOf(notificationData);
        return switch (recipient.getRecipientType()) {
            case USER -> notificationService
                    .createNotificationForUser(notificationData.getText(), notificationData.getDetail(), recipientUuid,
                            resource, targetUuid, subject);
            case ROLE -> notificationService
                    .createNotificationForRole(notificationData.getText(), notificationData.getDetail(), recipientUuid,
                            resource, targetUuid, subject);
            case GROUP -> notificationService
                    .createNotificationForGroup(notificationData.getText(), notificationData.getDetail(), recipientUuid,
                            resource, targetUuid, subject);
            default -> throw new ValidationException(
                    "Unhandled recipient type for internal notification: " + recipient.getRecipientType());
        };
    }

    private static String nameOfCertificate(CertificateEventData data) {
        return data.getSubjectDn() != null ? data.getSubjectDn() : data.getDisplayName();
    }

    /** The certificate by its name, followed by the serial number and the issuer when it has them. */
    static String describeCertificate(CertificateEventData data) {
        StringBuilder text = new StringBuilder("identified as '").append(nameOfCertificate(data)).append('\'');
        if (data.getSerialNumber() != null) {
            text.append(" with serial number '").append(data.getSerialNumber()).append('\'');
        }
        if (data.getIssuerDn() != null) {
            text.append(" issued by '").append(data.getIssuerDn()).append('\'');
        }
        return text.toString();
    }

    static String renewalDueText(CertificateRenewalDueEventData data) {
        String text = "Certificate %s should be renewed between %s and %s"
                .formatted(describeCertificate(data), data.getWindowStart(), data.getWindowEnd());
        return data.getExplanationUrl() == null ? text : text + ". See %s.".formatted(data.getExplanationUrl());
    }

    static String describeIssuance(CertificateEventData data) {
        if (data.getSerialNumber() == null && data.getIssuerDn() == null) {
            return null;
        }
        StringBuilder text = new StringBuilder("Certificate");
        if (data.getSerialNumber() != null) {
            text.append(" serial number '").append(data.getSerialNumber()).append('\'');
        }
        if (data.getIssuerDn() != null) {
            text.append(" issued by '").append(data.getIssuerDn()).append('\'');
        }
        return text.toString();
    }

    private InternalNotificationEventData getInternalNotificationData(NotificationMessage message)
            throws ValidationException {
        EventData eventData = getEventData(message.getEvent(), message.getData());
        if (message.getEvent() == null) {
            return (InternalNotificationEventData) eventData;
        }

        return switch (message.getEvent()) {
            case CERTIFICATE_STATUS_CHANGED -> {
                CertificateStatusChangedEventData data = (CertificateStatusChangedEventData) eventData;
                yield new InternalNotificationEventData(
                        "Certificate validation status changed from %s to %s for certificate %s"
                                .formatted(data.getOldStatus(), data.getNewStatus(), describeCertificate(data)),
                        null);
            }
            case CERTIFICATE_ACTION_PERFORMED -> {
                CertificateActionPerformedEventData data = (CertificateActionPerformedEventData) eventData;
                boolean failed = data.getErrorMessage() != null;
                yield new InternalNotificationEventData(
                        "Certificate action %s %s for certificate identified as '%s'"
                                .formatted(data.getAction(), failed ? "failed" : "successful", nameOfCertificate(data)),
                        failed ? "Error message: " + data.getErrorMessage() : describeIssuance(data));
            }
            case CERTIFICATE_DISCOVERED -> {
                CertificateDiscoveredEventData data = (CertificateDiscoveredEventData) eventData;
                yield new InternalNotificationEventData(
                        "Certificate %s discovered by '%s' discovery"
                                .formatted(describeCertificate(data), data.getDiscoveryName()),
                        "Discovery Connector: %s"
                                .formatted(data.getDiscoveryConnectorName() == null
                                        ? data.getDiscoveryConnectorUuid()
                                        : data.getDiscoveryConnectorName()));
            }

            case CERTIFICATE_EXPIRING -> {
                CertificateExpiringEventData data = (CertificateExpiringEventData) eventData;
                yield new InternalNotificationEventData(
                        "Certificate %s is expiring on %s".formatted(describeCertificate(data), data.getExpiresAt()),
                        null);
            }
            case CERTIFICATE_RENEWAL_DUE -> {
                CertificateRenewalDueEventData data = (CertificateRenewalDueEventData) eventData;
                yield new InternalNotificationEventData(renewalDueText(data), null);
            }
            case CERTIFICATE_NOT_COMPLIANT -> {
                CertificateNotCompliantEventData data = (CertificateNotCompliantEventData) eventData;
                yield new InternalNotificationEventData(
                        "Certificate %s is not compliant".formatted(describeCertificate(data)), null);
            }
            case CERTIFICATE_UPLOADED -> {
                CertificateEventData data = (CertificateEventData) eventData;
                yield new InternalNotificationEventData(
                        "Certificate %s has been uploaded.".formatted(describeCertificate(data)), null);
            }
            case DISCOVERY_FINISHED -> {
                DiscoveryFinishedEventData data = (DiscoveryFinishedEventData) eventData;
                yield new InternalNotificationEventData(
                        "Discovery %s has finished with status %s and discovered %d certificates"
                                .formatted(data.getDiscoveryName(), data.getDiscoveryStatus().getLabel(),
                                        data.getTotalCertificateDiscovered()),
                        data.getDiscoveryMessage());
            }
            case APPROVAL_REQUESTED -> {
                ApprovalEventData data = (ApprovalEventData) eventData;
                yield new InternalNotificationEventData("Request %s for %s from %s is waiting to be approved until %s"
                        .formatted(data.getApprovalUuid(), data.getObjectUuid(), data.getCreatorUsername(),
                                data.getExpiryAt()),
                        getApprovalNotificationDetail(data));
            }
            case APPROVAL_CLOSED -> {
                ApprovalEventData data = (ApprovalEventData) eventData;
                yield new InternalNotificationEventData("Request %s for %s from %s is %s"
                        .formatted(data.getApprovalUuid(), data.getObjectUuid(), data.getCreatorUsername(),
                                data.getStatus().getLabel()),
                        getApprovalNotificationDetail(data));
            }
            case SCHEDULED_JOB_FINISHED -> {
                ScheduledJobFinishedEventData data = (ScheduledJobFinishedEventData) eventData;
                yield new InternalNotificationEventData("%s scheduled task has finished for %s with result %s"
                        .formatted(data.getJobType(), data.getJobName(), data.getStatus()), null);
            }
            // The comment body stays out of the persisted notification on purpose: the notification points at
            // the thread, it does not mirror user-authored text.
            case COMMENT_CREATED -> {
                CommentEventData data = (CommentEventData) eventData;
                yield commentNotification("%s %s on %s '%s'"
                        .formatted(data.getAuthorUsername(),
                                data.getParentUuid() == null ? "commented" : "replied to a comment thread",
                                data.getResource().getLabel(), hostObjectLabel(data)),
                        data);
            }
            case COMMENT_RESOLVED -> {
                CommentEventData data = (CommentEventData) eventData;
                yield commentNotification("%s %s a comment thread on %s '%s'"
                        .formatted(data.getResolvedByUsername(),
                                Boolean.TRUE.equals(data.getResolved()) ? "resolved" : "reopened",
                                data.getResource().getLabel(), hostObjectLabel(data)),
                        data);
            }
            case CERTIFICATE_REGISTERED -> {
                CertificateRegisteredEventData data = (CertificateRegisteredEventData) eventData;
                // Informational only — the credential is delivered on the external-provider path and must never be
                // written here (this text/detail is persisted to the notifications table).
                yield new InternalNotificationEventData(
                        "Certificate identified as '%s' has been pre-registered and is awaiting issuance completion"
                                .formatted(nameOfCertificate(data)),
                        data.getCompletionDeadline() == null
                                ? null
                                : "Issuance must be completed by %s".formatted(data.getCompletionDeadline()));
            }
            case CBOM_SYNCED -> {
                CbomSyncedEventData data = (CbomSyncedEventData) eventData;
                yield new InternalNotificationEventData("CBOM '%s' version %d has finished cryptographic asset sync"
                        .formatted(data.getSerialNumber(), data.getVersion()), null);
            }
            case CRYPTO_ASSET_PQC_NOT_READY -> {
                CryptoAssetPqcNotReadyEventData data = (CryptoAssetPqcNotReadyEventData) eventData;
                String name = StringUtils.isBlank(data.getName())
                        ? uuidText(data.getCryptoAssetUuid())
                        : data.getName();
                String reason = StringUtils.isBlank(data.getPqcReason())
                        ? "No PQC reason is available"
                        : data.getPqcReason();
                yield new InternalNotificationEventData(
                        "Cryptographic asset '%s' is not post-quantum ready: %s".formatted(name, reason), null);
            }
        };
    }

    private EventData getEventData(ResourceEvent event, Object data) {
        Class<? extends EventData> dataClazz = event == null
                ? InternalNotificationEventData.class
                : event.getEventData();

        EventData eventData;
        try {
            eventData = mapper.convertValue(data, dataClazz);
        } catch (IllegalArgumentException e) {
            throw new ValidationException(
                    "NotificationMessage for internal notification contains invalid data. Expected: "
                            + dataClazz.getName());
        }

        return eventData;
    }

    private String getApprovalNotificationDetail(ApprovalEventData approvalData) {
        return String
                .format("Approval profile name: %s, Resource: %s, Resource action: %s, Object UUID: %s",
                        approvalData.getApprovalProfileName(), approvalData.getResource().getLabel(),
                        approvalData.getResourceAction(), approvalData.getObjectUuid());
    }

}
