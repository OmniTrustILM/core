package com.otilm.core.integration.service;

import com.otilm.api.exception.AlreadyExistException;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.client.notification.NotificationProfileRequestDto;
import com.otilm.api.model.common.PaginationResponseDto;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.certificate.CertificateState;
import com.otilm.api.model.core.certificate.CertificateValidationStatus;
import com.otilm.api.model.core.notification.RecipientType;
import com.otilm.api.model.core.other.ResourceEvent;
import com.otilm.api.model.core.scheduler.PaginationRequestDto;
import com.otilm.api.model.core.workflows.ActionRequestDto;
import com.otilm.api.model.core.workflows.EventHistoryDto;
import com.otilm.api.model.core.workflows.EventHistoryRequestDto;
import com.otilm.api.model.core.workflows.EventStatus;
import com.otilm.api.model.core.workflows.ExecutionItemRequestDto;
import com.otilm.api.model.core.workflows.ExecutionRequestDto;
import com.otilm.api.model.core.workflows.ExecutionType;
import com.otilm.api.model.core.workflows.NotificationDeliveryStatus;
import com.otilm.api.model.core.workflows.ObjectEventHistoryDto;
import com.otilm.api.model.core.workflows.TriggerHistoryNotificationDto;
import com.otilm.api.model.core.workflows.TriggerHistoryObjectSummaryDto;
import com.otilm.api.model.core.workflows.TriggerHistoryObjectTriggerSummaryDto;
import com.otilm.api.model.core.workflows.TriggerRequestDto;
import com.otilm.api.model.core.workflows.TriggerType;
import com.otilm.core.dao.entity.CertificateContent;
import com.otilm.core.dao.entity.Comment;
import com.otilm.core.dao.entity.RaProfile;
import com.otilm.core.dao.entity.X509CertificateEntity;
import com.otilm.core.dao.entity.workflows.EventHistory;
import com.otilm.core.dao.entity.workflows.TriggerHistory;
import com.otilm.core.dao.repository.CertificateContentRepository;
import com.otilm.core.dao.repository.CertificateRepository;
import com.otilm.core.dao.repository.CommentRepository;
import com.otilm.core.dao.repository.RaProfileRepository;
import com.otilm.core.dao.repository.workflows.EventHistoryRepository;
import com.otilm.core.dao.repository.workflows.TriggerHistoryRepository;
import com.otilm.core.service.ActionExternalService;
import com.otilm.core.service.EventExternalService;
import com.otilm.core.service.NotificationProfileExternalService;
import com.otilm.core.service.TriggerExternalService;
import com.otilm.core.service.TriggerInternalService;
import com.otilm.core.util.BaseSpringBootTest;
import java.time.OffsetDateTime;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

import static com.otilm.core.util.builders.CertificateBuilder.aCertificate;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.tuple;

class EventServiceITest extends BaseSpringBootTest {

    @Autowired
    private EventExternalService eventService;

    @Autowired
    private TriggerExternalService triggerService;

    @Autowired
    private TriggerInternalService triggerInternalService;

    @Autowired
    private ActionExternalService actionService;

    @Autowired
    private NotificationProfileExternalService notificationProfileService;

    @Autowired
    private CertificateRepository certificateRepository;

    @Autowired
    private CertificateContentRepository certificateContentRepository;

    @Autowired
    private EventHistoryRepository eventHistoryRepository;

    @Autowired
    private TriggerHistoryRepository triggerHistoryRepository;

    @Autowired
    private CommentRepository commentRepository;

    @Autowired
    private RaProfileRepository raProfileRepository;

    // trigger with SEND_NOTIFICATION execution — used to verify notificationsSent logic
    private UUID triggerWithNotificationUuid;
    private UUID notificationProfileUuid;
    // ignore trigger — used to verify objectsIgnored count
    private UUID ignoreTriggerUuid;

    // UUID of the certificate created in setUp — used as both EventHistory.resourceUuid
    // and the object UUID in trigger histories for object-level tests
    private UUID certificateUuid;
    private EventHistory savedEventHistory;

    @BeforeEach
    void setUp() throws AlreadyExistException, NotFoundException {
        certificateUuid = createCertificate();

        // notification profile (minimal, no actual dispatch)
        NotificationProfileRequestDto profileRequest = new NotificationProfileRequestDto();
        profileRequest.setName("TestProfile");
        profileRequest.setRecipientType(RecipientType.NONE);
        profileRequest.setRepetitions(1);
        profileRequest.setInternalNotification(true);
        notificationProfileUuid = UUID
                .fromString(notificationProfileService.createNotificationProfile(profileRequest).getUuid());

        // SEND_NOTIFICATION execution
        ExecutionItemRequestDto executionItemRequest = new ExecutionItemRequestDto();
        executionItemRequest.setNotificationProfileUuid(notificationProfileUuid.toString());
        ExecutionRequestDto executionRequest = new ExecutionRequestDto();
        executionRequest.setName("TestSendNotificationExecution");
        executionRequest.setResource(Resource.CERTIFICATE);
        executionRequest.setType(ExecutionType.SEND_NOTIFICATION);
        executionRequest.setItems(List.of(executionItemRequest));
        String executionUuid = actionService.createExecution(executionRequest).getUuid();

        // action
        ActionRequestDto actionRequest = new ActionRequestDto();
        actionRequest.setName("TestAction");
        actionRequest.setResource(Resource.CERTIFICATE);
        actionRequest.setExecutionsUuids(List.of(executionUuid));
        String actionUuid = actionService.createAction(actionRequest).getUuid();

        // regular trigger (with SEND_NOTIFICATION action)
        TriggerRequestDto triggerRequest = new TriggerRequestDto();
        triggerRequest.setName("TestTrigger");
        triggerRequest.setResource(Resource.CERTIFICATE);
        triggerRequest.setType(TriggerType.EVENT);
        triggerRequest.setEvent(ResourceEvent.CERTIFICATE_DISCOVERED);
        triggerRequest.setActionsUuids(List.of(actionUuid));
        triggerWithNotificationUuid = UUID.fromString(triggerService.createTrigger(triggerRequest).getUuid());

        // ignore trigger (no actions allowed)
        TriggerRequestDto ignoreTriggerRequest = new TriggerRequestDto();
        ignoreTriggerRequest.setName("TestIgnoreTrigger");
        ignoreTriggerRequest.setResource(Resource.CERTIFICATE);
        ignoreTriggerRequest.setType(TriggerType.EVENT);
        ignoreTriggerRequest.setEvent(ResourceEvent.CERTIFICATE_DISCOVERED);
        ignoreTriggerRequest.setIgnoreTrigger(true);
        ignoreTriggerUuid = UUID.fromString(triggerService.createTrigger(ignoreTriggerRequest).getUuid());

        // event history for CERTIFICATE_DISCOVERED on certificateUuid
        EventHistory eventHistory = new EventHistory();
        eventHistory.setUuid(UUID.randomUUID());
        eventHistory.setEvent(ResourceEvent.CERTIFICATE_DISCOVERED);
        eventHistory.setResource(Resource.CERTIFICATE);
        eventHistory.setResourceUuid(certificateUuid);
        eventHistory.setStartedAt(OffsetDateTime.now().minusMinutes(2));
        eventHistory.setFinishedAt(OffsetDateTime.now().minusMinutes(1));
        eventHistory.setStatus(EventStatus.FINISHED);
        savedEventHistory = eventHistoryRepository.save(eventHistory);
    }

    // ── getEventHistory(Resource, UUID, PaginationRequestDto) ─────────────────

    @Test
    void testGetObjectEventHistoryEmpty() throws NotFoundException {
        // certificate exists but has no trigger histories linked to it
        PaginationResponseDto<ObjectEventHistoryDto> response = eventService
                .getEventHistory(Resource.CERTIFICATE, certificateUuid, pagination(10, 1));

        Assertions.assertEquals(0, response.getTotalItems());
        Assertions.assertEquals(0, response.getTotalPages());
        Assertions.assertTrue(response.getItems().isEmpty());
    }

    @Test
    void testGetObjectEventHistoryReturnsTriggerHistory() throws NotFoundException {
        TriggerHistory th = saveTriggerHistory(triggerWithNotificationUuid, certificateUuid, savedEventHistory, true,
                true);

        PaginationResponseDto<ObjectEventHistoryDto> response = eventService
                .getEventHistory(Resource.CERTIFICATE, certificateUuid, pagination(10, 1));

        Assertions.assertEquals(1, response.getTotalItems());
        ObjectEventHistoryDto dto = response.getItems().getFirst();
        Assertions.assertEquals(ResourceEvent.CERTIFICATE_DISCOVERED, dto.getEvent());
        Assertions.assertTrue(dto.isConditionsMatched());
        Assertions.assertTrue(dto.isActionsPerformed());
        th = triggerHistoryRepository.findById(th.getUuid()).orElseThrow();
        Assertions
                .assertTrue(th
                        .getTriggeredAt()
                        .truncatedTo(ChronoUnit.MICROS)
                        .isEqual(dto.getTriggeredAt().truncatedTo(ChronoUnit.MICROS)));

    }

    @Test
    void testGetObjectEventHistoryPagination() throws NotFoundException {
        saveTriggerHistory(triggerWithNotificationUuid, certificateUuid, savedEventHistory, true, true);
        saveTriggerHistory(triggerWithNotificationUuid, certificateUuid, savedEventHistory, false, false);
        saveTriggerHistory(ignoreTriggerUuid, certificateUuid, savedEventHistory, true, false);

        PaginationResponseDto<ObjectEventHistoryDto> page1 = eventService
                .getEventHistory(Resource.CERTIFICATE, certificateUuid, pagination(2, 1));
        Assertions.assertEquals(3, page1.getTotalItems());
        Assertions.assertEquals(2, page1.getItems().size());

        PaginationResponseDto<ObjectEventHistoryDto> page2 = eventService
                .getEventHistory(Resource.CERTIFICATE, certificateUuid, pagination(2, 2));
        Assertions.assertEquals(3, page2.getTotalItems());
        Assertions.assertEquals(1, page2.getItems().size());
    }

    @Test
    void testGetObjectEventHistoryNotificationsSentTrue() throws NotFoundException {
        // conditionsMatched=true and no failed SEND_NOTIFICATION records → notificationsSent=true
        saveTriggerHistory(triggerWithNotificationUuid, certificateUuid, savedEventHistory, true, true);

        PaginationResponseDto<ObjectEventHistoryDto> response = eventService
                .getEventHistory(Resource.CERTIFICATE, certificateUuid, pagination(10, 1));

        Assertions.assertEquals(Boolean.TRUE, response.getItems().getFirst().getNotificationsSent());
    }

    @Test
    void testGetObjectEventHistoryNotificationsSentFalseWhenConditionsNotMatched() throws NotFoundException {
        // conditionsMatched=false → notificationsSent=false
        saveTriggerHistory(triggerWithNotificationUuid, certificateUuid, savedEventHistory, false, false);

        PaginationResponseDto<ObjectEventHistoryDto> response = eventService
                .getEventHistory(Resource.CERTIFICATE, certificateUuid, pagination(10, 1));

        Assertions.assertEquals(Boolean.FALSE, response.getItems().getFirst().getNotificationsSent());
    }

    @Test
    void testGetObjectEventHistoryNotificationsSentNullWhenNoNotificationExecution() throws NotFoundException {
        // ignore trigger has no SEND_NOTIFICATION execution → notificationsSent=null
        saveTriggerHistory(ignoreTriggerUuid, certificateUuid, savedEventHistory, true, false);

        PaginationResponseDto<ObjectEventHistoryDto> response = eventService
                .getEventHistory(Resource.CERTIFICATE, certificateUuid, pagination(10, 1));

        Assertions.assertNull(response.getItems().getFirst().getNotificationsSent());
    }

    @Test
    void testGetObjectEventHistoryRefusesPageSizeAboveMaximum() {
        PaginationRequestDto oversizedPage = pagination(1001, 1);
        Assertions
                .assertThrows(ValidationException.class,
                        () -> eventService.getEventHistory(Resource.CERTIFICATE, certificateUuid, oversizedPage));
    }

    @Test
    void testGetObjectEventHistoryReportsUnknownObjectBeforeInvalidPaging() {
        PaginationRequestDto oversizedPage = pagination(1001, 1);
        UUID unknownUuid = UUID.randomUUID();
        Assertions
                .assertThrows(NotFoundException.class,
                        () -> eventService.getEventHistory(Resource.CERTIFICATE, unknownUuid, oversizedPage));
    }

    // ── getEventHistory(ResourceEvent, Resource, UUID, EventHistoryRequestDto) ──

    @Test
    void testGetEventHistoryRefusesPageSizeAboveMaximum() {
        EventHistoryRequestDto request = eventHistoryRequest();
        request.getPagination().setItemsPerPage(1001);
        Assertions
                .assertThrows(ValidationException.class,
                        () -> eventService
                                .getEventHistory(ResourceEvent.CERTIFICATE_DISCOVERED, Resource.CERTIFICATE,
                                        certificateUuid, request));
    }

    @Test
    void testGetEventHistoryRefusesObjectsPageSizeAboveMaximum() {
        EventHistoryRequestDto request = eventHistoryRequest();
        request.getObjectsPagination().setItemsPerPage(1001);
        Assertions
                .assertThrows(ValidationException.class,
                        () -> eventService
                                .getEventHistory(ResourceEvent.CERTIFICATE_DISCOVERED, Resource.CERTIFICATE,
                                        certificateUuid, request));
    }

    @Test
    void testGetEventHistoryThrowsWhenOnlyResourceProvided() {
        EventHistoryRequestDto request = eventHistoryRequest();
        Assertions
                .assertThrows(ValidationException.class, () -> eventService
                        .getEventHistory(ResourceEvent.CERTIFICATE_DISCOVERED, Resource.CERTIFICATE, null, request),
                        "Should throw when UUID is null but resource is set");
    }

    @Test
    void testGetEventHistoryThrowsWhenOnlyUuidProvided() {
        EventHistoryRequestDto request = eventHistoryRequest();
        UUID uuid = UUID.randomUUID();
        Assertions
                .assertThrows(ValidationException.class,
                        () -> eventService.getEventHistory(ResourceEvent.CERTIFICATE_DISCOVERED, null, uuid, request),
                        "Should throw when resource is null but UUID is set");
    }

    @Test
    void testGetEventHistoryEmpty() throws NotFoundException {
        // fresh certificate with no event history
        UUID otherCertificateUuid = createCertificate();

        PaginationResponseDto<EventHistoryDto> response = eventService
                .getEventHistory(ResourceEvent.CERTIFICATE_DISCOVERED, Resource.CERTIFICATE, otherCertificateUuid,
                        eventHistoryRequest());

        Assertions.assertEquals(0, response.getTotalItems());
        Assertions.assertTrue(response.getItems().isEmpty());
    }

    @Test
    void testGetEventHistoryReturnsCorrectEventData() throws NotFoundException {
        saveTriggerHistory(triggerWithNotificationUuid, UUID.randomUUID(), savedEventHistory, true, true);

        PaginationResponseDto<EventHistoryDto> response = eventService
                .getEventHistory(ResourceEvent.CERTIFICATE_DISCOVERED, Resource.CERTIFICATE, certificateUuid,
                        eventHistoryRequest());

        Assertions.assertEquals(1, response.getTotalItems());
        EventHistoryDto dto = response.getItems().getFirst();
        Assertions.assertEquals(EventStatus.FINISHED, dto.getStatus());
        Assertions.assertNotNull(dto.getStartedAt());
        Assertions.assertNotNull(dto.getFinishedAt());
    }

    @Test
    void testGetEventHistoryObjectCounts() throws NotFoundException {
        // cert1: conditions matched by regular trigger
        saveTriggerHistory(triggerWithNotificationUuid, UUID.randomUUID(), savedEventHistory, true, true);
        // cert2: conditions not matched
        saveTriggerHistory(triggerWithNotificationUuid, UUID.randomUUID(), savedEventHistory, false, false);
        // cert3: matched by ignore trigger
        saveTriggerHistory(ignoreTriggerUuid, UUID.randomUUID(), savedEventHistory, true, false);

        PaginationResponseDto<EventHistoryDto> response = eventService
                .getEventHistory(ResourceEvent.CERTIFICATE_DISCOVERED, Resource.CERTIFICATE, certificateUuid,
                        eventHistoryRequest());

        EventHistoryDto dto = response.getItems().getFirst();
        Assertions.assertEquals(3, dto.getObjectsEvaluated());
        Assertions.assertEquals(2, dto.getObjectsMatched()); // cert1 + cert3 (both conditionsMatched=true)
        Assertions.assertEquals(1, dto.getObjectsIgnored()); // cert3 only (ignore trigger)
    }

    @Test
    void commentHistoriesNameTheHostObjectWhilePagedObjectsNameNone() throws NotFoundException {
        RaProfile raProfile = new RaProfile();
        raProfile.setName("tst-ra-profile");
        UUID hostUuid = raProfileRepository.save(raProfile).getUuid();
        Comment comment = new Comment();
        comment.setResource(Resource.RA_PROFILE);
        comment.setObjectUuid(hostUuid);
        comment.setAuthorUuid(UUID.randomUUID());
        comment.setAuthorUsername("tst-author");
        comment.setBody("a comment on the profile");
        UUID commentUuid = commentRepository.saveAndFlush(comment).getUuid();
        EventHistory commentEvent = new EventHistory();
        commentEvent.setUuid(UUID.randomUUID());
        commentEvent.setEvent(ResourceEvent.COMMENT_CREATED);
        commentEvent.setStartedAt(OffsetDateTime.now().minusMinutes(1));
        commentEvent.setFinishedAt(OffsetDateTime.now());
        commentEvent.setStatus(EventStatus.FINISHED);
        commentEvent = eventHistoryRepository.save(commentEvent);
        TriggerHistory onComment = triggerInternalService
                .createTriggerHistory(triggerWithNotificationUuid, null, commentUuid, null, commentEvent,
                        Resource.COMMENT);
        onComment.setEvent(ResourceEvent.COMMENT_CREATED);
        triggerHistoryRepository.save(onComment);
        saveTriggerHistory(triggerWithNotificationUuid, certificateUuid, savedEventHistory, true, true);

        TriggerHistoryObjectSummaryDto commentSummary = eventService
                .getEventHistory(ResourceEvent.COMMENT_CREATED, null, null, eventHistoryRequest())
                .getItems()
                .getFirst()
                .getObjectHistories()
                .getItems()
                .getFirst();
        Assertions.assertEquals(commentUuid, commentSummary.getObjectUuid());
        Assertions.assertEquals(Resource.RA_PROFILE, commentSummary.getHostObject().getResource());
        Assertions.assertEquals(hostUuid, commentSummary.getHostObject().getObjectUuid());
        Assertions.assertEquals("tst-ra-profile", commentSummary.getHostObject().getName());

        TriggerHistoryObjectSummaryDto certificateSummary = eventService
                .getEventHistory(ResourceEvent.CERTIFICATE_DISCOVERED, Resource.CERTIFICATE, certificateUuid,
                        eventHistoryRequest())
                .getItems()
                .getFirst()
                .getObjectHistories()
                .getItems()
                .getFirst();
        Assertions.assertNull(certificateSummary.getHostObject());
    }

    @Test
    void aCommentWhoseHostIsGoneListsWithoutOne() throws NotFoundException {
        Comment comment = new Comment();
        comment.setResource(Resource.RA_PROFILE);
        comment.setObjectUuid(UUID.randomUUID());
        comment.setAuthorUuid(UUID.randomUUID());
        comment.setAuthorUsername("tst-author");
        comment.setBody("its profile is gone");
        UUID commentUuid = commentRepository.saveAndFlush(comment).getUuid();
        EventHistory commentEvent = new EventHistory();
        commentEvent.setUuid(UUID.randomUUID());
        commentEvent.setEvent(ResourceEvent.COMMENT_CREATED);
        commentEvent.setStartedAt(OffsetDateTime.now().minusMinutes(1));
        commentEvent.setFinishedAt(OffsetDateTime.now());
        commentEvent.setStatus(EventStatus.FINISHED);
        commentEvent = eventHistoryRepository.save(commentEvent);
        TriggerHistory onComment = triggerInternalService
                .createTriggerHistory(triggerWithNotificationUuid, null, commentUuid, null, commentEvent,
                        Resource.COMMENT);
        onComment.setEvent(ResourceEvent.COMMENT_CREATED);
        triggerHistoryRepository.save(onComment);

        TriggerHistoryObjectSummaryDto summary = eventService
                .getEventHistory(ResourceEvent.COMMENT_CREATED, null, null, eventHistoryRequest())
                .getItems()
                .getFirst()
                .getObjectHistories()
                .getItems()
                .getFirst();

        Assertions.assertEquals(commentUuid, summary.getObjectUuid());
        Assertions.assertNull(summary.getHostObject());
    }

    @Test
    void anIgnoredObjectWithoutUuidStillListsWhenNoCommentIsOnThePage() throws NotFoundException {
        saveTriggerHistory(ignoreTriggerUuid, null, savedEventHistory, true, true);

        PaginationResponseDto<TriggerHistoryObjectSummaryDto> objectHistories = eventService
                .getEventHistory(ResourceEvent.CERTIFICATE_DISCOVERED, Resource.CERTIFICATE, certificateUuid,
                        eventHistoryRequest())
                .getItems()
                .getFirst()
                .getObjectHistories();

        Assertions.assertEquals(1, objectHistories.getTotalItems());
        Assertions.assertNull(objectHistories.getItems().getFirst().getObjectUuid());
        Assertions.assertNull(objectHistories.getItems().getFirst().getHostObject());
    }

    @Test
    void testGetEventHistoryNestedObjectHistories() throws NotFoundException {
        saveTriggerHistory(triggerWithNotificationUuid, UUID.randomUUID(), savedEventHistory, true, true);
        saveTriggerHistory(triggerWithNotificationUuid, UUID.randomUUID(), savedEventHistory, false, false);

        PaginationResponseDto<EventHistoryDto> response = eventService
                .getEventHistory(ResourceEvent.CERTIFICATE_DISCOVERED, Resource.CERTIFICATE, certificateUuid,
                        eventHistoryRequest());

        PaginationResponseDto<TriggerHistoryObjectSummaryDto> objectHistories = response
                .getItems()
                .getFirst()
                .getObjectHistories();
        Assertions.assertEquals(2, objectHistories.getTotalItems());
        Assertions.assertEquals(2, objectHistories.getItems().size());
    }

    @Test
    void testGetEventHistoryFiltersByEvent() throws NotFoundException {
        // second event history for a DIFFERENT event on the same certificate — should not appear
        EventHistory otherEventHistory = new EventHistory();
        otherEventHistory.setUuid(UUID.randomUUID());
        otherEventHistory.setEvent(ResourceEvent.CERTIFICATE_STATUS_CHANGED);
        otherEventHistory.setResource(Resource.CERTIFICATE);
        otherEventHistory.setResourceUuid(certificateUuid);
        otherEventHistory.setStartedAt(OffsetDateTime.now().minusMinutes(5));
        otherEventHistory.setStatus(EventStatus.FINISHED);
        eventHistoryRepository.save(otherEventHistory);

        PaginationResponseDto<EventHistoryDto> response = eventService
                .getEventHistory(ResourceEvent.CERTIFICATE_DISCOVERED, Resource.CERTIFICATE, certificateUuid,
                        eventHistoryRequest());

        Assertions.assertEquals(1, response.getTotalItems());
        EventHistoryDto dto = response.getItems().getFirst();
        Assertions.assertEquals(Resource.CERTIFICATE, dto.getResource());
    }

    // ── NotificationOutcomes ──────────────────────────────────────────────────

    @Nested
    class NotificationOutcomes {

        @Test
        void returnsDeliveredOfTotal_whenOneOfThreeNotificationsFailed() throws Exception {
            // given
            TriggerHistory th = saveTriggerHistory(triggerWithNotificationUuid, certificateUuid, savedEventHistory,
                    true, false);
            saveNotificationOutcomes(th, NotificationDeliveryStatus.DELIVERED, NotificationDeliveryStatus.DELIVERED,
                    NotificationDeliveryStatus.FAILED);

            // when
            ObjectEventHistoryDto history = eventService
                    .getEventHistory(Resource.CERTIFICATE, certificateUuid, pagination(10, 1))
                    .getItems()
                    .getFirst();

            // then
            assertThat(history.getNotificationsDelivered()).isEqualTo(2);
            assertThat(history.getNotificationsTotal()).isEqualTo(3);
        }

        @Test
        void listsOutcomeOfEachNotification_whenOneOfThreeNotificationsFailed() throws Exception {
            // given
            var failureReason = "template variable is missing";
            TriggerHistory th = saveTriggerHistory(triggerWithNotificationUuid, certificateUuid, savedEventHistory,
                    true, false);
            saveNotificationOutcomes(th, NotificationDeliveryStatus.DELIVERED, NotificationDeliveryStatus.DELIVERED);
            triggerInternalService
                    .recordTriggerHistoryNotificationOutcome(th.getUuid(), null, notificationProfileUuid,
                            NotificationDeliveryStatus.FAILED, failureReason);

            // when
            ObjectEventHistoryDto history = eventService
                    .getEventHistory(Resource.CERTIFICATE, certificateUuid, pagination(10, 1))
                    .getItems()
                    .getFirst();

            // then
            assertThat(history.getNotifications())
                    .extracting(n -> n.getNotificationProfile().getName(), TriggerHistoryNotificationDto::getStatus,
                            TriggerHistoryNotificationDto::getMessage)
                    .containsExactlyInAnyOrder(tuple("TestProfile", NotificationDeliveryStatus.DELIVERED, null),
                            tuple("TestProfile", NotificationDeliveryStatus.DELIVERED, null),
                            tuple("TestProfile", NotificationDeliveryStatus.FAILED, failureReason));
        }

        @Test
        void returnsExecutionOfNotification_whenOutcomeWasRecordedForAnExecution() throws Exception {
            // given
            ExecutionItemRequestDto item = new ExecutionItemRequestDto();
            item.setNotificationProfileUuid(notificationProfileUuid.toString());
            ExecutionRequestDto executionRequest = new ExecutionRequestDto();
            executionRequest.setName("NotifyOwners");
            executionRequest.setResource(Resource.CERTIFICATE);
            executionRequest.setType(ExecutionType.SEND_NOTIFICATION);
            executionRequest.setItems(List.of(item));
            String executionUuid = actionService.createExecution(executionRequest).getUuid();
            TriggerHistory th = saveTriggerHistory(triggerWithNotificationUuid, certificateUuid, savedEventHistory,
                    true, true);
            triggerInternalService
                    .recordTriggerHistoryNotificationOutcome(th.getUuid(), UUID.fromString(executionUuid),
                            notificationProfileUuid, NotificationDeliveryStatus.DELIVERED, null);

            // when
            ObjectEventHistoryDto history = eventService
                    .getEventHistory(Resource.CERTIFICATE, certificateUuid, pagination(10, 1))
                    .getItems()
                    .getFirst();

            // then
            assertThat(history.getNotifications())
                    .extracting(n -> n.getExecution().getUuid(), n -> n.getExecution().getName())
                    .containsExactly(tuple(executionUuid, "NotifyOwners"));
        }

        @Test
        void countsPendingInTotal_whenNotificationIsNotProcessedYet() throws Exception {
            // given
            TriggerHistory th = saveTriggerHistory(triggerWithNotificationUuid, certificateUuid, savedEventHistory,
                    true, true);
            saveNotificationOutcomes(th, NotificationDeliveryStatus.DELIVERED, NotificationDeliveryStatus.PENDING);

            // when
            ObjectEventHistoryDto history = eventService
                    .getEventHistory(Resource.CERTIFICATE, certificateUuid, pagination(10, 1))
                    .getItems()
                    .getFirst();

            // then
            assertThat(history.getNotificationsDelivered()).isEqualTo(1);
            assertThat(history.getNotificationsTotal()).isEqualTo(2);
        }

        @Test
        void leavesSuppressedOutOfTotal_whenProfileWithheldTheNotification() throws Exception {
            // given
            TriggerHistory th = saveTriggerHistory(triggerWithNotificationUuid, certificateUuid, savedEventHistory,
                    true, true);
            saveNotificationOutcomes(th, NotificationDeliveryStatus.DELIVERED, NotificationDeliveryStatus.SUPPRESSED);

            // when
            ObjectEventHistoryDto history = eventService
                    .getEventHistory(Resource.CERTIFICATE, certificateUuid, pagination(10, 1))
                    .getItems()
                    .getFirst();

            // then
            assertThat(history.getNotificationsDelivered()).isEqualTo(1);
            assertThat(history.getNotificationsTotal()).isEqualTo(1);
        }

        @Test
        void doesNotRepeatFailureRecords_whenNotificationOutcomesAreRecorded() throws Exception {
            // given
            TriggerHistory th = saveTriggerHistory(triggerWithNotificationUuid, certificateUuid, savedEventHistory,
                    true, false);
            triggerInternalService.createTriggerHistoryRecord(th.getUuid(), null, null, "template variable is missing");
            saveNotificationOutcomes(th, NotificationDeliveryStatus.DELIVERED, NotificationDeliveryStatus.DELIVERED,
                    NotificationDeliveryStatus.FAILED);

            // when
            ObjectEventHistoryDto history = eventService
                    .getEventHistory(Resource.CERTIFICATE, certificateUuid, pagination(10, 1))
                    .getItems()
                    .getFirst();

            // then
            assertThat(history.getRecords()).hasSize(1);
        }

        @Test
        void doesNotRepeatFailureRecord_whenItsExecutionSendsBySeveralProfiles() throws Exception {
            // given
            NotificationProfileRequestDto secondProfileRequest = new NotificationProfileRequestDto();
            secondProfileRequest.setName("SecondProfile");
            secondProfileRequest.setRecipientType(RecipientType.NONE);
            secondProfileRequest.setInternalNotification(true);
            String secondProfileUuid = notificationProfileService
                    .createNotificationProfile(secondProfileRequest)
                    .getUuid();
            ExecutionItemRequestDto firstItem = new ExecutionItemRequestDto();
            firstItem.setNotificationProfileUuid(notificationProfileUuid.toString());
            ExecutionItemRequestDto secondItem = new ExecutionItemRequestDto();
            secondItem.setNotificationProfileUuid(secondProfileUuid);
            ExecutionRequestDto executionRequest = new ExecutionRequestDto();
            executionRequest.setName("TwoProfilesExecution");
            executionRequest.setResource(Resource.CERTIFICATE);
            executionRequest.setType(ExecutionType.SEND_NOTIFICATION);
            executionRequest.setItems(List.of(firstItem, secondItem));
            UUID twoProfilesExecutionUuid = UUID.fromString(actionService.createExecution(executionRequest).getUuid());
            TriggerHistory th = saveTriggerHistory(triggerWithNotificationUuid, certificateUuid, savedEventHistory,
                    true, false);
            triggerInternalService
                    .createTriggerHistoryRecord(th.getUuid(), null, twoProfilesExecutionUuid,
                            "template variable is missing");

            // when
            ObjectEventHistoryDto history = eventService
                    .getEventHistory(Resource.CERTIFICATE, certificateUuid, pagination(10, 1))
                    .getItems()
                    .getFirst();

            // then
            assertThat(history.getRecords()).hasSize(1);
        }

        @Test
        void returnsNoCounts_whenNoNotificationOutcomeWasRecorded() throws Exception {
            // given — a run from before outcomes were recorded
            saveTriggerHistory(triggerWithNotificationUuid, certificateUuid, savedEventHistory, true, true);

            // when
            ObjectEventHistoryDto history = eventService
                    .getEventHistory(Resource.CERTIFICATE, certificateUuid, pagination(10, 1))
                    .getItems()
                    .getFirst();

            // then
            assertThat(history.getNotificationsDelivered()).isNull();
            assertThat(history.getNotificationsTotal()).isNull();
            assertThat(history.getNotifications()).isEmpty();
        }

        @Test
        void returnsDeliveredOfTotalPerTrigger_whenListingEventHistory() throws Exception {
            // given
            TriggerHistory th = saveTriggerHistory(triggerWithNotificationUuid, certificateUuid, savedEventHistory,
                    true, false);
            saveNotificationOutcomes(th, NotificationDeliveryStatus.DELIVERED, NotificationDeliveryStatus.DELIVERED,
                    NotificationDeliveryStatus.FAILED);

            // when
            TriggerHistoryObjectTriggerSummaryDto triggerSummary = eventService
                    .getEventHistory(ResourceEvent.CERTIFICATE_DISCOVERED, Resource.CERTIFICATE, certificateUuid,
                            eventHistoryRequest())
                    .getItems()
                    .getFirst()
                    .getObjectHistories()
                    .getItems()
                    .getFirst()
                    .getTriggers()
                    .getFirst();

            // then
            assertThat(triggerSummary.getNotificationsDelivered()).isEqualTo(2);
            assertThat(triggerSummary.getNotificationsTotal()).isEqualTo(3);
            assertThat(triggerSummary.getNotifications()).hasSize(3);
        }

        // ── Helpers ───────────────────────────────────────────────────────────

        private void saveNotificationOutcomes(TriggerHistory triggerHistory, NotificationDeliveryStatus... statuses) {
            for (NotificationDeliveryStatus status : statuses) {
                triggerInternalService
                        .recordTriggerHistoryNotificationOutcome(triggerHistory.getUuid(), null,
                                notificationProfileUuid, status, null);
            }
        }
    }

    // ── helpers ───────────────────────────────────────────────────────────────

    private UUID createCertificate() {
        CertificateContent content = new CertificateContent();
        content.setContent(UUID.randomUUID().toString());
        content = certificateContentRepository.save(content);

        X509CertificateEntity certificate = aCertificate()
                .withSubjectDn("CN=test")
                .withIssuerDn("CN=issuer")
                .withSerialNumber(UUID.randomUUID().toString())
                .withState(CertificateState.ISSUED)
                .withValidationStatus(CertificateValidationStatus.VALID)
                .withCertificateContent(content)
                .withCertificateContentId(content.getId())
                .build();
        return certificateRepository.save(certificate).getUuid();
    }

    private TriggerHistory saveTriggerHistory(UUID triggerUuid, UUID objectUuid, EventHistory eventHistory,
            boolean conditionsMatched, boolean actionsPerformed) {
        TriggerHistory th = triggerInternalService
                .createTriggerHistory(triggerUuid, null, objectUuid, null, eventHistory, Resource.CERTIFICATE);
        th.setEvent(ResourceEvent.CERTIFICATE_DISCOVERED);
        th.setConditionsMatched(conditionsMatched);
        th.setActionsPerformed(actionsPerformed);
        return triggerHistoryRepository.save(th);
    }

    private static PaginationRequestDto pagination(int itemsPerPage, int pageNumber) {
        PaginationRequestDto p = new PaginationRequestDto();
        p.setItemsPerPage(itemsPerPage);
        p.setPageNumber(pageNumber);
        return p;
    }

    private static EventHistoryRequestDto eventHistoryRequest() {
        EventHistoryRequestDto r = new EventHistoryRequestDto();
        r.getPagination().setItemsPerPage(10);
        r.getPagination().setPageNumber(1);
        r.getObjectsPagination().setItemsPerPage(10);
        r.getObjectsPagination().setPageNumber(1);
        return r;
    }
}
