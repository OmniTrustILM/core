package com.otilm.core.integration.events;

import com.github.tomakehurst.wiremock.WireMockServer;
import com.github.tomakehurst.wiremock.client.WireMock;
import com.otilm.api.model.client.connector.v2.ConnectorVersion;
import com.otilm.api.model.client.notification.NotificationProfileRequestDto;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.notification.RecipientType;
import com.otilm.api.model.core.other.ResourceEvent;
import com.otilm.api.model.core.workflows.ExecutionItemRequestDto;
import com.otilm.api.model.core.workflows.ExecutionRequestDto;
import com.otilm.api.model.core.workflows.ExecutionType;
import com.otilm.api.model.core.workflows.NotificationDeliveryStatus;
import com.otilm.api.model.core.workflows.TriggerType;
import com.otilm.core.dao.entity.Connector;
import com.otilm.core.dao.entity.notifications.NotificationInstanceReference;
import com.otilm.core.dao.entity.workflows.Trigger;
import com.otilm.core.dao.entity.workflows.TriggerHistory;
import com.otilm.core.dao.entity.workflows.TriggerHistoryNotification;
import com.otilm.core.dao.repository.ConnectorRepository;
import com.otilm.core.dao.repository.notifications.NotificationInstanceReferenceRepository;
import com.otilm.core.dao.repository.workflows.TriggerHistoryNotificationRepository;
import com.otilm.core.dao.repository.workflows.TriggerHistoryRepository;
import com.otilm.core.dao.repository.workflows.TriggerRepository;
import com.otilm.core.messaging.jms.listeners.NotificationListener;
import com.otilm.core.messaging.model.NotificationMessage;
import com.otilm.core.service.ActionExternalService;
import com.otilm.core.service.NotificationProfileExternalService;
import com.otilm.core.service.TriggerInternalService;
import com.otilm.core.util.BaseSpringBootTest;
import com.otilm.core.util.LoopbackWireMock;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

import static com.otilm.core.util.builders.ConnectorBuilder.aConnector;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.tuple;

class NotificationDeliveryOutcomeITest extends BaseSpringBootTest {

    @Autowired
    private NotificationListener notificationListener;
    @Autowired
    private NotificationProfileExternalService notificationProfileService;
    @Autowired
    private NotificationInstanceReferenceRepository notificationInstanceReferenceRepository;
    @Autowired
    private ConnectorRepository connectorRepository;
    @Autowired
    private TriggerRepository triggerRepository;
    @Autowired
    private TriggerHistoryRepository triggerHistoryRepository;
    @Autowired
    private TriggerHistoryNotificationRepository triggerHistoryNotificationRepository;
    @Autowired
    private TriggerInternalService triggerService;
    @Autowired
    private ActionExternalService actionService;

    private WireMockServer mockServer;
    private UUID connectorUuid;
    private UUID triggerHistoryUuid;

    @BeforeEach
    void startConnectorAndCreateTriggerHistory() {
        mockServer = new WireMockServer(LoopbackWireMock.options());
        mockServer.start();
        mockServer
                .stubFor(WireMock
                        .get(WireMock.urlPathMatching("/v1/notificationProvider/[^/]+/attributes/mapping"))
                        .willReturn(WireMock.okJson("[]")));
        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v1/notificationProvider/notifications/[^/]+/notify"))
                        .willReturn(WireMock.ok()));

        Connector connector = aConnector()
                .withName("deliveryOutcomeConnector")
                .withUrl(LoopbackWireMock.url(mockServer))
                .withVersion(ConnectorVersion.V1)
                .build();
        connectorUuid = connectorRepository.save(connector).getUuid();

        Trigger trigger = new Trigger();
        trigger.setName("deliveryOutcomeTrigger");
        trigger.setType(TriggerType.EVENT);
        trigger.setResource(Resource.CERTIFICATE);
        trigger.setEvent(ResourceEvent.CERTIFICATE_STATUS_CHANGED);
        trigger.setIgnoreTrigger(false);
        trigger = triggerRepository.save(trigger);

        TriggerHistory triggerHistory = new TriggerHistory();
        triggerHistory.setTriggerUuid(trigger.getUuid());
        triggerHistory.setActionsPerformed(true);
        triggerHistory.setConditionsMatched(true);
        triggerHistory.setTriggeredAt(OffsetDateTime.parse("2024-01-01T00:00:00Z"));
        triggerHistoryUuid = triggerHistoryRepository.save(triggerHistory).getUuid();
    }

    @AfterEach
    void stopConnector() {
        mockServer.stop();
    }

    @Test
    void recordsOutcomePerProfile_whenOneOfThreeProfilesFails() throws Exception {
        // given
        UUID firstWorkingProfileUuid = createWebhookProfile("firstWorking");
        UUID webhookProfileUuid = createWebhookProfile("workingWebhook");
        UUID brokenProfileUuid = createFailingWebhookProfile("brokenTemplate");
        var message = createMessage(List.of(firstWorkingProfileUuid, webhookProfileUuid, brokenProfileUuid));

        // when
        notificationListener.processMessage(message);

        // then
        List<TriggerHistoryNotification> outcomes = triggerHistoryNotificationRepository
                .findByTriggerHistoryUuid(triggerHistoryUuid);
        assertThat(outcomes)
                .extracting(TriggerHistoryNotification::getNotificationProfileUuid,
                        TriggerHistoryNotification::getStatus)
                .containsExactlyInAnyOrder(tuple(firstWorkingProfileUuid, NotificationDeliveryStatus.DELIVERED),
                        tuple(webhookProfileUuid, NotificationDeliveryStatus.DELIVERED),
                        tuple(brokenProfileUuid, NotificationDeliveryStatus.FAILED));
    }

    @Test
    void recordsFailureReason_whenProfileFails() throws Exception {
        // given
        UUID brokenProfileUuid = createFailingWebhookProfile("brokenTemplate");
        var message = createMessage(List.of(brokenProfileUuid));

        // when
        notificationListener.processMessage(message);

        // then
        List<TriggerHistoryNotification> outcomes = triggerHistoryNotificationRepository
                .findByTriggerHistoryUuid(triggerHistoryUuid);
        assertThat(outcomes).singleElement().satisfies(outcome -> {
            assertThat(outcome.getStatus()).isEqualTo(NotificationDeliveryStatus.FAILED);
            assertThat(outcome.getMessage()).contains("brokenTemplate");
        });
    }

    @Test
    void recordsDeliveredWithoutMessage_whenProfileSucceeds() throws Exception {
        // given
        UUID workingProfileUuid = createWebhookProfile("workingWebhook");
        var message = createMessage(List.of(workingProfileUuid));

        // when
        notificationListener.processMessage(message);

        // then
        List<TriggerHistoryNotification> outcomes = triggerHistoryNotificationRepository
                .findByTriggerHistoryUuid(triggerHistoryUuid);
        assertThat(outcomes).singleElement().satisfies(outcome -> {
            assertThat(outcome.getStatus()).isEqualTo(NotificationDeliveryStatus.DELIVERED);
            assertThat(outcome.getMessage()).isNull();
        });
    }

    @Test
    void resolvesPendingOutcome_whenTriggerRunAnnouncedTheNotification() throws Exception {
        // given
        UUID workingProfileUuid = createWebhookProfile("workingWebhook");
        triggerService.createPendingTriggerHistoryNotifications(triggerHistoryUuid, null, List.of(workingProfileUuid));
        var message = createMessage(List.of(workingProfileUuid));

        // when
        notificationListener.processMessage(message);

        // then
        List<TriggerHistoryNotification> outcomes = triggerHistoryNotificationRepository
                .findByTriggerHistoryUuid(triggerHistoryUuid);
        assertThat(outcomes)
                .extracting(TriggerHistoryNotification::getStatus)
                .containsExactly(NotificationDeliveryStatus.DELIVERED);
    }

    @Test
    void recordsFailedOutcomeWithoutProfile_whenProfileDoesNotExist() {
        // given
        UUID missingProfileUuid = UUID.randomUUID();
        var message = createMessage(List.of(missingProfileUuid));

        // when
        notificationListener.processMessage(message);

        // then
        List<TriggerHistoryNotification> outcomes = triggerHistoryNotificationRepository
                .findByTriggerHistoryUuid(triggerHistoryUuid);
        assertThat(outcomes).singleElement().satisfies(outcome -> {
            assertThat(outcome.getStatus()).isEqualTo(NotificationDeliveryStatus.FAILED);
            assertThat(outcome.getNotificationProfileUuid()).isNull();
            assertThat(outcome.getMessage()).contains(missingProfileUuid.toString());
        });
    }

    @Test
    void resolvesPendingOutcomeOfItsExecution_whenExecutionStillExists() throws Exception {
        // given
        UUID profileUuid = createWebhookProfile("workingWebhook");
        UUID executionUuid = createNotificationExecution(profileUuid);
        triggerService
                .createPendingTriggerHistoryNotifications(triggerHistoryUuid, executionUuid, List.of(profileUuid));

        // when
        triggerService
                .recordTriggerHistoryNotificationOutcome(triggerHistoryUuid, executionUuid, profileUuid,
                        NotificationDeliveryStatus.DELIVERED, null);

        // then
        List<TriggerHistoryNotification> outcomes = triggerHistoryNotificationRepository
                .findByTriggerHistoryUuid(triggerHistoryUuid);
        assertThat(outcomes).singleElement().satisfies(outcome -> {
            assertThat(outcome.getStatus()).isEqualTo(NotificationDeliveryStatus.DELIVERED);
            assertThat(outcome.getExecutionUuid()).isEqualTo(executionUuid);
        });
    }

    @Test
    void resolvesPendingOutcome_whenItsProfileWasDeletedSinceDispatch() {
        // given
        // Deleting a notification profile clears the reference of its pending outcome.
        savePendingOutcomeWithoutReferences();
        UUID deletedProfileUuid = UUID.randomUUID();

        // when
        triggerService
                .recordTriggerHistoryNotificationOutcome(triggerHistoryUuid, null, deletedProfileUuid,
                        NotificationDeliveryStatus.FAILED, "profile not found");

        // then
        List<TriggerHistoryNotification> outcomes = triggerHistoryNotificationRepository
                .findByTriggerHistoryUuid(triggerHistoryUuid);
        assertThat(outcomes)
                .extracting(TriggerHistoryNotification::getStatus)
                .containsExactly(NotificationDeliveryStatus.FAILED);
    }

    @Test
    void resolvesPendingOutcome_whenItsExecutionWasDeletedSinceDispatch() {
        // given
        // Deleting an execution clears the reference of its pending outcome.
        savePendingOutcomeWithoutReferences();
        UUID deletedExecutionUuid = UUID.randomUUID();

        // when
        triggerService
                .recordTriggerHistoryNotificationOutcome(triggerHistoryUuid, deletedExecutionUuid, null,
                        NotificationDeliveryStatus.DELIVERED, null);

        // then
        List<TriggerHistoryNotification> outcomes = triggerHistoryNotificationRepository
                .findByTriggerHistoryUuid(triggerHistoryUuid);
        assertThat(outcomes)
                .extracting(TriggerHistoryNotification::getStatus)
                .containsExactly(NotificationDeliveryStatus.DELIVERED);
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private UUID createNotificationExecution(UUID notificationProfileUuid) throws Exception {
        ExecutionItemRequestDto item = new ExecutionItemRequestDto();
        item.setNotificationProfileUuid(notificationProfileUuid.toString());
        ExecutionRequestDto request = new ExecutionRequestDto();
        request.setName("notifyByWebhook");
        request.setResource(Resource.CERTIFICATE);
        request.setType(ExecutionType.SEND_NOTIFICATION);
        request.setItems(List.of(item));
        return UUID.fromString(actionService.createExecution(request).getUuid());
    }

    private void savePendingOutcomeWithoutReferences() {
        TriggerHistoryNotification pending = new TriggerHistoryNotification();
        pending.setTriggerHistoryUuid(triggerHistoryUuid);
        pending.setStatus(NotificationDeliveryStatus.PENDING);
        triggerHistoryNotificationRepository.save(pending);
    }

    private UUID createWebhookProfile(String name) throws Exception {
        return createWebhookProfile(name, UUID.randomUUID());
    }

    private UUID createFailingWebhookProfile(String name) throws Exception {
        UUID providerInstanceUuid = UUID.randomUUID();
        mockServer
                .stubFor(WireMock
                        .post(WireMock
                                .urlPathEqualTo(
                                        "/v1/notificationProvider/notifications/" + providerInstanceUuid + "/notify"))
                        .atPriority(1)
                        .willReturn(WireMock.serverError().withBody("template variable is missing")));
        return createWebhookProfile(name, providerInstanceUuid);
    }

    private UUID createWebhookProfile(String name, UUID providerInstanceUuid) throws Exception {
        var instance = new NotificationInstanceReference();
        instance.setName("instance-" + name);
        instance.setKind("WEBHOOK");
        instance.setConnectorUuid(connectorUuid);
        instance.setNotificationInstanceUuid(providerInstanceUuid);
        notificationInstanceReferenceRepository.save(instance);

        var profileRequest = new NotificationProfileRequestDto();
        profileRequest.setName(name);
        profileRequest.setRecipientType(RecipientType.NONE);
        profileRequest.setInternalNotification(false);
        profileRequest.setNotificationInstanceUuid(instance.getUuid());
        return UUID.fromString(notificationProfileService.createNotificationProfile(profileRequest).getUuid());
    }

    private NotificationMessage createMessage(List<UUID> notificationProfileUuids) {
        return new NotificationMessage(ResourceEvent.CERTIFICATE_STATUS_CHANGED, Resource.CERTIFICATE,
                UUID.randomUUID(), notificationProfileUuids, List.of(), null, triggerHistoryUuid, null, null);
    }
}
