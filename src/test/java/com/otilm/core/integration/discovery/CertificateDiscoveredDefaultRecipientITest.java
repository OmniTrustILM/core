package com.otilm.core.integration.discovery;

import com.otilm.api.exception.AlreadyExistException;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.model.client.notification.NotificationProfileRequestDto;
import com.otilm.api.model.common.events.data.CertificateDiscoveredEventData;
import com.otilm.api.model.connector.discovery.v2.DiscoveredCertificateDto;
import com.otilm.api.model.connector.discovery.v2.DiscoveredItemDto;
import com.otilm.api.model.connector.discovery.v2.DiscoveryResultsResponseDto;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.discovery.DiscoveryStatus;
import com.otilm.api.model.core.notification.RecipientType;
import com.otilm.api.model.core.other.ResourceEvent;
import com.otilm.api.model.core.workflows.ActionRequestDto;
import com.otilm.api.model.core.workflows.ExecutionItemRequestDto;
import com.otilm.api.model.core.workflows.ExecutionRequestDto;
import com.otilm.api.model.core.workflows.ExecutionType;
import com.otilm.api.model.core.workflows.TriggerRequestDto;
import com.otilm.api.model.core.workflows.TriggerType;
import com.otilm.core.dao.entity.Discovery;
import com.otilm.core.dao.entity.DiscoveryCertificate;
import com.otilm.core.dao.repository.DiscoveryCertificateRepository;
import com.otilm.core.dao.repository.DiscoveryRepository;
import com.otilm.core.events.handlers.CertificateDiscoveredEventHandler;
import com.otilm.core.messaging.model.NotificationMessage;
import com.otilm.core.service.ActionExternalService;
import com.otilm.core.service.NotificationProfileExternalService;
import com.otilm.core.service.TriggerExternalService;
import com.otilm.core.service.handler.discovery.DiscoveryEventIngestor;
import com.otilm.core.util.BaseSpringBootTest;
import com.otilm.core.util.PkiFixtures;
import com.otilm.core.util.mockbeans.ProducerMocks;
import com.otilm.core.util.seeders.DiscoveryRunSeeder;
import java.util.Base64;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.filter.annotation.TypeExcludeFilters;
import org.springframework.context.annotation.Import;
import org.springframework.data.domain.Pageable;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.InstanceOfAssertFactories.type;

/**
 * A v2 run imports its certificates in batches that carry no user of their own, yet a notification profile's Default
 * recipient for Certificate Discovered is the user who started the run.
 */
@Import(ProducerMocks.class)
@TypeExcludeFilters(ProducerMocks.MockedProducersTypeExcludeFilter.class)
class CertificateDiscoveredDefaultRecipientITest extends BaseSpringBootTest {

    @Autowired
    private DiscoveryRunSeeder runSeeder;
    @Autowired
    private DiscoveryRepository discoveryRepository;
    @Autowired
    private DiscoveryEventIngestor ingestor;
    @Autowired
    private DiscoveryCertificateRepository discoveryCertificateRepository;
    @Autowired
    private CertificateDiscoveredEventHandler importer;
    @Autowired
    private NotificationProfileExternalService notificationProfileService;
    @Autowired
    private ActionExternalService actionService;
    @Autowired
    private TriggerExternalService triggerService;
    @Autowired
    private ProducerMocks.RecordedNotificationMessages recordedMessages;

    @Test
    void namesTheRunStarterAsDiscoveryUser_whenAV2BatchNotifiesADefaultProfile() throws Exception {
        // given
        var userWhoStartedTheRun = UUID.randomUUID();
        Discovery run = seedV2RunStartedBy(userWhoStartedTheRun);
        UUID profileUuid = bindDefaultProfileTrigger();
        List<DiscoveryCertificate> staged = stageOneCertificate(run);

        // when
        importer.processBatch(run, staged);

        // then
        assertThat(recordedMessages.messages())
                .filteredOn(message -> message.getNotificationProfileUuids() != null
                        && message.getNotificationProfileUuids().contains(profileUuid))
                .singleElement()
                .extracting(NotificationMessage::getData)
                .asInstanceOf(type(CertificateDiscoveredEventData.class))
                .extracting(CertificateDiscoveredEventData::getDiscoveryUserUuid)
                .isEqualTo(userWhoStartedTheRun);
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private Discovery seedV2RunStartedBy(UUID userUuid) {
        Discovery run = runSeeder.seedV2Run(DiscoveryStatus.IN_PROGRESS);
        run.setStartedByUserUuid(userUuid);
        return discoveryRepository.saveAndFlush(run);
    }

    private List<DiscoveryCertificate> stageOneCertificate(Discovery run) throws Exception {
        PkiFixtures.Ca ca = PkiFixtures.rootCa("discovery-test-ca");
        var payload = new DiscoveredCertificateDto();
        payload.setCertificateData(Base64.getEncoder().encodeToString(PkiFixtures.clientCertificate(ca).getEncoded()));
        var item = new DiscoveredItemDto();
        item.setSequence(1L);
        item.setUniqueRef("discovered-certificate");
        item.setPayload(payload);
        var page = new DiscoveryResultsResponseDto();
        page.setItems(List.of(item));
        page.setHighestSequence(1L);
        page.setMore(false);
        ingestor.applyDrainPage(run.getUuid(), page, 0L, run.getDeliveryMode());
        return discoveryCertificateRepository
                .findByDiscoveryUuidAndNewlyDiscovered(run.getUuid(), true, Pageable.unpaged());
    }

    /** A platform trigger on Certificate Discovered whose Send Notification action uses a Default profile. */
    private UUID bindDefaultProfileTrigger() throws AlreadyExistException, NotFoundException {
        var profileRequest = new NotificationProfileRequestDto();
        profileRequest.setName("tst-default-profile");
        profileRequest.setRecipientType(RecipientType.DEFAULT);
        profileRequest.setRepetitions(1);
        var profileUuid = UUID
                .fromString(notificationProfileService.createNotificationProfile(profileRequest).getUuid());

        var executionItemRequest = new ExecutionItemRequestDto();
        executionItemRequest.setNotificationProfileUuid(profileUuid.toString());
        var executionRequest = new ExecutionRequestDto();
        executionRequest.setName("tst-execution");
        executionRequest.setResource(Resource.CERTIFICATE);
        executionRequest.setType(ExecutionType.SEND_NOTIFICATION);
        executionRequest.setItems(List.of(executionItemRequest));
        String executionUuid = actionService.createExecution(executionRequest).getUuid();

        var actionRequest = new ActionRequestDto();
        actionRequest.setName("tst-action");
        actionRequest.setResource(Resource.CERTIFICATE);
        actionRequest.setExecutionsUuids(List.of(executionUuid));
        String actionUuid = actionService.createAction(actionRequest).getUuid();

        var triggerRequest = new TriggerRequestDto();
        triggerRequest.setName("tst-trigger");
        triggerRequest.setResource(Resource.CERTIFICATE);
        triggerRequest.setType(TriggerType.EVENT);
        triggerRequest.setEvent(ResourceEvent.CERTIFICATE_DISCOVERED);
        triggerRequest.setActionsUuids(List.of(actionUuid));
        var triggerUuid = UUID.fromString(triggerService.createTrigger(triggerRequest).getUuid());

        triggerService
                .createTriggerAssociations(ResourceEvent.CERTIFICATE_DISCOVERED, null, null, List.of(triggerUuid),
                        false);
        return profileUuid;
    }
}
