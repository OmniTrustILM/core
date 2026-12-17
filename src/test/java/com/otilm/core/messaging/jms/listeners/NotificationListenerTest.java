package com.otilm.core.messaging.jms.listeners;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.json.JsonMapper;
import com.otilm.api.exception.ConnectorException;
import com.otilm.api.interfaces.client.v1.NotificationInstanceSyncApiClient;
import com.otilm.api.model.common.NameAndUuidDto;
import com.otilm.api.model.common.events.data.CbomSyncedEventData;
import com.otilm.api.model.common.events.data.CertificateEventData;
import com.otilm.api.model.common.events.data.CertificateNotCompliantEventData;
import com.otilm.api.model.common.events.data.CertificateRegisteredEventData;
import com.otilm.api.model.common.events.data.CertificateRenewalDueEventData;
import com.otilm.api.model.common.events.data.CommentEventData;
import com.otilm.api.model.common.events.data.CryptoAssetPqcNotReadyEventData;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.notification.RecipientType;
import com.otilm.api.model.core.other.ResourceEvent;
import com.otilm.api.model.core.workflows.NotificationDeliveryStatus;
import com.otilm.core.attribute.engine.AttributeEngine;
import com.otilm.core.client.ConnectorApiFactory;
import com.otilm.core.dao.entity.Comment;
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
import com.otilm.core.service.NotificationInternalService;
import com.otilm.core.service.ResourceObjectAssociationService;
import com.otilm.core.service.TriggerInternalService;
import com.otilm.core.service.notifications.NotificationObjectDataService;
import com.otilm.core.service.notifications.NotificationSubjectResolver.SubjectRef;
import com.otilm.core.service.v2.ConnectorInternalService;
import com.otilm.core.service.writer.PendingNotificationWriter;
import java.time.Duration;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.tuple;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.verifyNoMoreInteractions;
import static org.mockito.Mockito.when;

class NotificationListenerTest {

    private static final ZonedDateTime RENEWAL_WINDOW_START = ZonedDateTime
            .of(2026, 12, 1, 10, 0, 0, 0, ZoneOffset.UTC);
    private static final ZonedDateTime RENEWAL_WINDOW_END = ZonedDateTime.of(2026, 12, 8, 10, 0, 0, 0, ZoneOffset.UTC);

    private final NotificationInternalService notificationService = mock(NotificationInternalService.class);

    private final ResourceObjectAssociationService associationService = mock(ResourceObjectAssociationService.class);

    private NotificationListener listener() {
        ObjectMapper realMapper = JsonMapper.builder().findAndAddModules().build();
        return new NotificationListener(realMapper, mock(AttributeEngine.class), notificationService,
                mock(TriggerInternalService.class), mock(ConnectorApiFactory.class),
                mock(ConnectorInternalService.class), mock(PendingNotificationRepository.class),
                mock(NotificationProfileVersionRepository.class), mock(NotificationInstanceReferenceRepository.class),
                mock(GroupRepository.class), mock(UserManagementApiClient.class), mock(RoleManagementApiClient.class),
                associationService,
                // The real handler, invoked directly rather than through its proxy, runs the work without a
                // transaction -- which is what this unencumbered unit context wants.
                new TransactionHandler(), mock(PendingNotificationWriter.class),
                mock(NotificationObjectDataService.class), mock(CommentRepository.class),
                mock(AuthorizationEnforcer.class));
    }

    @Test
    void notReadyAssetNotificationIncludesTheCapturedReason() {
        UUID assetUuid = UUID.randomUUID();
        UUID recipientUuid = UUID.randomUUID();
        CryptoAssetPqcNotReadyEventData data = new CryptoAssetPqcNotReadyEventData();
        data.setCryptoAssetUuid(assetUuid);
        data.setName("RSA-2048");
        data.setPqcReason("RSA is vulnerable to quantum attacks");
        NotificationMessage message = new NotificationMessage(ResourceEvent.CRYPTO_ASSET_PQC_NOT_READY,
                Resource.CRYPTO_ASSET, assetUuid, null,
                List.of(new NotificationRecipient(RecipientType.USER, recipientUuid)), data);

        listener().processMessage(message);

        ArgumentCaptor<String> text = ArgumentCaptor.forClass(String.class);
        verify(notificationService)
                .createNotificationForUser(text.capture(), isNull(), eq(recipientUuid.toString()),
                        eq(Resource.CRYPTO_ASSET), eq(assetUuid.toString()), isNull());
        assertTrue(text.getValue().contains("RSA-2048"));
        assertTrue(text.getValue().contains("is not post-quantum ready"));
        assertTrue(text.getValue().contains("RSA is vulnerable to quantum attacks"));
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {" "})
    void notReadyAssetNotificationFallsBackWhenNameAndReasonAreAbsent(String absent) {
        UUID assetUuid = UUID.randomUUID();
        UUID recipientUuid = UUID.randomUUID();
        CryptoAssetPqcNotReadyEventData data = new CryptoAssetPqcNotReadyEventData();
        data.setCryptoAssetUuid(assetUuid);
        data.setName(absent);
        data.setPqcReason(absent);
        NotificationMessage message = new NotificationMessage(ResourceEvent.CRYPTO_ASSET_PQC_NOT_READY,
                Resource.CRYPTO_ASSET, assetUuid, null,
                List.of(new NotificationRecipient(RecipientType.USER, recipientUuid)), data);

        listener().processMessage(message);

        ArgumentCaptor<String> text = ArgumentCaptor.forClass(String.class);
        verify(notificationService)
                .createNotificationForUser(text.capture(), isNull(), eq(recipientUuid.toString()),
                        eq(Resource.CRYPTO_ASSET), eq(assetUuid.toString()), isNull());
        assertTrue(text.getValue().contains(assetUuid.toString()));
        assertTrue(text.getValue().contains("No PQC reason is available"));
        assertFalse(text.getValue().contains("null"));
    }

    @Test
    void cbomSyncedNotificationNamesTheSerialNumberAndVersion() {
        UUID cbomUuid = UUID.randomUUID();
        UUID recipientUuid = UUID.randomUUID();
        CbomSyncedEventData data = new CbomSyncedEventData();
        data.setCbomUuid(cbomUuid);
        data.setSerialNumber("urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79");
        data.setVersion(2);
        NotificationMessage message = new NotificationMessage(ResourceEvent.CBOM_SYNCED, Resource.CBOM, cbomUuid, null,
                List.of(new NotificationRecipient(RecipientType.USER, recipientUuid)), data);

        listener().processMessage(message);

        ArgumentCaptor<String> text = ArgumentCaptor.forClass(String.class);
        verify(notificationService)
                .createNotificationForUser(text.capture(), isNull(), eq(recipientUuid.toString()), eq(Resource.CBOM),
                        eq(cbomUuid.toString()), isNull());
        assertEquals(
                "CBOM 'urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79' version 2 has finished cryptographic asset sync",
                text.getValue());
    }

    @Test
    void certificateRegisteredInternalNotificationDescribesTheCertWithoutTheCredential() {
        UUID certUuid = UUID.randomUUID();
        UUID ownerUuid = UUID.randomUUID();
        CertificateRegisteredEventData data = new CertificateRegisteredEventData();
        data.setSubjectDn("CN=device-7");
        data.setCompletionDeadline(ZonedDateTime.parse("2026-08-01T00:00:00Z"));
        data.setCredential("s3cret-challenge-value");

        // Default internal path: profileUuids == null, an owner USER recipient.
        NotificationMessage message = new NotificationMessage(ResourceEvent.CERTIFICATE_REGISTERED,
                Resource.CERTIFICATE, certUuid, null, List.of(new NotificationRecipient(RecipientType.USER, ownerUuid)),
                data);

        listener().processMessage(message);

        ArgumentCaptor<String> text = ArgumentCaptor.forClass(String.class);
        ArgumentCaptor<String> detail = ArgumentCaptor.forClass(String.class);
        verify(notificationService)
                .createNotificationForUser(text.capture(), detail.capture(), eq(ownerUuid.toString()),
                        eq(Resource.CERTIFICATE), eq(certUuid.toString()), isNull());

        assertTrue(text.getValue().contains("CN=device-7"), "the internal notification names the certificate");
        assertFalse((text.getValue() + detail.getValue()).contains("s3cret-challenge-value"),
                "the credential must never be written into the persisted internal notification");
    }

    @Test
    void deliversWithoutReportingAFailure_whenTheSuppressionWriteFailsAfterTheConnectorAccepted() throws Exception {
        // given
        // The connector accepted the notification; the suppression-state write then fails. The
        // failure must be logged and swallowed: reporting it as a delivery failure (trigger
        // history) would misstate a delivery that already happened, and letting it escape would
        // trigger a redelivery and a duplicate send.
        UUID profileUuid = UUID.randomUUID();
        UUID instanceRefUuid = UUID.randomUUID();

        NotificationProfileVersion version = new NotificationProfileVersion();
        version.setNotificationProfileUuid(profileUuid);
        version.setVersion(1);
        version.setRecipientType(RecipientType.NONE);
        version.setInternalNotification(false);
        version.setRepetitions(5);
        version.setNotificationInstanceRefUuid(instanceRefUuid);

        NotificationInstanceReference instanceRef = new NotificationInstanceReference();
        instanceRef.setKind("WEBHOOK");
        instanceRef.setConnectorUuid(UUID.randomUUID());
        instanceRef.setNotificationInstanceUuid(UUID.randomUUID());
        instanceRef.setMappedAttributes(List.of());

        NotificationProfileVersionRepository versionRepository = mock(NotificationProfileVersionRepository.class);
        when(versionRepository.findTopByNotificationProfileUuidOrderByVersionDesc(profileUuid))
                .thenReturn(Optional.of(version));
        NotificationInstanceReferenceRepository instanceRefRepository = mock(
                NotificationInstanceReferenceRepository.class);
        when(instanceRefRepository.findWithMappedAttributesByUuid(instanceRefUuid))
                .thenReturn(Optional.of(instanceRef));

        ConnectorInternalService connectorService = mock(ConnectorInternalService.class);
        NotificationInstanceSyncApiClient apiClient = mock(NotificationInstanceSyncApiClient.class);
        when(apiClient.listMappingAttributes(any(), any())).thenReturn(List.of());
        ConnectorApiFactory connectorApiFactory = mock(ConnectorApiFactory.class);
        when(connectorApiFactory.getNotificationInstanceApiClient(any())).thenReturn(apiClient);

        PendingNotificationWriter failingWriter = mock(PendingNotificationWriter.class);
        doThrow(new RuntimeException("suppression store unavailable"))
                .when(failingWriter)
                .recordSent(any(), any(), any(), any(), anyInt(), any(), any());
        TriggerInternalService triggerService = mock(TriggerInternalService.class);

        NotificationListener listener = new NotificationListener(JsonMapper.builder().findAndAddModules().build(),
                mock(AttributeEngine.class), notificationService, triggerService, connectorApiFactory, connectorService,
                mock(PendingNotificationRepository.class), versionRepository, instanceRefRepository,
                mock(GroupRepository.class), mock(UserManagementApiClient.class), mock(RoleManagementApiClient.class),
                mock(ResourceObjectAssociationService.class), new TransactionHandler(), failingWriter,
                mock(NotificationObjectDataService.class), mock(CommentRepository.class),
                mock(AuthorizationEnforcer.class));

        NotificationMessage message = new NotificationMessage(ResourceEvent.CERTIFICATE_EXPIRING, Resource.CERTIFICATE,
                UUID.randomUUID(), List.of(profileUuid), List.of(), null, UUID.randomUUID(), null, null);

        // when
        listener.processMessage(message);

        // then
        verify(apiClient).sendNotification(any(), any(), any());
        verify(failingWriter)
                .recordSent(eq(profileUuid), eq(Resource.CERTIFICATE), any(), eq(ResourceEvent.CERTIFICATE_EXPIRING),
                        eq(1), any(), any());
        // The failed suppression write is not a delivery failure: trigger history records the delivery and no failure.
        verify(triggerService)
                .recordTriggerHistoryNotificationOutcome(message.getTriggerHistoryUuid(), null, profileUuid,
                        NotificationDeliveryStatus.DELIVERED, null);
        verifyNoMoreInteractions(triggerService);
    }

    @Test
    void defaultRecipientsForCommentEventsResolveToTheHostOwnerAndGroups() {
        UUID hostUuid = UUID.randomUUID();
        UUID ownerUuid = UUID.randomUUID();
        UUID groupUuid = UUID.randomUUID();
        when(associationService.getOwner(Resource.RA_PROFILE, hostUuid))
                .thenReturn(new NameAndUuidDto(ownerUuid.toString(), "tst-owner"));
        when(associationService.getGroupUuids(Resource.RA_PROFILE, hostUuid)).thenReturn(List.of(groupUuid));

        List<NotificationRecipient> recipients = listener()
                .getDefaultRecipients(ResourceEvent.COMMENT_CREATED, null, Resource.RA_PROFILE, hostUuid);

        assertEquals(2, recipients.size());
        assertEquals(RecipientType.USER, recipients.get(0).getRecipientType());
        assertEquals(ownerUuid, recipients.get(0).getRecipientUuid());
        assertEquals(RecipientType.GROUP, recipients.get(1).getRecipientType());
        assertEquals(groupUuid, recipients.get(1).getRecipientUuid());
    }

    @Test
    void commentNotificationsPointAtTheHostWhileEveryOtherEventKeepsItsOwnRecord() {
        UUID approvalUuid = UUID.randomUUID();
        UUID hostUuid = UUID.randomUUID();
        SubjectRef approvalTarget = new SubjectRef(Resource.CERTIFICATE, UUID.randomUUID());
        SubjectRef commentHost = new SubjectRef(Resource.RA_PROFILE, hostUuid);

        // An approval notification has to open the approval, not the object awaiting it
        assertEquals(new SubjectRef(Resource.APPROVAL, approvalUuid),
                NotificationListener
                        .internalNotificationTarget(ResourceEvent.APPROVAL_REQUESTED, Resource.APPROVAL, approvalUuid,
                                approvalTarget));
        // A comment has no page of its own, so its notification opens the host thread
        assertEquals(commentHost,
                NotificationListener
                        .internalNotificationTarget(ResourceEvent.COMMENT_CREATED, Resource.COMMENT, UUID.randomUUID(),
                                commentHost));
        assertEquals(commentHost,
                NotificationListener
                        .internalNotificationTarget(ResourceEvent.COMMENT_RESOLVED, Resource.COMMENT, UUID.randomUUID(),
                                commentHost));
    }

    @Test
    void commentNotificationsNameTheCommentTheyAreAbout() {
        UUID hostUuid = UUID.randomUUID();
        UUID commentUuid = UUID.randomUUID();
        UUID recipient = UUID.randomUUID();
        CommentEventData data = new CommentEventData();
        data.setCommentUuid(commentUuid);
        data.setResource(Resource.RA_PROFILE);
        data.setObjectUuid(hostUuid);
        data.setObjectName("tst-ra-profile");
        data.setAuthorUsername("tst-author");

        listener()
                .processMessage(new NotificationMessage(ResourceEvent.COMMENT_CREATED, Resource.RA_PROFILE, hostUuid,
                        null, List.of(new NotificationRecipient(RecipientType.USER, recipient)), data));

        verify(notificationService)
                .createNotificationForUser(any(), eq(null), eq(recipient.toString()), eq(Resource.RA_PROFILE),
                        eq(hostUuid.toString()),
                        eq(new NotificationSubject(Resource.COMMENT, commentUuid.toString(), null)));
    }

    @Test
    void explicitRecipientsYieldsNoneWhenUuidListMissing() {
        // A profile configured with an explicit recipient type but no UUIDs must not dereference the null list.
        assertTrue(NotificationListener.explicitRecipients(RecipientType.GROUP, null).isEmpty(),
                "a null recipient UUID list yields no recipients instead of throwing");
        assertTrue(NotificationListener.explicitRecipients(RecipientType.USER, List.of()).isEmpty(),
                "an empty recipient UUID list yields no recipients");
    }

    @Test
    void explicitRecipientsMapsEachConfiguredUuid() {
        UUID first = UUID.randomUUID();
        UUID second = UUID.randomUUID();

        List<NotificationRecipient> mapped = NotificationListener
                .explicitRecipients(RecipientType.ROLE, List.of(first, second));

        assertEquals(2, mapped.size());
        assertEquals(RecipientType.ROLE, mapped.get(0).getRecipientType());
        assertEquals(first, mapped.get(0).getRecipientUuid());
        assertEquals(second, mapped.get(1).getRecipientUuid());
    }

    private CommentEventData commentEventData(UUID parentUuid, String body) {
        CommentEventData data = new CommentEventData();
        data.setCommentUuid(UUID.randomUUID());
        data.setParentUuid(parentUuid);
        data.setResource(Resource.RA_PROFILE);
        data.setObjectUuid(UUID.randomUUID());
        data.setObjectName("web-frontends");
        data.setAuthorUuid(UUID.randomUUID());
        data.setAuthorUsername("requester");
        data.setCreatedAt(OffsetDateTime.now());
        data.setBody(body);
        return data;
    }

    private String[] renderedCommentNotification(ResourceEvent event, CommentEventData data) {
        UUID recipientUuid = UUID.randomUUID();
        NotificationMessage message = new NotificationMessage(event, data.getResource(), data.getObjectUuid(), null,
                List.of(new NotificationRecipient(RecipientType.USER, recipientUuid)), data);

        listener().processMessage(message);

        ArgumentCaptor<String> text = ArgumentCaptor.forClass(String.class);
        ArgumentCaptor<String> detail = ArgumentCaptor.forClass(String.class);
        verify(notificationService)
                .createNotificationForUser(text.capture(), detail.capture(), eq(recipientUuid.toString()),
                        eq(data.getResource()), eq(data.getObjectUuid().toString()),
                        eq(new NotificationSubject(Resource.COMMENT, data.getCommentUuid().toString(),
                                data.getParentUuid() == null ? null : data.getParentUuid().toString())));
        return new String[]{text.getValue(), detail.getValue()};
    }

    @Test
    void rootCommentRendersTheAuthorActingOnTheHostObject() {
        String[] rendered = renderedCommentNotification(ResourceEvent.COMMENT_CREATED,
                commentEventData(null, "please **enable** ACME"));

        assertEquals("requester commented on RA Profile 'web-frontends'", rendered[0]);
        assertNull(rendered[1], "the persisted notification carries no comment body");
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = "  ")
    void unnamedHostObjectRendersAsItsUuid(String objectName) {
        CommentEventData data = commentEventData(null, "no name to show");
        data.setObjectName(objectName);

        assertEquals("requester commented on RA Profile '%s'".formatted(data.getObjectUuid()),
                renderedCommentNotification(ResourceEvent.COMMENT_CREATED, data)[0]);
    }

    @Test
    void replyRendersAsAThreadReply() {
        String[] rendered = renderedCommentNotification(ResourceEvent.COMMENT_CREATED,
                commentEventData(UUID.randomUUID(), "on it"));

        assertEquals("requester replied to a comment thread on RA Profile 'web-frontends'", rendered[0]);
    }

    @Test
    void resolutionRendersTheActingUserAndDirection() {
        CommentEventData resolved = commentEventData(null, "done");
        resolved.setResolved(true);
        resolved.setResolvedByUuid(UUID.randomUUID());
        resolved.setResolvedByUsername("operator");

        assertEquals("operator resolved a comment thread on RA Profile 'web-frontends'",
                renderedCommentNotification(ResourceEvent.COMMENT_RESOLVED, resolved)[0]);
    }

    @Test
    void reopeningRendersTheActingUserAndDirection() {
        CommentEventData reopened = commentEventData(null, "not done after all");
        reopened.setResolved(false);
        reopened.setResolvedByUuid(UUID.randomUUID());
        reopened.setResolvedByUsername("operator");

        assertEquals("operator reopened a comment thread on RA Profile 'web-frontends'",
                renderedCommentNotification(ResourceEvent.COMMENT_RESOLVED, reopened)[0]);
    }

    @Test
    void rendersTheRenewalWindowAndTheExplanation_whenTheRenewalDueEventHasAnExplanationUrl() {
        // given
        var explanationUrl = "https://ca.example.com/why";
        CertificateRenewalDueEventData data = createRenewalDueEventData(explanationUrl);

        // when
        String text = renderRenewalDueNotification(data);

        // then
        assertThat(text)
                .isEqualTo("Certificate identified as 'holder' should be renewed between %s and %s. See %s."
                        .formatted(RENEWAL_WINDOW_START, RENEWAL_WINDOW_END, explanationUrl));
    }

    @Test
    void rendersTheRenewalWindowOnly_whenTheRenewalDueEventHasNoExplanationUrl() {
        // given
        CertificateRenewalDueEventData data = createRenewalDueEventData(null);

        // when
        String text = renderRenewalDueNotification(data);

        // then
        assertThat(text)
                .isEqualTo("Certificate identified as 'holder' should be renewed between %s and %s"
                        .formatted(RENEWAL_WINDOW_START, RENEWAL_WINDOW_END));
    }

    // ── NotCompliantReminders ────────────────────────────────────────────────

    @Nested
    @ExtendWith(MockitoExtension.class)
    class NotCompliantReminders {

        @Mock
        private NotificationProfileVersionRepository versionRepository;
        @Mock
        private NotificationInstanceReferenceRepository instanceRefRepository;
        @Mock
        private PendingNotificationRepository pendingRepository;
        @Mock
        private NotificationInstanceSyncApiClient apiClient;
        @Mock
        private ConnectorApiFactory connectorApiFactory;
        @Mock
        private PendingNotificationWriter writer;
        @Mock
        private AttributeEngine attributeEngine;
        @Mock
        private TriggerInternalService triggerService;
        @Mock
        private ConnectorInternalService connectorService;
        @Mock
        private GroupRepository groupRepository;
        @Mock
        private UserManagementApiClient userClient;
        @Mock
        private RoleManagementApiClient roleClient;
        @Mock
        private ResourceObjectAssociationService objectAssociationService;
        @Mock
        private NotificationObjectDataService objectDataService;

        private NotificationListener listener;

        @BeforeEach
        void createListener() {
            listener = new NotificationListener(JsonMapper.builder().findAndAddModules().build(), attributeEngine,
                    notificationService, triggerService, connectorApiFactory, connectorService, pendingRepository,
                    versionRepository, instanceRefRepository, groupRepository, userClient, roleClient,
                    objectAssociationService, new TransactionHandler(), writer, objectDataService,
                    mock(CommentRepository.class), mock(AuthorizationEnforcer.class));
        }

        @Test
        void sendsAndRecordsNotification_whenProfileSetsNoReminders() throws Exception {
            // given
            NotificationProfileVersion version = createVersion(null, null);
            stubFirstSend(version);
            NotificationMessage message = createMessage(ResourceEvent.CERTIFICATE_NOT_COMPLIANT, version);

            // when
            listener.processMessage(message);

            // then
            verify(apiClient).sendNotification(any(), any(), any());
            verify(writer)
                    .recordSent(eq(version.getNotificationProfileUuid()), eq(Resource.CERTIFICATE), any(),
                            eq(ResourceEvent.CERTIFICATE_NOT_COMPLIANT), eq(1), any(), any());
        }

        @Test
        void suppressesNotification_whenProfileSetsNoRemindersAndAlreadyNotified() {
            // given
            NotificationProfileVersion version = createVersion(null, null);
            stubExistingRow(version, createPendingNotification(version, 1, OffsetDateTime.now().minusDays(30)));
            NotificationMessage message = createMessage(ResourceEvent.CERTIFICATE_NOT_COMPLIANT, version);

            // when
            listener.processMessage(message);

            // then
            verifyNoInteractions(instanceRefRepository, apiClient, writer);
        }

        @Test
        void recordsSuppressedOutcome_whenProfileSetsNoRemindersAndAlreadyNotified() {
            // given
            NotificationProfileVersion version = createVersion(null, null);
            stubExistingRow(version, createPendingNotification(version, 1, OffsetDateTime.now().minusDays(30)));
            NotificationMessage message = createMessage(ResourceEvent.CERTIFICATE_NOT_COMPLIANT, version);

            // when
            listener.processMessage(message);

            // then
            verify(triggerService)
                    .recordTriggerHistoryNotificationOutcome(message.getTriggerHistoryUuid(), null,
                            version.getNotificationProfileUuid(), NotificationDeliveryStatus.SUPPRESSED, null);
        }

        @Test
        void recordsDeliveredOutcome_whenInternalNotificationFailsAfterTheConnectorAccepted() throws Exception {
            // given
            // The message carries no event data, which the internal notification cannot be built from.
            NotificationProfileVersion version = createVersion(null, null);
            version.setInternalNotification(true);
            stubFirstSend(version);
            NotificationMessage message = createMessage(ResourceEvent.CERTIFICATE_NOT_COMPLIANT, version);

            // when
            listener.processMessage(message);

            // then
            verify(triggerService)
                    .recordTriggerHistoryNotificationOutcome(eq(message.getTriggerHistoryUuid()), isNull(),
                            eq(version.getNotificationProfileUuid()), eq(NotificationDeliveryStatus.DELIVERED),
                            contains("Error in internal notification"));
        }

        @Test
        void recordsFailedOutcomeWithReason_whenInternalOnlyProfileHasNoOwnerToNotify() {
            // given
            NotificationProfileVersion version = createVersion(null, null);
            version.setRecipientType(RecipientType.OWNER);
            version.setInternalNotification(true);
            version.setNotificationInstanceRefUuid(null);
            when(versionRepository
                    .findTopByNotificationProfileUuidOrderByVersionDesc(version.getNotificationProfileUuid()))
                    .thenReturn(Optional.of(version));
            var data = new CertificateNotCompliantEventData();
            data.setSubjectDn("CN=ownerless");
            NotificationMessage message = new NotificationMessage(ResourceEvent.CERTIFICATE_NOT_COMPLIANT,
                    Resource.CERTIFICATE, UUID.randomUUID(), List.of(version.getNotificationProfileUuid()), List.of(),
                    data, UUID.randomUUID(), null, null);

            // when
            listener.processMessage(message);

            // then
            verify(triggerService)
                    .recordTriggerHistoryNotificationOutcome(eq(message.getTriggerHistoryUuid()), isNull(),
                            eq(version.getNotificationProfileUuid()), eq(NotificationDeliveryStatus.FAILED),
                            contains("has no recipient to notify"));
        }

        @Test
        void notifiesNextProfile_whenOutcomeOfThePreviousOneCannotBeRecorded() throws Exception {
            // given
            NotificationProfileVersion first = createVersion(null, null);
            NotificationProfileVersion second = createVersion(null, null);
            stubFirstSend(first);
            stubFirstSend(second);
            NotificationMessage message = new NotificationMessage(ResourceEvent.CERTIFICATE_NOT_COMPLIANT,
                    Resource.CERTIFICATE, UUID.randomUUID(),
                    List.of(first.getNotificationProfileUuid(), second.getNotificationProfileUuid()), List.of(), null,
                    UUID.randomUUID(), null, null);
            doThrow(new IllegalStateException("trigger history is gone"))
                    .when(triggerService)
                    .recordTriggerHistoryNotificationOutcome(any(), any(), eq(first.getNotificationProfileUuid()),
                            any(), any());

            // when
            listener.processMessage(message);

            // then
            verify(apiClient, times(2)).sendNotification(any(), any(), any());
            verify(triggerService)
                    .recordTriggerHistoryNotificationOutcome(message.getTriggerHistoryUuid(), null,
                            second.getNotificationProfileUuid(), NotificationDeliveryStatus.DELIVERED, null);
        }

        @Test
        void sendsReminder_whenRepetitionsRemain() throws Exception {
            // given
            NotificationProfileVersion version = createVersion(null, 2);
            stubExistingRow(version, createPendingNotification(version, 1, OffsetDateTime.now().minusDays(30)));
            stubSendingConnector(version);
            NotificationMessage message = createMessage(ResourceEvent.CERTIFICATE_NOT_COMPLIANT, version);

            // when
            listener.processMessage(message);

            // then
            verify(apiClient).sendNotification(any(), any(), any());
        }

        @Test
        void suppressesReminder_whenRepetitionsAreExhausted() {
            // given
            NotificationProfileVersion version = createVersion(null, 2);
            stubExistingRow(version, createPendingNotification(version, 2, OffsetDateTime.now().minusDays(30)));
            NotificationMessage message = createMessage(ResourceEvent.CERTIFICATE_NOT_COMPLIANT, version);

            // when
            listener.processMessage(message);

            // then
            verifyNoInteractions(instanceRefRepository, apiClient, writer);
        }

        @Test
        void suppressesReminder_whenFrequencyHasNotElapsed() {
            // given
            NotificationProfileVersion version = createVersion(Duration.ofDays(1), null);
            stubExistingRow(version, createPendingNotification(version, 1, OffsetDateTime.now()));
            NotificationMessage message = createMessage(ResourceEvent.CERTIFICATE_NOT_COMPLIANT, version);

            // when
            listener.processMessage(message);

            // then
            verifyNoInteractions(instanceRefRepository, apiClient, writer);
        }

        @Test
        void sendsReminder_whenFrequencyHasElapsed() throws Exception {
            // given
            NotificationProfileVersion version = createVersion(Duration.ofDays(1), null);
            stubExistingRow(version, createPendingNotification(version, 1, OffsetDateTime.now().minusDays(2)));
            stubSendingConnector(version);
            NotificationMessage message = createMessage(ResourceEvent.CERTIFICATE_NOT_COMPLIANT, version);

            // when
            listener.processMessage(message);

            // then
            verify(apiClient).sendNotification(any(), any(), any());
        }

        @Test
        void sendsReminder_whenFrequencyHasPassedSinceTheRecordedEvent() throws Exception {
            // given
            NotificationProfileVersion version = createVersion(Duration.ofHours(1), null);
            NotificationMessage message = createMessage(ResourceEvent.CERTIFICATE_NOT_COMPLIANT, version);
            var recordedEventCreated = message.getEventTimestamp().minusHours(1);
            var lastSentJustNow = OffsetDateTime.now();
            stubExistingRow(version, createPendingNotification(version, 1, lastSentJustNow, recordedEventCreated));
            stubSendingConnector(version);

            // when
            listener.processMessage(message);

            // then
            verify(apiClient).sendNotification(any(), any(), any());
        }

        @Test
        void suppressesReminder_whenRecordedEventIsWithinTheFrequency() {
            // given
            NotificationProfileVersion version = createVersion(Duration.ofHours(1), null);
            NotificationMessage message = createMessage(ResourceEvent.CERTIFICATE_NOT_COMPLIANT, version);
            var recordedEventCreated = message.getEventTimestamp().minusMinutes(59);
            var lastSentLongAgo = OffsetDateTime.now().minusDays(2);
            stubExistingRow(version, createPendingNotification(version, 1, lastSentLongAgo, recordedEventCreated));

            // when
            listener.processMessage(message);

            // then
            verifyNoInteractions(instanceRefRepository, apiClient, writer);
        }

        @Test
        void suppressesReminder_whenDelayedEventWasRaisedWithinTheFrequencyOfTheRecordedOne() {
            // given
            NotificationProfileVersion version = createVersion(Duration.ofHours(2), null);
            var recordedEventCreated = OffsetDateTime.now().minusHours(4);
            var delayedEventTimestamp = recordedEventCreated.plusHours(1);
            stubExistingRow(version, createPendingNotification(version, 1, recordedEventCreated, recordedEventCreated));
            NotificationMessage delayedMessage = new NotificationMessage(ResourceEvent.CERTIFICATE_NOT_COMPLIANT,
                    Resource.CERTIFICATE, UUID.randomUUID(), List.of(version.getNotificationProfileUuid()), List.of(),
                    null, UUID.randomUUID(), null, delayedEventTimestamp);

            // when
            listener.processMessage(delayedMessage);

            // then
            verifyNoInteractions(instanceRefRepository, apiClient, writer);
        }

        @Test
        void recordsTheEventTimestamp_whenReminderIsSent() throws Exception {
            // given
            NotificationProfileVersion version = createVersion(null, 3);
            stubFirstSend(version);
            var eventTimestamp = OffsetDateTime.parse("2026-12-07T10:00:00Z");
            NotificationMessage message = new NotificationMessage(ResourceEvent.CERTIFICATE_NOT_COMPLIANT,
                    Resource.CERTIFICATE, UUID.randomUUID(), List.of(version.getNotificationProfileUuid()), List.of(),
                    null, UUID.randomUUID(), null, eventTimestamp);
            var readAt = OffsetDateTime.now();
            message.setReadTimestamp(readAt);

            // when
            listener.processMessage(message);

            // then
            verify(writer)
                    .recordSent(eq(version.getNotificationProfileUuid()), eq(Resource.CERTIFICATE), any(),
                            eq(ResourceEvent.CERTIFICATE_NOT_COMPLIANT), eq(1), eq(eventTimestamp), eq(readAt));
        }

        @Test
        void sendsOnEveryRaise_whenExpiringProfileSetsNoReminders() throws Exception {
            // given
            NotificationProfileVersion version = createVersion(null, null);
            stubFirstSend(version);
            NotificationMessage message = createMessage(ResourceEvent.CERTIFICATE_EXPIRING, version);

            // when
            listener.processMessage(message);
            listener.processMessage(message);

            // then
            verify(apiClient, times(2)).sendNotification(any(), any(), any());
            verify(writer, never()).recordSent(any(), any(), any(), any(), anyInt(), any(), any());
        }

        @Test
        void recordsTheAttempt_whenFirstNotCompliantSendFails() throws Exception {
            // given
            NotificationProfileVersion version = createVersion(null, 3);
            stubFirstSend(version);
            doThrow(new ConnectorException("connector down")).when(apiClient).sendNotification(any(), any(), any());
            NotificationMessage message = createMessage(ResourceEvent.CERTIFICATE_NOT_COMPLIANT, version);

            // when
            listener.processMessage(message);

            // then
            verify(writer)
                    .recordSent(eq(version.getNotificationProfileUuid()), eq(Resource.CERTIFICATE), any(),
                            eq(ResourceEvent.CERTIFICATE_NOT_COMPLIANT), eq(1), any(), any());
        }

        @Test
        void suppressesRetry_whenFailedAttemptsExhaustedTheRepetitions() {
            // given
            NotificationProfileVersion version = createVersion(null, 2);
            stubExistingRow(version, createPendingNotification(version, 2, OffsetDateTime.now().minusDays(30)));
            NotificationMessage message = createMessage(ResourceEvent.CERTIFICATE_NOT_COMPLIANT, version);

            // when
            listener.processMessage(message);

            // then
            verifyNoInteractions(instanceRefRepository, apiClient, writer);
        }

        @Test
        void doesNotRecordTheAttempt_whenExpiringSendFails() throws Exception {
            // given
            NotificationProfileVersion version = createVersion(null, 3);
            stubFirstSend(version);
            doThrow(new ConnectorException("connector down")).when(apiClient).sendNotification(any(), any(), any());
            NotificationMessage message = createMessage(ResourceEvent.CERTIFICATE_EXPIRING, version);

            // when
            listener.processMessage(message);

            // then
            verify(writer, never()).recordSent(any(), any(), any(), any(), anyInt(), any(), any());
        }

        // ── Helpers ───────────────────────────────────────────────────────────

        private static NotificationProfileVersion createVersion(Duration frequency, Integer repetitions) {
            NotificationProfile profile = new NotificationProfile();
            profile.setName("reminder-profile");

            NotificationProfileVersion version = new NotificationProfileVersion();
            version.setNotificationProfileUuid(UUID.randomUUID());
            version.setVersion(1);
            version.setRecipientType(RecipientType.NONE);
            version.setInternalNotification(false);
            version.setFrequency(frequency);
            version.setRepetitions(repetitions);
            version.setNotificationInstanceRefUuid(UUID.randomUUID());
            version.setNotificationProfile(profile);
            return version;
        }

        private static PendingNotification createPendingNotification(NotificationProfileVersion version,
                int repetitions, OffsetDateTime lastSentAt, OffsetDateTime eventCreated) {
            PendingNotification pending = createPendingNotification(version, repetitions, lastSentAt);
            ReflectionTestUtils.setField(pending, "eventCreated", eventCreated);
            return pending;
        }

        private static PendingNotification createPendingNotification(NotificationProfileVersion version,
                int repetitions, OffsetDateTime lastSentAt) {
            PendingNotification pending = new PendingNotification();
            pending.setNotificationProfileUuid(version.getNotificationProfileUuid());
            pending.setResource(Resource.CERTIFICATE);
            pending.setVersion(version.getVersion());
            pending.setRepetitions(repetitions);
            pending.setLastSentAt(lastSentAt);
            return pending;
        }

        private static NotificationMessage createMessage(ResourceEvent event, NotificationProfileVersion version) {
            return new NotificationMessage(event, Resource.CERTIFICATE, UUID.randomUUID(),
                    List.of(version.getNotificationProfileUuid()), List.of(), null, UUID.randomUUID(), null, null);
        }

        private void stubFirstSend(NotificationProfileVersion version) throws Exception {
            when(versionRepository
                    .findTopByNotificationProfileUuidOrderByVersionDesc(version.getNotificationProfileUuid()))
                    .thenReturn(Optional.of(version));
            stubSendingConnector(version);
        }

        private void stubExistingRow(NotificationProfileVersion version, PendingNotification existing) {
            when(pendingRepository
                    .findByNotificationProfileUuidAndResourceAndObjectUuidAndEvent(any(), any(), any(), any()))
                    .thenReturn(existing);
            when(versionRepository
                    .findByNotificationProfileUuidAndVersion(version.getNotificationProfileUuid(),
                            version.getVersion()))
                    .thenReturn(Optional.of(version));
        }

        private void stubSendingConnector(NotificationProfileVersion version) throws Exception {
            NotificationInstanceReference instanceRef = new NotificationInstanceReference();
            instanceRef.setKind("WEBHOOK");
            instanceRef.setConnectorUuid(UUID.randomUUID());
            instanceRef.setNotificationInstanceUuid(UUID.randomUUID());
            instanceRef.setMappedAttributes(List.of());
            when(instanceRefRepository.findWithMappedAttributesByUuid(version.getNotificationInstanceRefUuid()))
                    .thenReturn(Optional.of(instanceRef));
            when(apiClient.listMappingAttributes(any(), any())).thenReturn(List.of());
            when(connectorApiFactory.getNotificationInstanceApiClient(any())).thenReturn(apiClient);
        }
    }

    // ── ReplyDefaultRecipients ───────────────────────────────────────────────────

    @Nested
    @ExtendWith(MockitoExtension.class)
    class ReplyDefaultRecipients {

        @Mock
        private ResourceObjectAssociationService objectAssociationService;
        @Mock
        private CommentRepository commentRepository;
        @Mock
        private AuthorizationEnforcer authorizationEnforcer;

        private final UUID hostUuid = UUID.randomUUID();
        private final UUID ownerUuid = UUID.randomUUID();
        private final UUID groupUuid = UUID.randomUUID();
        private final UUID parentUuid = UUID.randomUUID();

        private NotificationListener listener;

        @BeforeEach
        void createListenerForAnOwnedHostInAGroup() {
            listener = new NotificationListener(JsonMapper.builder().findAndAddModules().build(),
                    mock(AttributeEngine.class), notificationService, mock(TriggerInternalService.class),
                    mock(ConnectorApiFactory.class), mock(ConnectorInternalService.class),
                    mock(PendingNotificationRepository.class), mock(NotificationProfileVersionRepository.class),
                    mock(NotificationInstanceReferenceRepository.class), mock(GroupRepository.class),
                    mock(UserManagementApiClient.class), mock(RoleManagementApiClient.class), objectAssociationService,
                    new TransactionHandler(), mock(PendingNotificationWriter.class),
                    mock(NotificationObjectDataService.class), commentRepository, authorizationEnforcer);
            when(objectAssociationService.getOwner(Resource.RA_PROFILE, hostUuid))
                    .thenReturn(new NameAndUuidDto(ownerUuid.toString(), "tst-owner"));
            when(objectAssociationService.getGroupUuids(Resource.RA_PROFILE, hostUuid)).thenReturn(List.of(groupUuid));
        }

        @Test
        void addsTheParentCommentAuthor_whenTheCommentIsAReply() {
            // given
            var parentAuthor = UUID.randomUUID();
            stubParentCommentWrittenBy(parentAuthor);
            stubHostVisibleTo(parentAuthor, true);
            CommentEventData reply = createReplyData(UUID.randomUUID());

            // when
            List<NotificationRecipient> recipients = listener
                    .getDefaultRecipients(ResourceEvent.COMMENT_CREATED, reply, Resource.RA_PROFILE, hostUuid);

            // then
            assertThat(recipients)
                    .extracting(NotificationRecipient::getRecipientType, NotificationRecipient::getRecipientUuid)
                    .containsExactly(tuple(RecipientType.USER, ownerUuid), tuple(RecipientType.GROUP, groupUuid),
                            tuple(RecipientType.USER, parentAuthor));
        }

        @Test
        void addsTheParentCommentAuthorToTheGroups_whenTheObjectHasNoOwner() {
            // given
            when(objectAssociationService.getOwner(Resource.RA_PROFILE, hostUuid)).thenReturn(null);
            var parentAuthor = UUID.randomUUID();
            stubParentCommentWrittenBy(parentAuthor);
            stubHostVisibleTo(parentAuthor, true);
            CommentEventData reply = createReplyData(UUID.randomUUID());

            // when
            List<NotificationRecipient> recipients = listener
                    .getDefaultRecipients(ResourceEvent.COMMENT_CREATED, reply, Resource.RA_PROFILE, hostUuid);

            // then
            assertThat(recipients)
                    .extracting(NotificationRecipient::getRecipientType, NotificationRecipient::getRecipientUuid)
                    .containsExactly(tuple(RecipientType.GROUP, groupUuid), tuple(RecipientType.USER, parentAuthor));
        }

        @Test
        void omitsTheParentCommentAuthor_whenTheyWroteTheReply() {
            // given
            var parentAuthor = UUID.randomUUID();
            stubParentCommentWrittenBy(parentAuthor);
            CommentEventData ownReply = createReplyData(parentAuthor);

            // when
            List<NotificationRecipient> recipients = listener
                    .getDefaultRecipients(ResourceEvent.COMMENT_CREATED, ownReply, Resource.RA_PROFILE, hostUuid);

            // then
            assertOwnerAndGroupOnly(recipients);
            verifyNoInteractions(authorizationEnforcer);
        }

        @Test
        void listsTheParentCommentAuthorOnce_whenTheyOwnTheObject() {
            // given
            stubParentCommentWrittenBy(ownerUuid);
            CommentEventData reply = createReplyData(UUID.randomUUID());

            // when
            List<NotificationRecipient> recipients = listener
                    .getDefaultRecipients(ResourceEvent.COMMENT_CREATED, reply, Resource.RA_PROFILE, hostUuid);

            // then
            assertOwnerAndGroupOnly(recipients);
            verifyNoInteractions(authorizationEnforcer);
        }

        @Test
        void omitsTheParentCommentAuthor_whenTheyCanNoLongerViewTheObject() {
            // given
            var revokedAuthor = UUID.randomUUID();
            stubParentCommentWrittenBy(revokedAuthor);
            stubHostVisibleTo(revokedAuthor, false);
            CommentEventData reply = createReplyData(UUID.randomUUID());

            // when
            List<NotificationRecipient> recipients = listener
                    .getDefaultRecipients(ResourceEvent.COMMENT_CREATED, reply, Resource.RA_PROFILE, hostUuid);

            // then
            assertOwnerAndGroupOnly(recipients);
        }

        @Test
        void keepsTheOwnerAndGroups_whenTheParentCommentNoLongerExists() {
            // given
            when(commentRepository.findById(parentUuid)).thenReturn(Optional.empty());
            CommentEventData reply = createReplyData(UUID.randomUUID());

            // when
            List<NotificationRecipient> recipients = listener
                    .getDefaultRecipients(ResourceEvent.COMMENT_CREATED, reply, Resource.RA_PROFILE, hostUuid);

            // then
            assertOwnerAndGroupOnly(recipients);
        }

        @Test
        void resolvesToTheOwnerAndGroupsOnly_whenTheCommentStartsAThread() {
            // given
            CommentEventData root = createReplyData(UUID.randomUUID());
            root.setParentUuid(null);

            // when
            List<NotificationRecipient> recipients = listener
                    .getDefaultRecipients(ResourceEvent.COMMENT_CREATED, root, Resource.RA_PROFILE, hostUuid);

            // then
            assertOwnerAndGroupOnly(recipients);
            verifyNoInteractions(commentRepository, authorizationEnforcer);
        }

        @Test
        void resolvesToTheOwnerAndGroupsOnly_whenAThreadIsResolved() {
            // given — resolution data that names a parent, which only a created reply may act on
            CommentEventData resolution = createReplyData(UUID.randomUUID());

            // when
            List<NotificationRecipient> recipients = listener
                    .getDefaultRecipients(ResourceEvent.COMMENT_RESOLVED, resolution, Resource.RA_PROFILE, hostUuid);

            // then
            assertOwnerAndGroupOnly(recipients);
            verifyNoInteractions(commentRepository, authorizationEnforcer);
        }

        // ── Helpers ───────────────────────────────────────────────────────────

        private void stubParentCommentWrittenBy(UUID authorUuid) {
            var parent = new Comment();
            parent.setAuthorUuid(authorUuid);
            when(commentRepository.findById(parentUuid)).thenReturn(Optional.of(parent));
        }

        private void stubHostVisibleTo(UUID userUuid, boolean visible) {
            when(authorizationEnforcer
                    .isAuthorizedAs(eq(userUuid), eq(Resource.RA_PROFILE), eq(ResourceAction.DETAIL),
                            argThat(host -> hostUuid.equals(host.getValue()))))
                    .thenReturn(visible);
        }

        private CommentEventData createReplyData(UUID replyAuthorUuid) {
            var data = new CommentEventData();
            data.setCommentUuid(UUID.randomUUID());
            data.setParentUuid(parentUuid);
            data.setResource(Resource.RA_PROFILE);
            data.setObjectUuid(hostUuid);
            data.setAuthorUuid(replyAuthorUuid);
            return data;
        }

        private void assertOwnerAndGroupOnly(List<NotificationRecipient> recipients) {
            assertThat(recipients)
                    .extracting(NotificationRecipient::getRecipientType, NotificationRecipient::getRecipientUuid)
                    .containsExactly(tuple(RecipientType.USER, ownerUuid), tuple(RecipientType.GROUP, groupUuid));
        }
    }

    // ── UploadedDefaultRecipients ────────────────────────────────────────────────

    @Nested
    class UploadedDefaultRecipients {

        @Test
        void notifiesOwnerAndGroups_whenCertificateHasOwnerAndGroup() {
            // given
            var certificateUuid = UUID.randomUUID();
            var ownerUuid = UUID.randomUUID();
            var groupUuid = UUID.randomUUID();
            when(associationService.getOwner(Resource.CERTIFICATE, certificateUuid))
                    .thenReturn(new NameAndUuidDto(ownerUuid.toString(), "tst-owner"));
            when(associationService.getGroupUuids(Resource.CERTIFICATE, certificateUuid))
                    .thenReturn(List.of(groupUuid));
            var message = createUploadedMessage(certificateUuid);

            // when
            listener().processMessage(message);

            // then
            verify(notificationService)
                    .createNotificationForUser(any(), any(), eq(ownerUuid.toString()), eq(Resource.CERTIFICATE),
                            eq(certificateUuid.toString()), any());
            verify(notificationService)
                    .createNotificationForGroup(any(), any(), eq(groupUuid.toString()), eq(Resource.CERTIFICATE),
                            eq(certificateUuid.toString()), any());
        }

        @Test
        void notifiesNoOne_whenCertificateHasNoOwnerOrGroup() {
            // given
            var certificateUuid = UUID.randomUUID();
            when(associationService.getOwner(Resource.CERTIFICATE, certificateUuid)).thenReturn(null);
            when(associationService.getGroupUuids(Resource.CERTIFICATE, certificateUuid)).thenReturn(List.of());
            var message = createUploadedMessage(certificateUuid);

            // when
            listener().processMessage(message);

            // then
            verify(associationService).getOwner(Resource.CERTIFICATE, certificateUuid);
            verify(associationService).getGroupUuids(Resource.CERTIFICATE, certificateUuid);
            verifyNoInteractions(notificationService);
        }

        // ── Helpers ───────────────────────────────────────────────────────────

        private static NotificationMessage createUploadedMessage(UUID certificateUuid) {
            var data = new CertificateEventData();
            data.setSubjectDn("CN=uploaded");
            return new NotificationMessage(ResourceEvent.CERTIFICATE_UPLOADED, Resource.CERTIFICATE, certificateUuid,
                    null, NotificationRecipient.buildDefaultNotificationRecipients(), data);
        }
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static CertificateRenewalDueEventData createRenewalDueEventData(String explanationUrl) {
        CertificateRenewalDueEventData data = new CertificateRenewalDueEventData();
        data.setCertificateUuid(UUID.randomUUID());
        data.setDisplayName("holder");
        data.setWindowStart(RENEWAL_WINDOW_START);
        data.setWindowEnd(RENEWAL_WINDOW_END);
        data.setExplanationUrl(explanationUrl);
        return data;
    }

    private String renderRenewalDueNotification(CertificateRenewalDueEventData data) {
        UUID recipientUuid = UUID.randomUUID();
        NotificationMessage message = new NotificationMessage(ResourceEvent.CERTIFICATE_RENEWAL_DUE,
                Resource.CERTIFICATE, data.getCertificateUuid(), null,
                List.of(new NotificationRecipient(RecipientType.USER, recipientUuid)), data);

        listener().processMessage(message);

        ArgumentCaptor<String> text = ArgumentCaptor.forClass(String.class);
        verify(notificationService)
                .createNotificationForUser(text.capture(), isNull(), eq(recipientUuid.toString()),
                        eq(Resource.CERTIFICATE), eq(data.getCertificateUuid().toString()), any());
        return text.getValue();
    }
}
