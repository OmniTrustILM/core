package com.otilm.core.integration.service;

import com.github.tomakehurst.wiremock.WireMockServer;
import com.otilm.api.exception.AlreadyExistException;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.client.approvalprofile.ApprovalProfileRequestDto;
import com.otilm.api.model.client.approvalprofile.ApprovalStepRequestDto;
import com.otilm.api.model.client.signing.protocols.tsp.TspBasicCredentialCreateRequestDto;
import com.otilm.api.model.client.signing.protocols.tsp.TspBasicCredentialDto;
import com.otilm.api.model.client.signing.protocols.tsp.TspBasicCredentialUpdateRequestDto;
import com.otilm.api.model.common.attribute.common.AttributeType;
import com.otilm.api.model.common.attribute.common.content.AttributeContentType;
import com.otilm.api.model.common.attribute.common.properties.CustomAttributeProperties;
import com.otilm.api.model.common.attribute.v3.CustomAttributeV3;
import com.otilm.api.model.common.attribute.v3.DataAttributeV3;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.auth.UserDetailDto;
import com.otilm.api.model.core.logging.enums.AuditLogOutput;
import com.otilm.api.model.core.logging.enums.Operation;
import com.otilm.api.model.core.logging.enums.OperationResult;
import com.otilm.api.model.core.logging.records.ResourceObjectIdentity;
import com.otilm.api.model.core.secret.SecretState;
import com.otilm.api.model.core.settings.logging.AuditLoggingSettingsDto;
import com.otilm.api.model.core.settings.logging.LoggingSettingsDto;
import com.otilm.api.model.core.settings.logging.ResourceLoggingSettingsDto;
import com.otilm.core.api.web.TspProfileBasicCredentialControllerImpl;
import com.otilm.core.attribute.engine.AttributeEngine;
import com.otilm.core.dao.entity.ApprovalProfile;
import com.otilm.core.dao.entity.Connector;
import com.otilm.core.dao.entity.Secret;
import com.otilm.core.dao.entity.VaultInstance;
import com.otilm.core.dao.entity.VaultProfile;
import com.otilm.core.dao.entity.signing.TspProfile;
import com.otilm.core.dao.entity.signing.TspProfileBasicCredential;
import com.otilm.core.dao.repository.AuditLogRepository;
import com.otilm.core.dao.repository.ConnectorRepository;
import com.otilm.core.dao.repository.OwnerAssociationRepository;
import com.otilm.core.dao.repository.SecretRepository;
import com.otilm.core.dao.repository.SecretVersionRepository;
import com.otilm.core.dao.repository.VaultInstanceRepository;
import com.otilm.core.dao.repository.signing.TspProfileBasicCredentialRepository;
import com.otilm.core.dao.repository.signing.TspProfileRepository;
import com.otilm.core.messaging.jms.listeners.ActionsListener;
import com.otilm.core.messaging.jms.producers.ActionProducer;
import com.otilm.core.messaging.model.ActionMessage;
import com.otilm.core.model.auth.ResourceAction;
import com.otilm.core.security.authn.client.UserManagementApiClient;
import com.otilm.core.security.authz.SecuredParentUUID;
import com.otilm.core.security.authz.SecuredUUID;
import com.otilm.core.service.ApprovalProfileExternalService;
import com.otilm.core.service.SecretInternalService;
import com.otilm.core.service.SettingExternalService;
import com.otilm.core.service.TspProfileBasicCredentialExternalService;
import com.otilm.core.util.AuthHelper;
import com.otilm.core.util.BaseSpringBootTest;
import com.otilm.core.util.LockContention;
import com.otilm.core.util.LoopbackWireMock;
import com.otilm.core.util.mockbeans.ManagementApiMocks;
import com.otilm.core.util.mockbeans.PollMocks;
import com.otilm.core.util.mockbeans.ProducerMocks;
import com.otilm.core.util.seeders.SecretSeeder;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.Future;
import java.util.concurrent.FutureTask;
import java.util.concurrent.atomic.AtomicReference;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.filter.annotation.TypeExcludeFilters;
import org.springframework.context.annotation.Import;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.concurrent.DelegatingSecurityContextCallable;
import org.springframework.transaction.support.TransactionSynchronizationManager;

import static com.github.tomakehurst.wiremock.client.WireMock.equalTo;
import static com.github.tomakehurst.wiremock.client.WireMock.get;
import static com.github.tomakehurst.wiremock.client.WireMock.matchingJsonPath;
import static com.github.tomakehurst.wiremock.client.WireMock.okJson;
import static com.github.tomakehurst.wiremock.client.WireMock.post;
import static com.github.tomakehurst.wiremock.client.WireMock.postRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.urlPathEqualTo;
import static com.github.tomakehurst.wiremock.client.WireMock.urlPathMatching;
import static com.otilm.core.util.builders.ConnectorBuilder.aConnector;
import static com.otilm.core.util.builders.DataAttributeV3Builder.aDataAttribute;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/** Creates TSP Basic credentials against the real secret service, so the tests see the secret rows and actions. */
@Import({ProducerMocks.class, ManagementApiMocks.class, PollMocks.class})
@TypeExcludeFilters(ProducerMocks.MockedProducersTypeExcludeFilter.class)
class TspProfileBasicCredentialCreateITest extends BaseSpringBootTest {

    private static final String USERNAME = "tsa-client";
    private static final String PASSWORD = "correct-horse-battery-staple";
    private static final UUID MAPPED_USER_UUID = UUID.randomUUID();
    private static final String VAULT_SECRETS_PATH = "/v1/secretProvider/secrets";

    @Autowired
    private TspProfileBasicCredentialExternalService service;
    @Autowired
    private TspProfileBasicCredentialControllerImpl controller;
    @Autowired
    private SecretInternalService secretInternalService;
    @Autowired
    private SettingExternalService settingService;
    @Autowired
    private ApprovalProfileExternalService approvalProfileService;
    @Autowired
    private AttributeEngine attributeEngine;
    @Autowired
    private ActionsListener actionsListener;
    @Autowired
    private ActionProducer actionProducer;
    @Autowired
    private UserManagementApiClient userManagementApiClient;
    @Autowired
    private TspProfileRepository tspProfileRepository;
    @Autowired
    private TspProfileBasicCredentialRepository credentialRepository;
    @Autowired
    private SecretRepository secretRepository;
    @Autowired
    private SecretVersionRepository secretVersionRepository;
    @Autowired
    private OwnerAssociationRepository ownerAssociationRepository;
    @Autowired
    private VaultInstanceRepository vaultInstanceRepository;
    @Autowired
    private ConnectorRepository connectorRepository;
    @Autowired
    private AuditLogRepository auditLogRepository;
    @Autowired
    private SecretSeeder secretSeeder;
    @Autowired
    private LockContention lockContention;
    @Autowired
    private JdbcTemplate jdbcTemplate;

    private VaultProfile vaultProfile;
    private TspProfile tspProfile;
    private WireMockServer vaultConnector;

    @AfterEach
    void stopVaultConnector() {
        if (vaultConnector != null) {
            vaultConnector.stop();
        }
    }

    @BeforeEach
    void createTspProfileAndStubMappedUser() {
        vaultProfile = secretSeeder.seedVaultProfile("tsa");
        tspProfile = new TspProfile();
        tspProfile.setName("tsa");
        tspProfile.setVaultProfileUuid(vaultProfile.getUuid());
        tspProfile = tspProfileRepository.save(tspProfile);

        var mappedUser = new UserDetailDto();
        mappedUser.setUuid(MAPPED_USER_UUID.toString());
        mappedUser.setUsername("mapped-user");
        when(userManagementApiClient.getUserDetail(anyString())).thenReturn(mappedUser);
    }

    @Test
    void savesTheSecretWithTheCredential() throws Exception {
        // given
        String requesterUuid = AuthHelper.getUserIdentification().getUuid();

        // when
        TspBasicCredentialDto created = create(USERNAME);

        // then
        TspProfileBasicCredential credential = credentialRepository.findById(created.getUuid()).orElseThrow();
        Secret secret = secretRepository.findWithAssociationsByUuid(credential.getSecretUuid()).orElseThrow();
        assertThat(credential.getUsername()).isEqualTo(USERNAME);
        assertThat(credential.getMappedUserUuid()).isEqualTo(MAPPED_USER_UUID);
        assertThat(secret.getState()).isEqualTo(SecretState.INACTIVE);
        assertThat(secret.getSourceVaultProfileUuid()).isEqualTo(vaultProfile.getUuid());
        assertThat(secret.getLatestVersion().getFingerprint())
                .isEqualTo(SecretSeeder.fingerprintOf(USERNAME, PASSWORD));
        assertThat(secret.getOwner().getOwnerUuid()).hasToString(requesterUuid);
        assertThat(secret.getOwner().getOwnerUsername()).isEqualTo("tst-user");
    }

    @Test
    void publishesTheCreateActionOnce() throws Exception {
        // given — a TSP profile with a vault profile, and a user to map the credential to

        // when
        create(USERNAME);

        // then
        ActionMessage action = captureOnlyPublishedAction();
        assertThat(action.getResourceAction()).isEqualTo(ResourceAction.CREATE);
        assertThat(action.getApprovalProfileResourceUuid()).isEqualTo(vaultProfile.getUuid());
    }

    @Test
    void publishesTheCreateActionAfterTheCredentialIsCommitted() throws Exception {
        // given
        var credentialsSeenByTheConsumer = new AtomicReference<List<TspProfileBasicCredential>>();
        doAnswer(call -> {
            ActionMessage action = call.getArgument(0);
            credentialsSeenByTheConsumer.set(findCredentialsOnAnotherConnection(action.getResourceUuid()));
            return null;
        }).when(actionProducer).produceMessage(any());

        // when
        TspBasicCredentialDto created = create(USERNAME);

        // then
        assertThat(credentialsSeenByTheConsumer.get())
                .extracting(TspProfileBasicCredential::getUuid)
                .containsExactly(created.getUuid());
    }

    @Test
    void publishesTheCreateActionAsTheRequester() throws Exception {
        // given
        String requesterUuid = AuthHelper.getUserIdentification().getUuid();

        // when
        create(USERNAME);

        // then
        assertThat(captureOnlyPublishedAction().getUserUuid()).hasToString(requesterUuid);
    }

    @Test
    void publishesTheCreateActionOutsideATransaction() throws Exception {
        // given
        var transactionActiveAtPublish = new AtomicReference<Boolean>();
        doAnswer(call -> {
            transactionActiveAtPublish.set(TransactionSynchronizationManager.isActualTransactionActive());
            return null;
        }).when(actionProducer).produceMessage(any());

        // when
        create(USERNAME);

        // then
        assertThat(transactionActiveAtPublish.get()).isFalse();
    }

    @Test
    void returnsTheMappedUser_whenTheAuthServiceFailsAfterTheCredentialIsSaved() throws Exception {
        // given
        doAnswer(call -> {
            when(userManagementApiClient.getUserDetail(anyString()))
                    .thenThrow(new IllegalStateException("auth service down"));
            return null;
        }).when(actionProducer).produceMessage(any());

        // when
        TspBasicCredentialDto created = create(USERNAME);

        // then
        assertThat(created.getMappedUser().getUuid()).isEqualTo(MAPPED_USER_UUID.toString());
        assertThat(created.getMappedUser().getName()).isEqualTo("mapped-user");
    }

    @Test
    void storesThePasswordInTheVault_whenTheCreateActionIsProcessed() throws Exception {
        // given
        startVaultConnector();
        connectVaultConnector(LoopbackWireMock.url(vaultConnector));
        create(USERNAME);

        // when
        secretInternalService.processSecretAction(captureOnlyPublishedAction(), false, false);

        // then
        Secret secret = secretRepository.findAll().getFirst();
        assertThat(secret.getState()).isEqualTo(SecretState.ACTIVE);
        vaultConnector
                .verify(1,
                        postRequestedFor(urlPathEqualTo(VAULT_SECRETS_PATH))
                                .withRequestBody(matchingJsonPath("$.name", equalTo(secret.getName())))
                                .withRequestBody(matchingJsonPath("$.secret.username", equalTo(USERNAME)))
                                .withRequestBody(matchingJsonPath("$.secret.password", equalTo(PASSWORD))));
    }

    @Test
    void createsNoSecret_whenTheUsernameIsTaken() throws Exception {
        // given
        create(USERNAME);

        // when
        ThrowingCallable createDuplicate = () -> create(USERNAME);

        // then
        assertThatThrownBy(createDuplicate).isInstanceOf(AlreadyExistException.class);
        assertThat(secretRepository.count()).isOne();
        verify(actionProducer, times(1)).produceMessage(any());
    }

    @Test
    void leavesOnlyTheWinnersSecret_whenAConcurrentCreateTakesTheUsername() {
        // given
        Secret winnersSecret = secretSeeder.seedBasicAuthSecret("winner", USERNAME, PASSWORD);

        // when
        Future<TspBasicCredentialDto> losingCreate = lockContention
                .callBlockedBy(() -> saveCredential(winnersSecret), runAsTestUser(() -> create(USERNAME)));
        ThrowingCallable awaitLosingCreate = losingCreate::get;

        // then
        assertThatThrownBy(awaitLosingCreate).hasCauseInstanceOf(AlreadyExistException.class);
        assertThat(secretRepository.findAll()).extracting(Secret::getUuid).containsExactly(winnersSecret.getUuid());
        assertThat(secretVersionRepository.count()).isOne();
        assertThat(ownerAssociationRepository.count()).isZero();
        verifyNoInteractions(actionProducer);
    }

    @Test
    void leavesNoSecret_whenTheTspProfileIsDeletedConcurrently() {
        // given
        Runnable deleteTspProfile = () -> jdbcTemplate
                .update("DELETE FROM " + dbSchema + ".tsp_profile WHERE uuid = ?", tspProfile.getUuid());

        // when
        Future<TspBasicCredentialDto> lateCreate = lockContention
                .callBlockedBy(deleteTspProfile, runAsTestUser(() -> create(USERNAME)));
        ThrowingCallable awaitLateCreate = lateCreate::get;

        // then
        assertThatThrownBy(awaitLateCreate).hasCauseInstanceOf(DataIntegrityViolationException.class);
        assertThat(secretRepository.count()).isZero();
        verifyNoInteractions(actionProducer);
    }

    @Test
    void keepsTheCredential_whenTheActionCannotBePublished() throws Exception {
        // given
        doThrow(new IllegalStateException("broker down")).when(actionProducer).produceMessage(any());

        // when
        TspBasicCredentialDto created = create(USERNAME);

        // then
        TspProfileBasicCredential credential = credentialRepository.findById(created.getUuid()).orElseThrow();
        assertThat(secretRepository.existsById(credential.getSecretUuid())).isTrue();
    }

    @Test
    void createsAnAuditedCredential_whenTheBrokerIsDown() throws Exception {
        // given
        writeAuditLogsToTheDatabase();
        var brokerDown = new IllegalStateException("broker down");
        doThrow(brokerDown).when(actionProducer).produceMessage(any());
        doThrow(brokerDown).when(auditLogsProducer).produceMessage(any());

        // when
        TspBasicCredentialDto created = controller.create(tspProfile.getUuid(), buildCreateRequest(USERNAME));

        // then
        assertThat(credentialRepository.existsById(created.getUuid())).isTrue();
        assertThat(auditLogRepository.findAll())
                .filteredOn(auditLog -> auditLog.getOperation() == Operation.CREATE)
                .singleElement()
                .satisfies(auditRecord -> {
                    assertThat(auditRecord.getOperationResult()).isEqualTo(OperationResult.SUCCESS);
                    assertThat(auditRecord.getResource()).isEqualTo(Resource.TSP_PROFILE_BASIC_CREDENTIAL);
                    assertThat(auditRecord.getAffiliatedResource()).isEqualTo(Resource.TSP_PROFILE);
                    assertThat(auditRecord.getLogRecord().affiliatedResource().objects())
                            .extracting(ResourceObjectIdentity::uuid)
                            .containsExactly(tspProfile.getUuid());
                });
    }

    @Test
    void keepsTheMappedUser_whenThePasswordRotationCannotBeQueued() throws Exception {
        // given
        UUID credentialUuid = createWithStoredPassword();
        var brokerDown = new IllegalStateException("broker down");
        doThrow(brokerDown).when(actionProducer).produceMessage(any());
        var request = new TspBasicCredentialUpdateRequestDto();
        request.setUsername(USERNAME);
        request.setPassword("a new password");
        request.setMappedUserUuid(UUID.randomUUID());

        // when
        ThrowingCallable update = () -> service
                .update(SecuredParentUUID.fromUUID(tspProfile.getUuid()), SecuredUUID.fromUUID(credentialUuid),
                        request);

        // then
        assertThatThrownBy(update).isSameAs(brokerDown);
        assertThat(credentialRepository.findById(credentialUuid).orElseThrow().getMappedUserUuid())
                .isEqualTo(MAPPED_USER_UUID);
    }

    @Test
    void keepsTheCredential_whenTheDeletionOfItsSecretCannotBeQueued() throws Exception {
        // given
        UUID credentialUuid = createWithStoredPassword();
        var brokerDown = new IllegalStateException("broker down");
        doThrow(brokerDown).when(actionProducer).produceMessage(any());

        // when
        ThrowingCallable delete = () -> service
                .delete(SecuredParentUUID.fromUUID(tspProfile.getUuid()), SecuredUUID.fromUUID(credentialUuid));

        // then
        assertThatThrownBy(delete).isSameAs(brokerDown);
        assertThat(credentialRepository.existsById(credentialUuid)).isTrue();
    }

    @Test
    void awaitsApproval_whenTheVaultProfileNeedsOne() throws Exception {
        // given
        requireApprovalForTheVaultProfile();
        create(USERNAME);

        // when
        actionsListener.processMessage(captureOnlyPublishedAction());

        // then
        assertThat(secretRepository.findAll())
                .singleElement()
                .extracting(Secret::getState)
                .isEqualTo(SecretState.PENDING_APPROVAL);
    }

    @Test
    void leavesNoSecondSecretToApprove_whenTheUsernameIsTakenUnderApproval() throws Exception {
        // given
        requireApprovalForTheVaultProfile();
        create(USERNAME);
        actionsListener.processMessage(captureOnlyPublishedAction());

        // when
        ThrowingCallable createDuplicate = () -> create(USERNAME);

        // then
        assertThatThrownBy(createDuplicate).isInstanceOf(AlreadyExistException.class);
        assertThat(secretRepository.count()).isOne();
        verify(actionProducer, times(1)).produceMessage(any());
    }

    @Test
    void refusesTheCreate_whenSecretsHaveARequiredCustomAttribute() throws Exception {
        // given
        var attributeName = "costCentre";
        attributeEngine
                .updateCustomAttributeDefinition(buildRequiredCustomAttribute(attributeName), List.of(Resource.SECRET));

        // when
        ThrowingCallable create = () -> create(USERNAME);

        // then
        assertThatThrownBy(create).isInstanceOf(ValidationException.class).hasMessageContaining(attributeName);
        assertThat(secretRepository.count()).isZero();
        verifyNoInteractions(actionProducer);
    }

    @Test
    void createsTheCredential_whenTheVaultConnectorHasARequiredAttribute() throws Exception {
        // given
        Connector connector = connectVaultConnector("http://localhost:1");
        attributeEngine
                .updateDataAttributeDefinitions(connector.getUuid(), null, List.of(buildRequiredDataAttribute("path")));

        // when
        TspBasicCredentialDto created = create(USERNAME);

        // then
        assertThat(credentialRepository.existsById(created.getUuid())).isTrue();
        assertThat(captureOnlyPublishedAction().getResourceAction()).isEqualTo(ResourceAction.CREATE);
    }

    @Test
    void refusesTheCreate_whenTheCallerMayNotCreateSecrets() {
        // given
        denyResourceAccess(Resource.SECRET, ResourceAction.CREATE);

        // when
        ThrowingCallable create = () -> create(USERNAME);

        // then
        assertThatThrownBy(create).isInstanceOf(AccessDeniedException.class);
        assertThat(credentialRepository.count()).isZero();
        assertThat(secretRepository.count()).isZero();
    }

    @Test
    void refusesTheCreate_whenTheCallerMayNotSeeTheVault() {
        // given
        denyResourceAccess(Resource.VAULT, ResourceAction.DETAIL);

        // when
        ThrowingCallable create = () -> create(USERNAME);

        // then
        assertThatThrownBy(create).isInstanceOf(AccessDeniedException.class);
        assertThat(credentialRepository.count()).isZero();
        assertThat(secretRepository.count()).isZero();
    }

    @Test
    void hidesThatTheUsernameIsTaken_whenTheCallerMayNotCreateSecrets() throws Exception {
        // given
        create(USERNAME);
        denyResourceAccess(Resource.SECRET, ResourceAction.CREATE);

        // when
        ThrowingCallable createDuplicate = () -> create(USERNAME);

        // then
        assertThatThrownBy(createDuplicate).isInstanceOf(AccessDeniedException.class);
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private TspBasicCredentialDto create(String username) throws Exception {
        return service.create(SecuredParentUUID.fromUUID(tspProfile.getUuid()), buildCreateRequest(username));
    }

    private static TspBasicCredentialCreateRequestDto buildCreateRequest(String username) {
        var request = new TspBasicCredentialCreateRequestDto();
        request.setUsername(username);
        request.setPassword(PASSWORD);
        request.setMappedUserUuid(MAPPED_USER_UUID);
        return request;
    }

    private void writeAuditLogsToTheDatabase() {
        var auditLogs = new AuditLoggingSettingsDto();
        auditLogs.setOutput(AuditLogOutput.DATABASE);
        auditLogs.setLogAllModules(true);
        auditLogs.setLogAllResources(true);
        var settings = new LoggingSettingsDto();
        settings.setAuditLogs(auditLogs);
        settings.setEventLogs(new ResourceLoggingSettingsDto());
        settingService.updateLoggingSettings(settings);
    }

    private UUID createWithStoredPassword() throws Exception {
        startVaultConnector();
        connectVaultConnector(LoopbackWireMock.url(vaultConnector));
        UUID credentialUuid = create(USERNAME).getUuid();
        secretInternalService.processSecretAction(captureOnlyPublishedAction(), false, false);
        return credentialUuid;
    }

    private static <T> Callable<T> runAsTestUser(Callable<T> call) {
        return new DelegatingSecurityContextCallable<>(call);
    }

    private void saveCredential(Secret secret) {
        var credential = new TspProfileBasicCredential();
        credential.setTspProfileUuid(tspProfile.getUuid());
        credential.setUsername(USERNAME);
        credential.setSecretUuid(secret.getUuid());
        credential.setMappedUserUuid(UUID.randomUUID());
        credentialRepository.saveAndFlush(credential);
    }

    private ActionMessage captureOnlyPublishedAction() {
        ArgumentCaptor<ActionMessage> published = ArgumentCaptor.forClass(ActionMessage.class);
        verify(actionProducer, times(1)).produceMessage(published.capture());
        return published.getValue();
    }

    /** A fresh thread carries no transaction, so it reads only what is committed. */
    private List<TspProfileBasicCredential> findCredentialsOnAnotherConnection(UUID secretUuid) throws Exception {
        var found = new FutureTask<>(() -> credentialRepository.findBySecretUuid(secretUuid).stream().toList());
        Thread.ofVirtual().start(found);
        return found.get();
    }

    private void requireApprovalForTheVaultProfile() throws Exception {
        var step = new ApprovalStepRequestDto();
        step.setOrder(1);
        step.setUserUuid(UUID.randomUUID());
        step.setRequiredApprovals(1);
        var request = new ApprovalProfileRequestDto();
        request.setName("vault-approval");
        request.setEnabled(true);
        request.setExpiry(24);
        request.getApprovalSteps().add(step);
        ApprovalProfile approvalProfile = approvalProfileService.createApprovalProfile(request);
        approvalProfileService
                .associateApprovalProfile(approvalProfile.getSecuredUuid(), Resource.VAULT_PROFILE,
                        vaultProfile.getUuid());
    }

    private void startVaultConnector() {
        vaultConnector = new WireMockServer(LoopbackWireMock.options());
        vaultConnector.start();
        vaultConnector.stubFor(get(urlPathMatching(".*/attributes")).willReturn(okJson("[]")));
        vaultConnector.stubFor(post(urlPathMatching(".*/attributes")).willReturn(okJson("[]")));
        vaultConnector
                .stubFor(post(urlPathEqualTo(VAULT_SECRETS_PATH))
                        .willReturn(okJson("{\"name\": \"stored\", \"version\": \"1\", \"metadata\": []}")));
    }

    private Connector connectVaultConnector(String url) {
        Connector connector = connectorRepository
                .save(aConnector().withName("vault").withUrl(url).withGeneratedUuid().build());
        VaultInstance vaultInstance = vaultInstanceRepository
                .findById(vaultProfile.getVaultInstanceUuid())
                .orElseThrow();
        vaultInstance.setConnectorUuid(connector.getUuid());
        vaultInstanceRepository.save(vaultInstance);
        return connector;
    }

    private static CustomAttributeV3 buildRequiredCustomAttribute(String name) {
        var properties = new CustomAttributeProperties();
        properties.setLabel(name);
        properties.setRequired(true);
        var attribute = new CustomAttributeV3();
        attribute.setUuid(UUID.randomUUID().toString());
        attribute.setName(name);
        attribute.setType(AttributeType.CUSTOM);
        attribute.setContentType(AttributeContentType.STRING);
        attribute.setProperties(properties);
        return attribute;
    }

    private static DataAttributeV3 buildRequiredDataAttribute(String name) {
        DataAttributeV3 attribute = aDataAttribute().withName(name).build();
        attribute.getProperties().setRequired(true);
        return attribute;
    }
}
