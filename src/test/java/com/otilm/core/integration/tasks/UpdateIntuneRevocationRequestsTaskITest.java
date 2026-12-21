package com.otilm.core.integration.tasks;

import com.fasterxml.jackson.core.JsonParseException;
import com.github.tomakehurst.wiremock.WireMockServer;
import com.github.tomakehurst.wiremock.client.WireMock;
import com.otilm.api.exception.ConnectorClientException;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.core.certificate.CertificateState;
import com.otilm.api.model.core.certificate.CertificateValidationStatus;
import com.otilm.api.model.scheduler.SchedulerJobExecutionStatus;
import com.otilm.core.dao.entity.RaProfile;
import com.otilm.core.dao.entity.X509CertificateEntity;
import com.otilm.core.dao.entity.scep.ScepProfile;
import com.otilm.core.dao.repository.AuthorityInstanceReferenceRepository;
import com.otilm.core.dao.repository.CertificateRepository;
import com.otilm.core.dao.repository.Connector2FunctionGroupRepository;
import com.otilm.core.dao.repository.ConnectorInterfaceRepository;
import com.otilm.core.dao.repository.ConnectorRepository;
import com.otilm.core.dao.repository.FunctionGroupRepository;
import com.otilm.core.dao.repository.RaProfileRepository;
import com.otilm.core.dao.repository.scep.ScepProfileRepository;
import com.otilm.core.intune.carequest.CARequestErrorCodes;
import com.otilm.core.intune.carequest.CARevocationRequest;
import com.otilm.core.intune.carequest.CARevocationResult;
import com.otilm.core.intune.scepvalidation.IntuneRevocationClient;
import com.otilm.core.messaging.model.ActionMessage;
import com.otilm.core.model.ScheduledTaskResult;
import com.otilm.core.model.auth.ResourceAction;
import com.otilm.core.oid.OidHandler;
import com.otilm.core.service.v2.ClientOperationInternalService;
import com.otilm.core.tasks.ScheduledJobInfo;
import com.otilm.core.tasks.UpdateIntuneRevocationRequestsTask;
import com.otilm.core.util.AuthHelper;
import com.otilm.core.util.AuthServiceWireMockStubs;
import com.otilm.core.util.BaseSpringBootTest;
import com.otilm.core.util.LoopbackWireMock;
import com.otilm.core.util.PlatformX500NameStyle;
import com.otilm.core.util.SecretLeakProbe;
import com.otilm.core.util.builders.AuthorityFixtures;
import jakarta.persistence.EntityManagerFactory;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.stream.Stream;
import javax.security.auth.x500.X500Principal;
import org.bouncycastle.asn1.x500.X500Name;
import org.hibernate.engine.spi.SessionImplementor;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.mockito.ArgumentCaptor;
import org.mockito.MockedConstruction;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.jms.core.JmsTemplate;
import org.springframework.jms.core.MessagePostProcessor;
import org.springframework.orm.jpa.EntityManagerHolder;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import org.springframework.transaction.support.TransactionTemplate;

import static com.otilm.core.util.builders.CertificateBuilder.aCertificate;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.tuple;
import static org.junit.jupiter.api.Named.named;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockConstruction;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class UpdateIntuneRevocationRequestsTaskITest extends BaseSpringBootTest {

    private static final String SECRET_THE_AUTHORITY_ECHOED = "password=ra-profile-secret";

    private static final String ISSUER_DN = "CN=Intune Test CA,O=Test";
    private static final String SERIAL_NUMBER = "1a2b3c";
    private static final String REVOKE_ATTRIBUTES_PATH = "/v2/authorityProvider/authorities/[^/]+/certificates/revoke/attributes";

    @Autowired
    private UpdateIntuneRevocationRequestsTask task;
    @Autowired
    private ClientOperationInternalService clientOperationService;
    @Autowired
    private PlatformTransactionManager transactionManager;
    @Autowired
    private EntityManagerFactory entityManagerFactory;
    @Autowired
    private JmsTemplate jmsTemplate;
    @Autowired
    private ScepProfileRepository scepProfileRepository;
    @Autowired
    private CertificateRepository certificateRepository;
    @Autowired
    private ConnectorRepository connectorRepository;
    @Autowired
    private FunctionGroupRepository functionGroupRepository;
    @Autowired
    private Connector2FunctionGroupRepository connector2FunctionGroupRepository;
    @Autowired
    private AuthorityInstanceReferenceRepository authorityInstanceReferenceRepository;
    @Autowired
    private RaProfileRepository raProfileRepository;
    @Autowired
    private ConnectorInterfaceRepository connectorInterfaceRepository;

    private WireMockServer authService;
    private WireMockServer authority;
    private X509CertificateEntity certificate;

    @BeforeEach
    void createIntuneProfileAndRevocableCertificate() {
        authService = AuthServiceWireMockStubs.startImpersonating(UUID.randomUUID(), AuthHelper.SCEP_USERNAME);
        authority = LoopbackWireMock.start();

        ScepProfile scepProfile = new ScepProfile();
        scepProfile.setName("intune-scep-profile");
        scepProfile.setIntuneEnabled(true);
        scepProfile.setIntuneTenant("tenant");
        scepProfile.setIntuneApplicationId("application");
        scepProfile.setIntuneApplicationKey("key");
        scepProfileRepository.save(scepProfile);

        var repositories = new AuthorityFixtures.Repos(connectorRepository, functionGroupRepository,
                connector2FunctionGroupRepository, authorityInstanceReferenceRepository, raProfileRepository,
                connectorInterfaceRepository);
        var fixture = AuthorityFixtures.v2Authority(repositories, authority, null);
        certificate = aCertificate()
                .withSerialNumber(SERIAL_NUMBER)
                .withIssuerDn(ISSUER_DN)
                .withIssuerDnNormalized(normalizeIssuerDn(ISSUER_DN))
                .withState(CertificateState.ISSUED)
                .withValidationStatus(CertificateValidationStatus.VALID)
                .withRaProfile(fixture.raProfile())
                .build();
        certificateRepository.save(certificate);
    }

    @AfterEach
    void stopStubsAndRestoreCollaborators() {
        task.setClientOperationService(clientOperationService);
        authority.stop();
        authService.stop();
    }

    @Test
    void revokesTheRequestedCertificateOutsideATransaction_whenIntuneRequestsItsRevocation() throws Exception {
        // given
        var revoking = mock(ClientOperationInternalService.class);
        List<Boolean> transactionActiveWhenRevoking = new ArrayList<>();
        List<String> revokedCertificates = new ArrayList<>();
        doAnswer(invocation -> {
            transactionActiveWhenRevoking.add(TransactionSynchronizationManager.isActualTransactionActive());
            revokedCertificates.add(invocation.getArgument(2));
            return null;
        }).when(revoking).revokeCertificate(any(), any(), any(), any());
        task.setClientOperationService(revoking);

        // when
        try (MockedConstruction<IntuneRevocationClient> ignored = mockIntuneRequestingRevocationOfTheCertificate()) {
            performJobAsTheSchedulerRunsIt();
        }

        // then
        assertThat(transactionActiveWhenRevoking).containsExactly(false);
        assertThat(revokedCertificates).containsExactly(certificate.getUuid().toString());
    }

    @Test
    void reportsTheRevocationToIntuneAsSucceeded_whenTheRevokeIsQueued() throws Exception {
        // given
        stubRevokeAttributesAccepted();

        // when
        ScheduledTaskResult result;
        List<CARevocationResult> uploaded;
        try (MockedConstruction<IntuneRevocationClient> intune = mockIntuneRequestingRevocationOfTheCertificate()) {
            result = performJobAsTheSchedulerRunsIt();
            uploaded = captureUploadedResults(intune.constructed().getFirst());
        }

        // then
        assertThat(result.getStatus()).isEqualTo(SchedulerJobExecutionStatus.SUCCESS);
        assertThat(uploaded).singleElement().satisfies(revocation -> assertThat(revocation.succeeded).isTrue());
        assertThat(captureQueuedActions()).singleElement().isInstanceOfSatisfying(ActionMessage.class, action -> {
            assertThat(action.getResourceAction()).isEqualTo(ResourceAction.REVOKE);
            assertThat(action.getResourceUuid()).isEqualTo(certificate.getUuid());
        });
    }

    @Test
    void reportsTheRevocationToIntuneAsSucceeded_whenTheRevokedCertificateLostItsRaProfile() throws Exception {
        // given
        var revokedBeforeTheRequest = CertificateState.REVOKED;
        RaProfile deletedRaProfile = null;
        certificate.setState(revokedBeforeTheRequest);
        certificate.setRaProfile(deletedRaProfile);
        certificateRepository.save(certificate);

        // when
        List<CARevocationResult> uploaded;
        try (MockedConstruction<IntuneRevocationClient> intune = mockIntuneRequestingRevocationOfTheCertificate()) {
            performJobAsTheSchedulerRunsIt();
            uploaded = captureUploadedResults(intune.constructed().getFirst());
        }

        // then
        assertThat(uploaded).singleElement().satisfies(revocation -> assertThat(revocation.succeeded).isTrue());
    }

    @Test
    void refusesTheRevocationAsNotRetryable_whenTheCertificateHasNoRaProfile() throws Exception {
        // given
        RaProfile deletedRaProfile = null;
        certificate.setRaProfile(deletedRaProfile);
        certificateRepository.save(certificate);

        // when
        List<CARevocationResult> uploaded;
        try (MockedConstruction<IntuneRevocationClient> intune = mockIntuneRequestingRevocationOfTheCertificate()) {
            performJobAsTheSchedulerRunsIt();
            uploaded = captureUploadedResults(intune.constructed().getFirst());
        }

        // then
        assertThat(uploaded).singleElement().satisfies(revocation -> {
            assertThat(revocation.succeeded).isFalse();
            assertThat(revocation.errorCode).isEqualTo(CARequestErrorCodes.NonRetryableServiceException.Value);
            assertThat(revocation.errorMessage).isEqualTo("Certificate has no RA profile");
        });
        verify(jmsTemplate, never()).convertAndSend(anyString(), any(Object.class), any(MessagePostProcessor.class));
    }

    @Test
    void reportsAFixedRetryableFailureToIntune_whenTheRevocationFailsUnexpectedly() throws Exception {
        // given
        var internalDetail = "duplicate key value violates unique constraint \"attribute_definition_pkey\"";
        failRevocationsWith(new IllegalStateException(internalDetail));

        // when
        List<CARevocationResult> uploaded;
        try (MockedConstruction<IntuneRevocationClient> intune = mockIntuneRequestingRevocationOfTheCertificate()) {
            performJobAsTheSchedulerRunsIt();
            uploaded = captureUploadedResults(intune.constructed().getFirst());
        }

        // then
        assertThat(uploaded).singleElement().satisfies(revocation -> {
            assertThat(revocation.errorCode).isEqualTo(CARequestErrorCodes.RetryableServiceException.Value);
            assertThat(revocation.errorMessage)
                    .isEqualTo("Failed to revoke certificate")
                    .doesNotContain(internalDetail);
        });
    }

    @Test
    void reportsAFixedRetryableFailureToIntune_whenTheAuthorityFails() throws Exception {
        // given
        var connectorDetail = "POST https://ca.internal:8443/ejbca/ws returned 500";
        failRevocationsWith(new ConnectorClientException(connectorDetail, HttpStatus.INTERNAL_SERVER_ERROR));

        // when
        List<CARevocationResult> uploaded;
        try (MockedConstruction<IntuneRevocationClient> intune = mockIntuneRequestingRevocationOfTheCertificate()) {
            performJobAsTheSchedulerRunsIt();
            uploaded = captureUploadedResults(intune.constructed().getFirst());
        }

        // then
        assertThat(uploaded).singleElement().satisfies(revocation -> {
            assertThat(revocation.errorCode).isEqualTo(CARequestErrorCodes.RetryableServiceException.Value);
            assertThat(revocation.errorMessage)
                    .isEqualTo("The authority could not revoke the certificate")
                    .doesNotContain(connectorDetail);
        });
    }

    @ParameterizedTest
    @MethodSource("failuresEchoingTheAuthoritysSecret")
    void logsTheFailureWithoutTheAuthoritysText_whenTheAuthorityFails(Exception failureEchoingTheSecret)
            throws Exception {
        // given
        var secretTheAuthorityEchoed = SECRET_THE_AUTHORITY_ECHOED;
        failRevocationsWith(failureEchoingTheSecret);

        // when
        List<String> logged;
        try (SecretLeakProbe probe = SecretLeakProbe.capture();
                MockedConstruction<IntuneRevocationClient> ignored = mockIntuneRequestingRevocationOfTheCertificate()) {
            performJobAsTheSchedulerRunsIt();
            logged = probe.logged();
        }

        // then
        assertThat(logged).anyMatch(line -> line.contains("Failed to revoke certificate for Intune request"));
        SecretLeakProbe.assertNoneReveals(logged, secretTheAuthorityEchoed);
    }

    @Test
    void refusesTheRevocationAsNotRetryable_whenTheRaProfileHasNoAuthority() throws Exception {
        // given
        var raProfileWithoutAuthority = new RaProfile();
        raProfileWithoutAuthority.setName("ra-profile-without-authority");
        raProfileWithoutAuthority.setEnabled(true);
        certificate.setRaProfile(raProfileRepository.save(raProfileWithoutAuthority));
        certificateRepository.save(certificate);

        // when
        List<CARevocationResult> uploaded;
        try (MockedConstruction<IntuneRevocationClient> intune = mockIntuneRequestingRevocationOfTheCertificate()) {
            performJobAsTheSchedulerRunsIt();
            uploaded = captureUploadedResults(intune.constructed().getFirst());
        }

        // then
        assertThat(uploaded).singleElement().satisfies(revocation -> {
            assertThat(revocation.succeeded).isFalse();
            assertThat(revocation.errorCode).isEqualTo(CARequestErrorCodes.NonRetryableServiceException.Value);
            assertThat(revocation.errorMessage).isEqualTo("The RA profile of the certificate has no authority");
        });
        verify(jmsTemplate, never()).convertAndSend(anyString(), any(Object.class), any(MessagePostProcessor.class));
    }

    @Test
    void reportsAFixedRetryableFailureToIntune_whenAValidationRefusesTheRevocation() throws Exception {
        // given — a connector's 422 arrives as the same exception type as the platform's own refusal
        var connectorWords = "attribute 'token' rejected by https://ca.internal:8443";
        failRevocationsWith(new ValidationException(connectorWords));

        // when
        List<CARevocationResult> uploaded;
        try (MockedConstruction<IntuneRevocationClient> intune = mockIntuneRequestingRevocationOfTheCertificate()) {
            performJobAsTheSchedulerRunsIt();
            uploaded = captureUploadedResults(intune.constructed().getFirst());
        }

        // then
        assertThat(uploaded).singleElement().satisfies(revocation -> {
            assertThat(revocation.errorCode).isEqualTo(CARequestErrorCodes.RetryableServiceException.Value);
            assertThat(revocation.errorMessage)
                    .isEqualTo("Failed to revoke certificate")
                    .doesNotContain(connectorWords);
        });
    }

    @Test
    void logsTheCertificateItConcerns_whenThePlatformRefusesTheRevocation() throws Exception {
        // given — the refusal's own text is redacted, as a connector's 422 has the same type
        failRevocationsWith(new ValidationException("Cannot revoke certificate in state Pending revoke"));

        // when
        List<String> logged;
        try (SecretLeakProbe probe = SecretLeakProbe.capture();
                MockedConstruction<IntuneRevocationClient> ignored = mockIntuneRequestingRevocationOfTheCertificate()) {
            performJobAsTheSchedulerRunsIt();
            logged = probe.logged();
        }

        // then
        assertThat(logged)
                .anyMatch(line -> line.contains("Failed to revoke certificate for Intune request")
                        && line.contains("certificate=" + certificate.getUuid())
                        && line.contains("state=" + certificate.getState())
                        && line.contains("raProfile=" + certificate.getRaProfileUuid()));
    }

    @Test
    void reportsARetryableFailureToIntune_whenTheRevocationRaisesNotFound() throws Exception {
        // given — the certificate is in the inventory; something the revocation needs is not
        failRevocationsWith(new NotFoundException("Legacy authority connector not found"));

        // when
        List<CARevocationResult> uploaded;
        try (MockedConstruction<IntuneRevocationClient> intune = mockIntuneRequestingRevocationOfTheCertificate()) {
            performJobAsTheSchedulerRunsIt();
            uploaded = captureUploadedResults(intune.constructed().getFirst());
        }

        // then
        assertThat(uploaded)
                .singleElement()
                .satisfies(revocation -> assertThat(revocation.errorCode)
                        .isEqualTo(CARequestErrorCodes.RetryableServiceException.Value));
    }

    @Test
    void revokesTheNextCertificate_whenAnEarlierOneIsNotInTheInventory() throws Exception {
        // given
        var notInInventory = new CARevocationRequest("unknown-context", "ffff", ISSUER_DN, null);
        var inInventory = new CARevocationRequest("known-context", SERIAL_NUMBER, ISSUER_DN, null);
        var revoking = mock(ClientOperationInternalService.class);
        task.setClientOperationService(revoking);

        // when
        List<CARevocationResult> uploaded;
        try (MockedConstruction<IntuneRevocationClient> intune = mockIntuneRequestingRevocationOf(notInInventory,
                inInventory)) {
            performJobAsTheSchedulerRunsIt();
            uploaded = captureUploadedResults(intune.constructed().getFirst());
        }

        // then
        assertThat(uploaded)
                .extracting(revocation -> revocation.requestContext, revocation -> revocation.errorCode)
                .containsExactly(tuple("unknown-context", CARequestErrorCodes.CertificateNotFoundError.Value),
                        tuple("known-context", CARequestErrorCodes.None.Value));
        verify(revoking).revokeCertificate(any(), any(), eq(certificate.getUuid().toString()), any());
    }

    @Test
    void holdsNoConnectionOfTheRun_whenItUploadsTheResults() {
        // given
        var revokedBeforeTheRequest = CertificateState.REVOKED;
        certificate.setState(revokedBeforeTheRequest);
        certificateRepository.save(certificate);
        var revocationRequest = new CARevocationRequest("request-context", SERIAL_NUMBER, ISSUER_DN, null);
        List<Boolean> runConnectedWhileUploading = new ArrayList<>();

        // when
        try (MockedConstruction<IntuneRevocationClient> ignored = mockConstruction(IntuneRevocationClient.class,
                (client, context) -> {
                    when(client.DownloadCARevocationRequests(anyString(), anyInt(), any()))
                            .thenReturn(List.of(revocationRequest));
                    doAnswer(invocation -> runConnectedWhileUploading.add(isRunEntityManagerConnected()))
                            .when(client)
                            .UploadRevocationResults(anyString(), any());
                })) {
            performJobAsTheSchedulerRunsIt();
        }

        // then
        assertThat(runConnectedWhileUploading).containsExactly(false);
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static Stream<Arguments> failuresEchoingTheAuthoritysSecret() {
        var refusal = new ConnectorClientException("Refused: " + SECRET_THE_AUTHORITY_ECHOED,
                HttpStatus.INTERNAL_SERVER_ERROR);
        var unparsableAnswer = new IllegalStateException(
                new JsonParseException(null, "Unexpected token in: " + SECRET_THE_AUTHORITY_ECHOED));
        return Stream
                .of(Arguments.of(named("the authority's refusal", refusal)),
                        Arguments.of(named("an answer Jackson could not parse, wrapped", unparsableAnswer)));
    }

    /** Runs the job as {@code SchedulerListener} does: in a scope that holds an EntityManager but no transaction. */
    private ScheduledTaskResult performJobAsTheSchedulerRunsIt() {
        var schedulerScope = new TransactionTemplate(transactionManager);
        schedulerScope.setPropagationBehavior(TransactionDefinition.PROPAGATION_NOT_SUPPORTED);
        return schedulerScope
                .execute(status -> task.performJob(new ScheduledJobInfo("updateIntuneRevocationRequestsJob"), null));
    }

    /** Whether the run's EntityManager, if it bound one, holds a pooled connection. */
    private boolean isRunEntityManagerConnected() {
        var runEntityManager = (EntityManagerHolder) TransactionSynchronizationManager
                .getResource(entityManagerFactory);
        return runEntityManager != null && runEntityManager
                .getEntityManager()
                .unwrap(SessionImplementor.class)
                .getJdbcCoordinator()
                .getLogicalConnection()
                .isPhysicallyConnected();
    }

    private void failRevocationsWith(Exception failure) throws Exception {
        var revoking = mock(ClientOperationInternalService.class);
        doThrow(failure).when(revoking).revokeCertificate(any(), any(), any(), any());
        task.setClientOperationService(revoking);
    }

    private void stubRevokeAttributesAccepted() {
        authority
                .stubFor(WireMock
                        .get(WireMock.urlPathMatching(REVOKE_ATTRIBUTES_PATH))
                        .willReturn(WireMock.okJson("[]")));
        authority
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching(REVOKE_ATTRIBUTES_PATH + "/validate"))
                        .willReturn(WireMock.okJson("true")));
    }

    private List<Object> captureQueuedActions() {
        ArgumentCaptor<Object> sent = ArgumentCaptor.forClass(Object.class);
        verify(jmsTemplate).convertAndSend(anyString(), sent.capture(), any(MessagePostProcessor.class));
        return sent.getAllValues();
    }

    private static MockedConstruction<IntuneRevocationClient> mockIntuneRequestingRevocationOfTheCertificate() {
        return mockIntuneRequestingRevocationOf(
                new CARevocationRequest("request-context", SERIAL_NUMBER, ISSUER_DN, null));
    }

    private static MockedConstruction<IntuneRevocationClient> mockIntuneRequestingRevocationOf(
            CARevocationRequest... revocationRequests) {
        return mockConstruction(IntuneRevocationClient.class,
                (client, context) -> when(client.DownloadCARevocationRequests(anyString(), anyInt(), any()))
                        .thenReturn(List.of(revocationRequests)));
    }

    @SuppressWarnings("unchecked")
    private static List<CARevocationResult> captureUploadedResults(IntuneRevocationClient client) throws Exception {
        ArgumentCaptor<List<CARevocationResult>> results = ArgumentCaptor.forClass(List.class);
        verify(client).UploadRevocationResults(anyString(), results.capture());
        return results.getValue();
    }

    /** Normalizes the issuer as the task does before looking the certificate up. */
    private static String normalizeIssuerDn(String issuerDn) {
        byte[] encodedIssuer = new X500Principal(issuerDn, OidHandler.getCodeToOidMap()).getEncoded();
        return X500Name.getInstance(new PlatformX500NameStyle(true), encodedIssuer).toString();
    }
}
