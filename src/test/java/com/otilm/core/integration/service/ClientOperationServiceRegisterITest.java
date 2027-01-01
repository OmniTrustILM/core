package com.otilm.core.integration.service;

import com.otilm.api.exception.AttributeException;
import com.otilm.api.exception.CertificateOperationException;
import com.otilm.api.exception.ConnectorException;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.exception.ValidationError;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.client.attribute.RequestAttribute;
import com.otilm.api.model.client.attribute.RequestAttributeV3;
import com.otilm.api.model.client.connector.v2.ConnectorVersion;
import com.otilm.api.model.client.connector.v2.FeatureFlag;
import com.otilm.api.model.common.NameAndUuidDto;
import com.otilm.api.model.common.attribute.common.AttributeType;
import com.otilm.api.model.common.attribute.common.MetadataAttribute;
import com.otilm.api.model.common.attribute.common.content.AttributeContentType;
import com.otilm.api.model.common.attribute.v2.MetadataAttributeV2;
import com.otilm.api.model.common.attribute.v2.content.StringAttributeContentV2;
import com.otilm.api.model.common.attribute.v3.DataAttributeV3;
import com.otilm.api.model.common.attribute.v3.content.BaseAttributeContentV3;
import com.otilm.api.model.common.attribute.v3.content.StringAttributeContentV3;
import com.otilm.api.model.common.attribute.v3.mapping.FieldMapping;
import com.otilm.api.model.common.attribute.v3.mapping.FieldType;
import com.otilm.api.model.common.attribute.v3.mapping.SanMappedField;
import com.otilm.api.model.connector.v3.certificate.CertificateExtension;
import com.otilm.api.model.connector.v3.certificate.X509RequestContent;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.auth.UserDetailDto;
import com.otilm.api.model.core.certificate.CertificateEvent;
import com.otilm.api.model.core.certificate.CertificateEventStatus;
import com.otilm.api.model.core.certificate.CertificateRelationType;
import com.otilm.api.model.core.certificate.CertificateState;
import com.otilm.api.model.core.certificate.CertificateType;
import com.otilm.api.model.core.certificate.GeneralNameType;
import com.otilm.api.model.core.certificate.X509CertificateDetail;
import com.otilm.api.model.core.compliance.ComplianceStatus;
import com.otilm.api.model.core.connector.ConnectorStatus;
import com.otilm.api.model.core.enums.CertificateRequestFormat;
import com.otilm.api.model.core.logging.enums.AuthMethod;
import com.otilm.api.model.core.other.ResourceEvent;
import com.otilm.api.model.core.raprofile.AttributeSetMergeMode;
import com.otilm.api.model.core.raprofile.RaProfileCertificateRequestAttributesUpdateDto;
import com.otilm.api.model.core.settings.PlatformSettingsDto;
import com.otilm.api.model.core.settings.SettingsSection;
import com.otilm.api.model.core.v2.AvailableOperationsDto;
import com.otilm.api.model.core.v2.CertificateOperationKind;
import com.otilm.api.model.core.v2.ClientCertificateDataResponseDto;
import com.otilm.api.model.core.v2.ClientCertificateIssueRequestDto;
import com.otilm.api.model.core.v2.ClientCertificateRegistrationDto;
import com.otilm.api.model.core.v2.ClientCertificateRekeyRequestDto;
import com.otilm.api.model.core.v2.ClientCertificateRenewRequestDto;
import com.otilm.api.model.core.v2.OperationSupport;
import com.otilm.core.attribute.CsrAttributes;
import com.otilm.core.attribute.engine.AttributeEngine;
import com.otilm.core.attribute.engine.AttributeOperation;
import com.otilm.core.attribute.engine.records.ObjectAttributeContentInfo;
import com.otilm.core.certificate.request.IssuanceDefinitionResolver;
import com.otilm.core.certificate.type.AuthorityCertificateTypes;
import com.otilm.core.dao.entity.AuthorityInstanceReference;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.entity.CertificateContent;
import com.otilm.core.dao.entity.CertificateEventHistory;
import com.otilm.core.dao.entity.CertificateRegistration;
import com.otilm.core.dao.entity.CertificateRegistrationAuthorization;
import com.otilm.core.dao.entity.CertificateRelation;
import com.otilm.core.dao.entity.CertificateRequestEntity;
import com.otilm.core.dao.entity.Connector;
import com.otilm.core.dao.entity.Group;
import com.otilm.core.dao.entity.RaProfile;
import com.otilm.core.dao.entity.RegistrationState;
import com.otilm.core.dao.entity.X509CertificateEntity;
import com.otilm.core.dao.repository.AuthorityInstanceReferenceRepository;
import com.otilm.core.dao.repository.CertificateContentRepository;
import com.otilm.core.dao.repository.CertificateEventHistoryRepository;
import com.otilm.core.dao.repository.CertificateRegistrationAuthorizationRepository;
import com.otilm.core.dao.repository.CertificateRegistrationRepository;
import com.otilm.core.dao.repository.CertificateRelationRepository;
import com.otilm.core.dao.repository.CertificateRepository;
import com.otilm.core.dao.repository.CertificateRequestRepository;
import com.otilm.core.dao.repository.ComplianceProfileAssociationRepository;
import com.otilm.core.dao.repository.ComplianceProfileRepository;
import com.otilm.core.dao.repository.ConnectorRepository;
import com.otilm.core.dao.repository.GroupRepository;
import com.otilm.core.dao.repository.RaProfileRepository;
import com.otilm.core.exception.ConnectorAcceptedButLocalFailureException;
import com.otilm.core.messaging.jms.producers.ActionProducer;
import com.otilm.core.messaging.jms.producers.EventProducer;
import com.otilm.core.messaging.model.EventMessage;
import com.otilm.core.model.auth.ResourceAction;
import com.otilm.core.security.authn.PlatformAuthenticationToken;
import com.otilm.core.security.authn.PlatformUserDetails;
import com.otilm.core.security.authn.client.AuthenticationInfo;
import com.otilm.core.security.authn.client.UserManagementApiClient;
import com.otilm.core.security.authz.SecuredParentUUID;
import com.otilm.core.security.authz.SecuredUUID;
import com.otilm.core.service.CertificateExternalService;
import com.otilm.core.service.CertificateInternalService;
import com.otilm.core.service.RaProfileCertificateRequestAttributeService;
import com.otilm.core.service.ResourceObjectAssociationService;
import com.otilm.core.service.SettingExternalService;
import com.otilm.core.service.handler.ConnectorCapabilityService;
import com.otilm.core.service.handler.authority.AdapterOperationResult;
import com.otilm.core.service.handler.authority.AsyncOperationCapability;
import com.otilm.core.service.handler.authority.AuthorityProviderAdapter;
import com.otilm.core.service.handler.authority.AuthorityProviderAdapterFactory;
import com.otilm.core.service.handler.authority.CertificateOperation;
import com.otilm.core.service.handler.authority.RegisterCapability;
import com.otilm.core.service.registration.RegistrationChallengeStore;
import com.otilm.core.service.v2.ClientOperationExternalService;
import com.otilm.core.service.v2.ClientOperationInternalService;
import com.otilm.core.service.writer.registration.CertificateRegistrationAuthorizationWriter;
import com.otilm.core.service.writer.registration.CertificateRegistrationWriter;
import com.otilm.core.service.writer.statuspoll.CertificateStatusPollWriter;
import com.otilm.core.settings.SettingsCache;
import com.otilm.core.util.AuthHelper;
import com.otilm.core.util.BaseSpringBootTest;
import com.otilm.core.util.CertificateTestUtil;
import com.otilm.core.util.CertificateUtil;
import com.otilm.core.util.EstCsrFixtures;
import com.otilm.core.util.builders.CertificateRequestEntityBuilder;
import com.otilm.core.util.builders.ComplianceProfileFixtures;
import com.otilm.core.util.seeders.CertificateRequestPolicySeeder;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.time.OffsetDateTime;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.ExtensionsGenerator;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.mockito.ArgumentCaptor;
import org.mockito.Mockito;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;

import static com.otilm.core.util.builders.CertificateBuilder.aCertificate;
import static com.otilm.core.util.builders.DataAttributeV3Builder.aDataAttribute;
import static com.otilm.core.util.builders.MappedDataAttributeV3Builder.aMappedDataAttribute;
import static com.otilm.core.util.builders.RequestAttributeV3Builder.aCustomAttribute;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Service-level coverage for the v3 register flow. The authority adapter is mocked so the test drives each branch (sync
 * 200 / async 202 / connector failure / unsupported authority) and asserts the orchestration the service owns —
 * placeholder creation, state-machine transitions and poll scheduling. The real adapter + v3 wire contract are covered
 * by {@code AuthorityProviderV3AdapterTest}; the full connector round-trip is deferred to the v3 integration suite.
 */
@SpringBootTest
class ClientOperationServiceRegisterITest extends BaseSpringBootTest {

    @Autowired
    private ClientOperationExternalService clientOperationService;
    @Autowired
    private ClientOperationInternalService clientOperationInternalService;
    @Autowired
    private CertificateInternalService certificateService;
    @Autowired
    private CertificateExternalService certificateExternalService;
    @Autowired
    private CertificateRepository certificateRepository;
    @Autowired
    private RaProfileRepository raProfileRepository;
    @Autowired
    private AuthorityInstanceReferenceRepository authorityInstanceReferenceRepository;
    @Autowired
    private ConnectorRepository connectorRepository;
    @Autowired
    private CertificateRegistrationRepository registrationRepository;
    @Autowired
    private CertificateRegistrationAuthorizationRepository authorizationRepository;
    @Autowired
    private CertificateRelationRepository certificateRelationRepository;
    @Autowired
    private CertificateContentRepository certificateContentRepository;
    @Autowired
    private CertificateEventHistoryRepository eventHistoryRepository;
    @Autowired
    private CertificateRequestRepository certificateRequestRepository;
    @Autowired
    private ComplianceProfileRepository complianceProfileRepository;
    @Autowired
    private ComplianceProfileAssociationRepository complianceProfileAssociationRepository;
    @Autowired
    private CertificateRequestPolicySeeder requestPolicies;
    // Spied so most tests exercise the real copy while the compensation tests stub copyToSuccessor to fail.
    @MockitoSpyBean
    private CertificateRegistrationAuthorizationWriter registrationAuthorizationWriter;
    @Autowired
    private SettingsCache settingsCache;
    @Autowired
    private SettingExternalService settingService;
    // Spied so most tests use real encryption/verification while one test stubs store() to drive the
    // local-authorization-failure arc.
    @MockitoSpyBean
    private RegistrationChallengeStore registrationChallengeStore;
    // Spied (not mocked) so the binding really persists; individual tests stub failures to drive the
    // post-acceptance divergence branch.
    @MockitoSpyBean
    private CertificateRegistrationWriter registrationWriter;
    @MockitoBean
    private AuthorityProviderAdapterFactory adapterFactory;
    // the adapters here are mocks that report no certificate types, so the type check is taken out
    @MockitoBean
    private AuthorityCertificateTypes authorityCertificateTypes;

    // Mocked so the test verifies that an async registration schedules a REGISTER poll, without
    // depending on the poll row surviving the background sweep/listener (covered by the v3 integration suite).
    @MockitoBean
    private CertificateStatusPollWriter pollWriter;

    // Mocked so issue enqueue is a deterministic no-op (no async action processing during the test).
    @MockitoBean
    private ActionProducer actionProducer;

    // Mocked so the Certificate Registered event fire is a verifiable no-op (no JMS during the test).
    @MockitoBean
    private EventProducer eventProducer;

    // The service-layer capability gate (layer 2). Mocked here so each test controls advertisement
    // directly; the real flag-resolution logic is covered by ConnectorCapabilityServiceTest.
    @MockitoBean
    private ConnectorCapabilityService capabilityService;

    // Mocked so registerPersistsConnectorMetadata can verify the metadata write rather than relying on the
    // real engine (whose failure persistRegistrationMeta swallows). Only that test passes a non-empty meta,
    // so the other register tests are unaffected.
    @MockitoBean
    private AttributeEngine attributeEngine;

    // Mocked so the structured-register test supplies canned issuance definitions without a connector round-trip;
    // the flat register tests never call resolve(), so the default no-op mock is inert for them.
    @MockitoBean
    private IssuanceDefinitionResolver issuanceDefinitionResolver;

    @Autowired
    private GroupRepository groupRepository;

    // The generic association service is the real bean, so setOwner/setGroups actually persist against the
    // placeholder; getOwner/getGroupUuids are then used to assert what registration stored.
    @Autowired
    private ResourceObjectAssociationService objectAssociationService;

    // Mocked so an explicit owner UUID resolves to a username without a live auth service (setOwner resolves the
    // owner's username through this client). The default-owner path uses the logged profile and never calls it.
    @MockitoBean
    private UserManagementApiClient userManagementApiClient;

    @Autowired
    private RaProfileCertificateRequestAttributeService requestAttributeService;

    @Autowired
    private PlatformTransactionManager transactionManager;

    private RaProfile raProfile;
    // Pre-computed secured UUIDs so each assertThrows lambda contains only the call under test.
    private SecuredParentUUID authorityParent;
    private SecuredUUID securedRaProfile;

    @BeforeEach
    void setUpRegistrationFixtures() {
        Connector connector = new Connector();
        connector.setUrl("http://localhost");
        connector.setVersion(ConnectorVersion.V1);
        connector.setStatus(ConnectorStatus.CONNECTED);
        connector = connectorRepository.save(connector);

        AuthorityInstanceReference authority = new AuthorityInstanceReference();
        authority.setAuthorityInstanceUuid("1");
        authority.setConnector(connector);
        authority = authorityInstanceReferenceRepository.save(authority);

        raProfile = new RaProfile();
        raProfile.setName("registerRaProfile");
        raProfile.setAuthorityInstanceReference(authority);
        raProfile.setAuthorityInstanceReferenceUuid(authority.getUuid());
        raProfile.setEnabled(true);
        raProfile = raProfileRepository.save(raProfile);
        authorityParent = SecuredParentUUID.fromUUID(raProfile.getAuthorityInstanceReferenceUuid());
        securedRaProfile = raProfile.getSecuredUuid();

        // Default: the authority advertises every flag, so capability-gated paths run. The gating
        // tests below re-stub a specific flag to false to assert the gate is consulted.
        when(capabilityService.supports(Mockito.any(AuthorityInstanceReference.class), Mockito.any())).thenReturn(true);
    }

    private ClientCertificateRegistrationDto registrationRequest() {
        ClientCertificateRegistrationDto request = new ClientCertificateRegistrationDto();
        request.setSubjectDn("CN=device-1,O=Acme");
        return request;
    }

    /** Mocks an adapter that supports registration and makes the factory return it. */
    private RegisterCapability registeringAdapter() {
        // Both capabilities, like the real v3 adapter — so an async-accepted registration actually schedules a poll.
        AuthorityProviderAdapter adapter = mock(AuthorityProviderAdapter.class,
                Mockito.withSettings().extraInterfaces(RegisterCapability.class, AsyncOperationCapability.class));
        when(adapterFactory.forAuthority(Mockito.any())).thenReturn(adapter);
        return (RegisterCapability) adapter;
    }

    private ClientCertificateDataResponseDto register() throws Exception {
        return clientOperationService.registerCertificate(authorityParent, securedRaProfile, registrationRequest());
    }

    @Test
    void syncRegistrationTransitionsToRegistered() throws Exception {
        when(registeringAdapter().register(Mockito.any(), Mockito.any(), Mockito.any()))
                .thenReturn(AdapterOperationResult.syncOk(null, null, CertificateType.X509));

        ClientCertificateDataResponseDto response = register();

        X509CertificateEntity cert = X509CertificateEntity
                .from(certificateRepository.findByUuid(UUID.fromString(response.getUuid())).orElseThrow());
        Assertions.assertEquals(CertificateState.REGISTERED, cert.getState());
    }

    @Test
    void asyncRegistrationStaysPendingAndSchedulesRegisterPoll() throws Exception {
        when(registeringAdapter().register(Mockito.any(), Mockito.any(), Mockito.any()))
                .thenReturn(AdapterOperationResult.asyncAccepted(null));

        ClientCertificateDataResponseDto response = register();

        UUID certUuid = UUID.fromString(response.getUuid());
        X509CertificateEntity cert = X509CertificateEntity
                .from(certificateRepository.findByUuid(certUuid).orElseThrow());
        Assertions.assertEquals(CertificateState.PENDING_REGISTRATION, cert.getState());
        verify(pollWriter).schedule(Mockito.eq(certUuid), Mockito.eq(CertificateOperation.REGISTER), Mockito.any());
    }

    @Test
    void unsupportedAuthorityCreatesPlatformLevelRegistration() throws Exception {
        // Adapter without RegisterCapability — i.e. a v2 authority. Pre-registration is still supported at the
        // platform level: the placeholder is created and reaches REGISTERED with no connector /register call.
        when(adapterFactory.forAuthority(Mockito.any())).thenReturn(mock(AuthorityProviderAdapter.class));

        ClientCertificateDataResponseDto response = register();

        X509CertificateEntity cert = X509CertificateEntity
                .from(certificateRepository.findByUuid(UUID.fromString(response.getUuid())).orElseThrow());
        Assertions.assertEquals(CertificateState.REGISTERED, cert.getState());
        Assertions.assertEquals(1, certificateRepository.count(), "the platform-level placeholder is persisted");
    }

    @Test
    void platformLevelPlaceholderEnqueuesIssueAction() throws Exception {
        // v2 authority: issuing a platform-level placeholder enqueues an ISSUE action. The async selection of the
        // plain vs register-bound path (on RegisterCapability / the binding row) is covered by the issue-dispatch
        // tests.
        when(adapterFactory.forAuthority(Mockito.any())).thenReturn(mock(AuthorityProviderAdapter.class));
        String certUuid = register().getUuid();

        ClientCertificateIssueRequestDto issueRequest = new ClientCertificateIssueRequestDto();
        issueRequest.setRequest(generateCsrBase64());
        clientOperationService.issueExistingCertificate(authorityParent, securedRaProfile, certUuid, issueRequest);

        verify(actionProducer).produceMessage(Mockito.argThat(m -> m.getResourceAction() == ResourceAction.ISSUE));
        Assertions
                .assertEquals(CertificateState.REGISTERED,
                        certificateRepository.findByUuid(UUID.fromString(certUuid)).orElseThrow().getState(),
                        "the placeholder stays REGISTERED until the async ISSUE action completes");
    }

    @Test
    void platformLevelRegistrationWithSecretCreatesAuthorizationAndFiresEvent() throws Exception {
        // Platform-level path (v2 authority) with a challenge: the authorization row is created ACTIVE and the
        // Certificate Registered event fires, exactly as on the connector-backed path.
        when(adapterFactory.forAuthority(Mockito.any())).thenReturn(mock(AuthorityProviderAdapter.class));
        ClientCertificateRegistrationDto request = registrationRequest();
        request.setAuthorizationSecret(CHALLENGE);

        ClientCertificateDataResponseDto response = clientOperationService
                .registerCertificate(authorityParent, securedRaProfile, request);

        UUID certUuid = UUID.fromString(response.getUuid());
        Assertions
                .assertEquals(CertificateState.REGISTERED,
                        certificateRepository.findByUuid(certUuid).orElseThrow().getState());
        CertificateRegistrationAuthorization auth = authorizationRepository
                .findByCertificateUuid(certUuid)
                .orElseThrow();
        Assertions.assertEquals(RegistrationState.ACTIVE, auth.getState());
        ArgumentCaptor<EventMessage> captor = ArgumentCaptor.forClass(EventMessage.class);
        verify(eventProducer).produceMessage(captor.capture());
        Assertions
                .assertEquals(ResourceEvent.CERTIFICATE_REGISTERED, captor.getValue().getEvent(),
                        "a challenge-protected platform-level pre-registration fires the Certificate Registered event");
    }

    @Test
    void issueExistingRejectsPresentedSecretWithoutAuthorization() throws Exception {
        // Registration WITHOUT a challenge: no authorization row exists, so a presented secret can never
        // verify — the completion must reject rather than fall back to the caller's permission.
        when(adapterFactory.forAuthority(Mockito.any())).thenReturn(mock(AuthorityProviderAdapter.class));
        String certUuid = clientOperationService
                .registerCertificate(authorityParent, securedRaProfile, registrationRequest())
                .getUuid();
        ClientCertificateIssueRequestDto issueRequest = new ClientCertificateIssueRequestDto();
        issueRequest.setRequest(generateCsrBase64());
        issueRequest.setAuthorizationSecret("presented-but-unverifiable");

        ValidationException ex = Assertions
                .assertThrows(ValidationException.class, () -> clientOperationService
                        .issueExistingCertificate(authorityParent, securedRaProfile, certUuid, issueRequest));

        Assertions.assertTrue(ex.getMessage().contains("no active registration authorization"), ex.getMessage());
        X509CertificateEntity cert = X509CertificateEntity
                .from(certificateRepository.findByUuid(UUID.fromString(certUuid)).orElseThrow());
        Assertions.assertNull(cert.getCertificateRequestUuid(), "no CSR is attached");
        verify(actionProducer, never()).produceMessage(Mockito.any());
    }

    @Test
    void issueExistingRejectsPresentedSecretOnClosedAuthorization() throws Exception {
        // The raced-away arc materialized: the authorization closed between a protocol match and the gate.
        // Even the previously-correct challenge must reject instead of completing via the permission fallback.
        AuthorityProviderAdapter adapter = mock(AuthorityProviderAdapter.class);
        when(adapterFactory.forAuthority(Mockito.any())).thenReturn(adapter);
        ClientCertificateRegistrationDto request = registrationRequest();
        request.setAuthorizationSecret(CHALLENGE);
        UUID certUuid = UUID
                .fromString(clientOperationService
                        .registerCertificate(authorityParent, securedRaProfile, request)
                        .getUuid());
        CertificateRegistrationAuthorization authorization = authorizationRepository
                .findByCertificateUuid(certUuid)
                .orElseThrow();
        authorization.setState(RegistrationState.CLOSED);
        authorizationRepository.save(authorization);
        ClientCertificateIssueRequestDto issueRequest = new ClientCertificateIssueRequestDto();
        issueRequest.setRequest(generateCsrBase64());
        issueRequest.setAuthorizationSecret(CHALLENGE);
        String certUuidText = certUuid.toString();

        ValidationException ex = Assertions
                .assertThrows(ValidationException.class, () -> clientOperationService
                        .issueExistingCertificate(authorityParent, securedRaProfile, certUuidText, issueRequest));

        Assertions.assertTrue(ex.getMessage().contains("no active registration authorization"), ex.getMessage());
        Assertions.assertNull(certificateRepository.findByUuid(certUuid).orElseThrow().getCertificateRequestUuid());
    }

    @Test
    void approvalRejectedRestoresPlatformLevelNoSecretPlaceholder() throws Exception {
        // A platform-level pre-registration with NO secret still carries a register->issue binding, so its issuance
        // approval rejection restores it to REGISTERED, symmetric with the connector-backed and secret cases.
        AuthorityProviderAdapter adapter = mock(AuthorityProviderAdapter.class);
        when(adapterFactory.forAuthority(Mockito.any())).thenReturn(adapter);
        UUID certUuid = UUID
                .fromString(clientOperationService
                        .registerCertificate(authorityParent, securedRaProfile, registrationRequest())
                        .getUuid());

        clientOperationInternalService.approvalCreatedAction(certUuid);
        clientOperationInternalService.issueCertificateRejectedAction(certUuid);

        Assertions
                .assertEquals(CertificateState.REGISTERED,
                        certificateRepository.findByUuid(certUuid).orElseThrow().getState(),
                        "a no-secret platform-level placeholder restores to REGISTERED on approval rejection");
        Assertions
                .assertEquals(0, authorizationRepository.count(),
                        "a no-secret flow carries no challenge authorization");
    }

    @Test
    void approvalRejectedRestoresPlatformLevelSecretPlaceholder() throws Exception {
        // A platform-level (no binding) secret-protected pre-registration must restore to REGISTERED on approval
        // rejection — identified by its challenge authorization — keeping the authorization ACTIVE for retry, the
        // same as a connector-backed placeholder (which is identified by its binding).
        when(adapterFactory.forAuthority(Mockito.any())).thenReturn(mock(AuthorityProviderAdapter.class));
        ClientCertificateRegistrationDto request = registrationRequest();
        request.setAuthorizationSecret(CHALLENGE);
        UUID certUuid = UUID
                .fromString(clientOperationService
                        .registerCertificate(authorityParent, securedRaProfile, request)
                        .getUuid());

        clientOperationInternalService.approvalCreatedAction(certUuid);
        Assertions
                .assertEquals(CertificateState.PENDING_APPROVAL,
                        certificateRepository.findByUuid(certUuid).orElseThrow().getState());

        clientOperationInternalService.issueCertificateRejectedAction(certUuid);

        Assertions
                .assertEquals(CertificateState.REGISTERED,
                        certificateRepository.findByUuid(certUuid).orElseThrow().getState(),
                        "a platform-level secret placeholder restores to REGISTERED on approval rejection");
        Assertions
                .assertEquals(RegistrationState.ACTIVE,
                        authorizationRepository.findByCertificateUuid(certUuid).orElseThrow().getState(),
                        "its challenge authorization stays ACTIVE for retry");
    }

    @Test
    void platformLevelRegistrationStoreFailureFailsPlaceholder() {
        // Platform-level path (v2 authority): a challenge-store failure must fail the placeholder (FAILED, not left
        // in PENDING_REGISTRATION) and leave no authorization, mirroring connectorFailureLeavesPlaceholderFailed.
        when(adapterFactory.forAuthority(Mockito.any())).thenReturn(mock(AuthorityProviderAdapter.class));
        doThrow(new IllegalStateException("challenge encryption failed"))
                .when(registrationChallengeStore)
                .store(Mockito.any(), Mockito.any());
        ClientCertificateRegistrationDto request = registrationRequest();
        request.setAuthorizationSecret(CHALLENGE);

        Assertions
                .assertThrows(IllegalStateException.class,
                        () -> clientOperationService.registerCertificate(authorityParent, securedRaProfile, request));

        List<Certificate> certs = certificateRepository.findAll();
        Assertions
                .assertEquals(1, certs.size(),
                        "the placeholder is created, then failed (positively covering the catch)");
        Assertions
                .assertEquals(CertificateState.FAILED, certs.get(0).getState(),
                        "a store failure fails the platform-level placeholder");
        Assertions.assertEquals(0, authorizationRepository.count(), "a store failure persists no authorization");
    }

    @Test
    void connectorFailureLeavesPlaceholderFailed() throws Exception {
        when(registeringAdapter().register(Mockito.any(), Mockito.any(), Mockito.any()))
                .thenThrow(new ConnectorException("upstream refused"));

        Assertions.assertThrows(ConnectorException.class, this::register);

        List<Certificate> certs = certificateRepository.findAll();
        Assertions.assertEquals(1, certs.size());
        Assertions.assertEquals(CertificateState.FAILED, certs.get(0).getState());
    }

    @Test
    void registerRuntimeFailureLeavesPlaceholderFailed() throws Exception {
        // A raw RuntimeException from register() is pre-acceptance per the RegisterCapability contract, so
        // the placeholder must be FAILED — not orphaned in PENDING_REGISTRATION with no transition.
        when(registeringAdapter().register(Mockito.any(), Mockito.any(), Mockito.any()))
                .thenThrow(new IllegalStateException("pre-acceptance failure"));

        Assertions.assertThrows(IllegalStateException.class, this::register);

        List<Certificate> certs = certificateRepository.findAll();
        Assertions.assertEquals(1, certs.size());
        Assertions.assertEquals(CertificateState.FAILED, certs.get(0).getState());
    }

    @Test
    void listAvailableOperationsForV2AuthorityExcludesRegisterAndAsync() throws Exception {
        when(adapterFactory.forAuthority(Mockito.any())).thenReturn(mock(AuthorityProviderAdapter.class)); // v2:
                                                                                                           // neither
                                                                                                           // register
                                                                                                           // nor async

        AvailableOperationsDto ops = listOperations();

        Assertions.assertFalse(operation(ops, CertificateOperationKind.REGISTER).isSupported());
        OperationSupport issue = operation(ops, CertificateOperationKind.ISSUE);
        Assertions.assertTrue(issue.isSupported());
        Assertions.assertFalse(issue.isAsyncSupported());
        Assertions.assertFalse(issue.isCancelSupported());
    }

    @Test
    void listAvailableOperationsForV3AuthoritySupportsRegisterAndAsync() throws Exception {
        AuthorityProviderAdapter adapter = mock(AuthorityProviderAdapter.class,
                Mockito.withSettings().extraInterfaces(RegisterCapability.class, AsyncOperationCapability.class));
        when(adapterFactory.forAuthority(Mockito.any())).thenReturn(adapter);

        OperationSupport register = operation(listOperations(), CertificateOperationKind.REGISTER);
        Assertions.assertTrue(register.isSupported());
        Assertions.assertTrue(register.isAsyncSupported());
        // Register cancel is not advertised — cancelling a PENDING_REGISTRATION cert is not implemented
        // (determineCancelTarget handles only PENDING_ISSUE / PENDING_REVOKE).
        Assertions.assertFalse(register.isCancelSupported());
    }

    @Test
    void registrationWithoutAdvertisedCapabilityCreatesPlatformLevelRegistration() throws Exception {
        // Adapter implements RegisterCapability but the authority does not advertise CERTIFICATE_REGISTRATION.
        // Pre-registration falls back to the platform level: REGISTERED with no connector /register call.
        RegisterCapability adapter = registeringAdapter();
        when(capabilityService
                .supports(Mockito.any(AuthorityInstanceReference.class),
                        Mockito.eq(FeatureFlag.CERTIFICATE_REGISTRATION)))
                .thenReturn(false);

        ClientCertificateDataResponseDto response = register();

        X509CertificateEntity cert = X509CertificateEntity
                .from(certificateRepository.findByUuid(UUID.fromString(response.getUuid())).orElseThrow());
        Assertions.assertEquals(CertificateState.REGISTERED, cert.getState());
        Assertions.assertEquals(1, certificateRepository.count());
        verify(adapter, never()).register(Mockito.any(), Mockito.any(), Mockito.any());
    }

    @Test
    void asyncRegistrationSkipsPollWhenStatusPollingNotAdvertised() throws Exception {
        // Registration is advertised (proceeds), but status polling is not — the cert is left PENDING
        // with no poll scheduled (manual / out-of-band completion).
        when(registeringAdapter().register(Mockito.any(), Mockito.any(), Mockito.any()))
                .thenReturn(AdapterOperationResult.asyncAccepted(null));
        when(capabilityService
                .supports(Mockito.any(AuthorityInstanceReference.class),
                        Mockito.eq(FeatureFlag.CERTIFICATE_STATUS_POLLING)))
                .thenReturn(false);

        ClientCertificateDataResponseDto response = register();

        X509CertificateEntity cert = X509CertificateEntity
                .from(certificateRepository.findByUuid(UUID.fromString(response.getUuid())).orElseThrow());
        Assertions.assertEquals(CertificateState.PENDING_REGISTRATION, cert.getState());
        verify(pollWriter, never()).schedule(Mockito.any(), Mockito.any(), Mockito.any());
    }

    @Test
    void listAvailableOperationsGatesRegisterAndAsyncOnAdvertisedFlags() throws Exception {
        // Adapter implements both capabilities (layer 1 passes for both), but neither flag is advertised
        // — listAvailableOperations must report REGISTER unsupported and issue async unsupported.
        registeringAdapter();
        when(capabilityService.supports(Mockito.any(AuthorityInstanceReference.class), Mockito.any()))
                .thenReturn(false);

        AvailableOperationsDto ops = listOperations();

        Assertions.assertFalse(operation(ops, CertificateOperationKind.REGISTER).isSupported());
        OperationSupport issue = operation(ops, CertificateOperationKind.ISSUE);
        Assertions.assertTrue(issue.isSupported());
        Assertions.assertFalse(issue.isAsyncSupported());
    }

    private AvailableOperationsDto listOperations() throws Exception {
        return clientOperationService.listAvailableOperations(authorityParent, securedRaProfile);
    }

    private OperationSupport operation(AvailableOperationsDto dto, CertificateOperationKind kind) {
        return dto.getOperations().stream().filter(o -> o.getOperation() == kind).findFirst().orElseThrow();
    }

    @Test
    void issueRegisteredCertificateWithoutCsrIsRejected() throws Exception {
        String certUuid = registerSyncRegistered();
        ClientCertificateIssueRequestDto noCsr = new ClientCertificateIssueRequestDto(); // request == null

        Assertions
                .assertThrows(ValidationException.class, () -> clientOperationService
                        .issueExistingCertificate(authorityParent, securedRaProfile, certUuid, noCsr));
    }

    @Test
    void attachesAPkcs10Request_whenTheFormatIsOmitted() throws Exception {
        // given
        String certUuid = registerSyncRegistered();
        ClientCertificateIssueRequestDto noFormat = new ClientCertificateIssueRequestDto();
        noFormat.setRequest(generateCsrBase64());

        // when
        clientOperationService.issueExistingCertificate(authorityParent, securedRaProfile, certUuid, noFormat);

        // then
        UUID requestUuid = certificateRepository
                .findByUuid(UUID.fromString(certUuid))
                .orElseThrow()
                .getCertificateRequestUuid();
        CertificateRequestEntity request = certificateRequestRepository.findByUuid(requestUuid).orElseThrow();
        assertThat(request.getCertificateRequestFormat()).isEqualTo(CertificateRequestFormat.PKCS10);
    }

    @Test
    void issueRequestedCertificateWithSuppliedCsrIsRejected() {
        X509CertificateEntity requested = aCertificate()
                .withState(CertificateState.REQUESTED)
                .withRaProfile(raProfile)
                .build();
        requested = certificateRepository.save(requested);
        String certUuid = requested.getUuid().toString();

        ClientCertificateIssueRequestDto withCsr = new ClientCertificateIssueRequestDto();
        withCsr.setRequest("a-csr-body"); // validation rejects before any parsing

        Assertions
                .assertThrows(ValidationException.class, () -> clientOperationService
                        .issueExistingCertificate(authorityParent, securedRaProfile, certUuid, withCsr));
    }

    @Test
    void queuesTheStoredRequest_whenTheSuppliedCsrIsBlank() throws Exception {
        // given
        CertificateRequestEntity stored = certificateRequestRepository
                .save(CertificateRequestEntityBuilder.aCertificateRequest().withContent(generateCsrBase64()).build());
        X509CertificateEntity requested = aCertificate()
                .withState(CertificateState.REQUESTED)
                .withRaProfile(raProfile)
                .withCertificateRequest(stored)
                .withCertificateRequestUuid(stored.getUuid())
                .build();
        requested = certificateRepository.save(requested);
        String certUuid = requested.getUuid().toString();
        ClientCertificateIssueRequestDto blank = new ClientCertificateIssueRequestDto();
        blank.setRequest("   ");

        // when
        clientOperationService.issueExistingCertificate(authorityParent, securedRaProfile, certUuid, blank);

        // then
        verify(actionProducer).produceMessage(Mockito.argThat(m -> m.getResourceAction() == ResourceAction.ISSUE));
    }

    @Test
    void refusesToQueueAnIssue_whenTheRequestedCertificateHasNoStoredRequest() {
        // given
        X509CertificateEntity requested = certificateRepository
                .save(aCertificate().withState(CertificateState.REQUESTED).withRaProfile(raProfile).build());
        String certUuid = requested.getUuid().toString();

        // when
        ThrowingCallable issue = () -> clientOperationService
                .issueExistingCertificate(authorityParent, securedRaProfile, certUuid, null);

        // then
        assertThatThrownBy(issue)
                .isInstanceOf(ValidationException.class)
                .hasMessageContaining("no certificate request");
        verify(actionProducer, never()).produceMessage(Mockito.any());
    }

    @Test
    void issueRegisteredCertificateAttachesOperatorCsr() throws Exception {
        String certUuid = registerSyncRegistered();
        ClientCertificateIssueRequestDto issueRequest = new ClientCertificateIssueRequestDto();
        issueRequest.setRequest(generateCsrBase64());

        clientOperationService.issueExistingCertificate(authorityParent, securedRaProfile, certUuid, issueRequest);

        X509CertificateEntity cert = X509CertificateEntity
                .from(certificateRepository.findByUuid(UUID.fromString(certUuid)).orElseThrow());
        Assertions
                .assertNotNull(cert.getCertificateRequest(),
                        "operator CSR should be attached to the registered placeholder");
        verify(actionProducer).produceMessage(Mockito.argThat(m -> m.getResourceAction() == ResourceAction.ISSUE));
    }

    @Test
    void issueRegisteredCertificateWithoutChallengeRequiresCreatePermission() throws Exception {
        // Completing a registered placeholder attaches the operator CSR and persists completion attributes — writes
        // that commit before the asynchronous ISSUE probe can deny. With no registration challenge standing in for
        // the authorization, the caller must hold CERTIFICATE CREATE.
        String certUuid = registerSyncRegistered();
        ClientCertificateIssueRequestDto issueRequest = new ClientCertificateIssueRequestDto();
        issueRequest.setRequest(generateCsrBase64());
        denyResourceAccess(Resource.CERTIFICATE, ResourceAction.CREATE);

        Assertions
                .assertThrows(AccessDeniedException.class, () -> clientOperationService
                        .issueExistingCertificate(authorityParent, securedRaProfile, certUuid, issueRequest));

        Assertions
                .assertNull(certificateRepository
                        .findByUuid(UUID.fromString(certUuid))
                        .orElseThrow()
                        .getCertificateRequestUuid(), "a denied completion must not attach the CSR");
        verify(actionProducer, never()).produceMessage(Mockito.any());
    }

    @Test
    void issuingTwoRegisteredCertsWithTheSameCsrStoresARequestForEach() throws Exception {
        // Each placeholder's request carries the compliance result checked for that placeholder's RA profile.
        String csr = generateCsrBase64();
        UUID first = UUID.fromString(registerSyncRegistered());
        UUID second = UUID.fromString(registerSyncRegistered());

        ClientCertificateIssueRequestDto req1 = new ClientCertificateIssueRequestDto();
        req1.setRequest(csr);
        clientOperationService.issueExistingCertificate(authorityParent, securedRaProfile, first.toString(), req1);
        ClientCertificateIssueRequestDto req2 = new ClientCertificateIssueRequestDto();
        req2.setRequest(csr);
        clientOperationService.issueExistingCertificate(authorityParent, securedRaProfile, second.toString(), req2);

        UUID firstReq = certificateRepository.findByUuid(first).orElseThrow().getCertificateRequestUuid();
        UUID secondReq = certificateRepository.findByUuid(second).orElseThrow().getCertificateRequestUuid();
        Assertions.assertNotNull(firstReq);
        Assertions.assertNotEquals(firstReq, secondReq);
    }

    @Test
    void throwsValidation_whenCertificateIsNotRegistered() throws Exception {
        // given — defense in depth: the public attach method refuses a certificate that is not REGISTERED
        X509CertificateEntity requested = aCertificate()
                .withState(CertificateState.REQUESTED)
                .withRaProfile(raProfile)
                .build();
        requested = certificateRepository.save(requested);
        UUID uuid = requested.getUuid();
        ClientCertificateIssueRequestDto req = new ClientCertificateIssueRequestDto();
        req.setRequest(generateCsrBase64());
        req.setFormat(CertificateRequestFormat.PKCS10);

        // when
        ThrowingCallable attach = () -> certificateService.addCertificateRequestToExisting(uuid, req);

        // then
        assertThatThrownBy(attach).isInstanceOf(ValidationException.class);
    }

    @Test
    void approvalCreatedTransitionsRegisteredCertToPendingApproval() throws Exception {
        // A registered placeholder issued under an issue-approval profile must enter PENDING_APPROVAL.
        UUID certUuid = UUID.fromString(registerSyncRegistered());
        clientOperationInternalService.approvalCreatedAction(certUuid);
        X509CertificateEntity cert = X509CertificateEntity
                .from(certificateRepository.findByUuid(certUuid).orElseThrow());
        Assertions.assertEquals(CertificateState.PENDING_APPROVAL, cert.getState());
    }

    @Test
    void registerWithNullRequestIsRejected() {
        // A missing registration body must surface a controlled ValidationException, not an NPE.
        Assertions
                .assertThrows(ValidationException.class,
                        () -> clientOperationService.registerCertificate(authorityParent, securedRaProfile, null));
    }

    @Test
    void registerStaysPendingWhenConnectorAcceptedButLocalFailureRaised() throws Exception {
        when(registeringAdapter().register(Mockito.any(), Mockito.any(), Mockito.any()))
                .thenThrow(new ConnectorAcceptedButLocalFailureException("accepted upstream, local step failed",
                        new RuntimeException("boom")));

        Assertions.assertThrows(ConnectorAcceptedButLocalFailureException.class, this::register);

        // State-divergence rule: the upstream registration was accepted, so the placeholder must NOT be rolled
        // back to FAILED — it stays PENDING_REGISTRATION for the poll or operator to reconcile.
        List<Certificate> certs = certificateRepository.findAll();
        Assertions.assertEquals(1, certs.size());
        Assertions.assertEquals(CertificateState.PENDING_REGISTRATION, certs.get(0).getState());
    }

    @Test
    void sanOnlyRegistrationReachesRegistered() throws Exception {
        when(registeringAdapter().register(Mockito.any(), Mockito.any(), Mockito.any()))
                .thenReturn(AdapterOperationResult.syncOk(null, null, CertificateType.X509));
        ClientCertificateRegistrationDto request = new ClientCertificateRegistrationDto();
        request.setSubjectAltName("DNS:device-1.example.com"); // subject carried entirely in the SAN, no subjectDn

        ClientCertificateDataResponseDto response = clientOperationService
                .registerCertificate(authorityParent, securedRaProfile, request);

        X509CertificateEntity cert = X509CertificateEntity
                .from(certificateRepository.findByUuid(UUID.fromString(response.getUuid())).orElseThrow());
        Assertions.assertEquals(CertificateState.REGISTERED, cert.getState());
    }

    @Test
    void issueExistingCertificateRejectsCertFromDifferentRaProfile() throws Exception {
        String certUuid = registerSyncRegistered(); // REGISTERED under raProfile

        RaProfile otherRaProfile = new RaProfile();
        otherRaProfile.setName("otherRaProfile");
        otherRaProfile.setAuthorityInstanceReferenceUuid(raProfile.getAuthorityInstanceReferenceUuid());
        otherRaProfile.setEnabled(true);
        otherRaProfile = raProfileRepository.save(otherRaProfile);

        ClientCertificateIssueRequestDto issueRequest = new ClientCertificateIssueRequestDto();
        issueRequest.setRequest("ignored-rejected-before-parse");
        SecuredParentUUID otherAuthority = SecuredParentUUID
                .fromUUID(otherRaProfile.getAuthorityInstanceReferenceUuid());
        SecuredUUID otherRa = otherRaProfile.getSecuredUuid();
        Assertions
                .assertThrows(ValidationException.class, () -> clientOperationService
                        .issueExistingCertificate(otherAuthority, otherRa, certUuid, issueRequest));
    }

    @Test
    void asyncRegistrationWithoutAsyncCapabilityDoesNotSchedulePoll() throws Exception {
        // Register-capable but NOT async-capable adapter that nonetheless returns async-accepted.
        AuthorityProviderAdapter adapter = mock(AuthorityProviderAdapter.class,
                Mockito.withSettings().extraInterfaces(RegisterCapability.class));
        when(adapterFactory.forAuthority(Mockito.any())).thenReturn(adapter);
        when(((RegisterCapability) adapter).register(Mockito.any(), Mockito.any(), Mockito.any()))
                .thenReturn(AdapterOperationResult.asyncAccepted(null));

        ClientCertificateDataResponseDto response = register();

        X509CertificateEntity cert = X509CertificateEntity
                .from(certificateRepository.findByUuid(UUID.fromString(response.getUuid())).orElseThrow());
        Assertions.assertEquals(CertificateState.PENDING_REGISTRATION, cert.getState());
        verify(pollWriter, never()).schedule(Mockito.any(), Mockito.any(), Mockito.any());
    }

    @Test
    void registerRejectsRaProfileNotUnderRequestedAuthority() {
        SecuredParentUUID wrongAuthority = SecuredParentUUID.fromUUID(UUID.randomUUID());
        ClientCertificateRegistrationDto request = registrationRequest();
        Assertions
                .assertThrows(ValidationException.class,
                        () -> clientOperationService.registerCertificate(wrongAuthority, securedRaProfile, request));
    }

    @Test
    void registerRequiresCertificateRegisterPermission() throws Exception {
        // registerCertificate writes: it creates a placeholder certificate, transitions it and calls the connector.
        // Its own annotation only gates RA-profile use (a read action), so the write needs an explicit CERTIFICATE
        // REGISTER gate ahead of every side effect.
        RegisterCapability adapter = registeringAdapter();
        when(adapter.register(Mockito.any(), Mockito.any(), Mockito.any()))
                .thenReturn(AdapterOperationResult.syncOk(null, null, CertificateType.X509));
        denyResourceAccess(Resource.CERTIFICATE, ResourceAction.REGISTER);

        Assertions.assertThrows(AccessDeniedException.class, this::register);

        Assertions
                .assertEquals(0, certificateRepository.count(), "a denied registration must not create a placeholder");
        verify(adapter, never()).register(Mockito.any(), Mockito.any(), Mockito.any());
    }

    @Test
    void registerRejectsDisabledRaProfile() {
        raProfile.setEnabled(false);
        raProfileRepository.save(raProfile);
        ClientCertificateRegistrationDto request = registrationRequest();
        Assertions
                .assertThrows(ValidationException.class,
                        () -> clientOperationService.registerCertificate(authorityParent, securedRaProfile, request));
    }

    @Test
    void issueRegisteredCertificateRejectsMalformedCsr() throws Exception {
        String certUuid = registerSyncRegistered();
        ClientCertificateIssueRequestDto issueRequest = new ClientCertificateIssueRequestDto();
        issueRequest.setRequest("!!!not-valid-base64!!!");
        Assertions
                .assertThrows(ValidationException.class, () -> clientOperationService
                        .issueExistingCertificate(authorityParent, securedRaProfile, certUuid, issueRequest));
    }

    @Test
    void registerPersistsConnectorMetadata() throws Exception {
        when(registeringAdapter().register(Mockito.any(), Mockito.any(), Mockito.any()))
                .thenReturn(AdapterOperationResult
                        .syncOk(null, List.of(caHandle("endEntityName", "device-1")), CertificateType.X509));

        ClientCertificateDataResponseDto response = clientOperationService
                .registerCertificate(authorityParent, securedRaProfile, registrationRequest());

        // The connector metadata is actually handed to the attribute engine (not merely tolerated), and
        // registration completes.
        X509CertificateEntity cert = X509CertificateEntity
                .from(certificateRepository.findByUuid(UUID.fromString(response.getUuid())).orElseThrow());
        Assertions.assertEquals(CertificateState.REGISTERED, cert.getState());
        verify(attributeEngine).updateMetadataAttributes(Mockito.anyList(), Mockito.any());
    }

    @Test
    void registerKeepsRuntimeCauseOutOfHistory_whenMetadataPersistenceFails() throws Exception {
        // given
        when(registeringAdapter().register(Mockito.any(), Mockito.any(), Mockito.any()))
                .thenReturn(AdapterOperationResult
                        .syncOk(null, List.of(caHandle("endEntityName", "device-1")), CertificateType.X509));
        doThrow(new RuntimeException("internal db detail"))
                .when(attributeEngine)
                .updateMetadataAttributes(Mockito.anyList(), Mockito.any());

        // when
        ClientCertificateDataResponseDto response = clientOperationService
                .registerCertificate(authorityParent, securedRaProfile, registrationRequest());

        // then - registration completes and the failure is recorded without the runtime detail
        X509CertificateEntity cert = X509CertificateEntity
                .from(certificateRepository.findByUuid(UUID.fromString(response.getUuid())).orElseThrow());
        Assertions.assertEquals(CertificateState.REGISTERED, cert.getState());
        List<String> failures = eventHistoryRepository
                .findByCertificateOrderByCreatedDesc(cert)
                .stream()
                .filter(h -> h.getEvent() == CertificateEvent.UPDATE_STATE
                        && h.getStatus() == CertificateEventStatus.FAILED)
                .map(CertificateEventHistory::getMessage)
                .toList();
        Assertions
                .assertEquals(List
                        .of("Failed to persist connector registration metadata; later status tracking may "
                                + "be limited. Cause: internal error"),
                        failures);
    }

    @Test
    void registerValidatesAndPersistsCustomAttributes() throws Exception {
        // Custom attributes on the registration request must be validated up front and actually persisted
        // against the placeholder, the same as the submit/issue flow — not silently dropped.
        when(registeringAdapter().register(Mockito.any(), Mockito.any(), Mockito.any()))
                .thenReturn(AdapterOperationResult.syncOk(null, null, CertificateType.X509));
        ClientCertificateRegistrationDto request = registrationRequest();
        List<RequestAttribute> customAttributes = List.of(mock(RequestAttribute.class));
        request.setCustomAttributes(customAttributes);

        ClientCertificateDataResponseDto response = clientOperationService
                .registerCertificate(authorityParent, securedRaProfile, request);

        UUID certUuid = UUID.fromString(response.getUuid());
        verify(attributeEngine).validateCustomAttributesContent(Resource.CERTIFICATE, customAttributes);
        verify(attributeEngine).updateObjectCustomAttributesContent(Resource.CERTIFICATE, certUuid, customAttributes);
    }

    @Test
    void connectorBackedCustomAttributePersistenceFailureFailsPlaceholder() throws Exception {
        // A custom-attribute persistence failure happens before the connector call (no upstream work in
        // flight), so it must fail the placeholder — not leave it orphaned attribute-less in PENDING_REGISTRATION.
        RegisterCapability adapter = registeringAdapter();
        doThrow(new AttributeException("content item is not part of predefined list"))
                .when(attributeEngine)
                .updateObjectCustomAttributesContent(Mockito.eq(Resource.CERTIFICATE), Mockito.any(), Mockito.any());
        ClientCertificateRegistrationDto request = registrationRequest();
        request.setCustomAttributes(List.of(mock(RequestAttribute.class)));

        Assertions
                .assertThrows(AttributeException.class,
                        () -> clientOperationService.registerCertificate(authorityParent, securedRaProfile, request));

        List<Certificate> certs = certificateRepository.findAll();
        Assertions.assertEquals(1, certs.size());
        Assertions
                .assertEquals(CertificateState.FAILED, certs.get(0).getState(),
                        "a custom-attribute persistence failure must fail the placeholder, not leave it PENDING_REGISTRATION");
        verify(adapter, never()).register(Mockito.any(), Mockito.any(), Mockito.any());
    }

    @Test
    void platformLevelCustomAttributePersistenceFailureFailsPlaceholder() throws Exception {
        // Same failure-handling contract on the platform-level (non-connector-backed) registration path.
        when(adapterFactory.forAuthority(Mockito.any())).thenReturn(mock(AuthorityProviderAdapter.class));
        doThrow(new AttributeException("content item is not part of predefined list"))
                .when(attributeEngine)
                .updateObjectCustomAttributesContent(Mockito.eq(Resource.CERTIFICATE), Mockito.any(), Mockito.any());
        ClientCertificateRegistrationDto request = registrationRequest();
        request.setCustomAttributes(List.of(mock(RequestAttribute.class)));

        Assertions
                .assertThrows(AttributeException.class,
                        () -> clientOperationService.registerCertificate(authorityParent, securedRaProfile, request));

        List<Certificate> certs = certificateRepository.findAll();
        Assertions.assertEquals(1, certs.size());
        Assertions
                .assertEquals(CertificateState.FAILED, certs.get(0).getState(),
                        "a custom-attribute persistence failure must fail the platform-level placeholder too");
    }

    /**
     * Swaps the default test-user authentication for a protocol-user one, so {@code AuthHelper.isLoggedProtocolUser()}
     * returns true for the rest of the test — mirroring how ACME/SCEP/CMP call the register endpoint.
     */
    private void authenticateAsProtocolUser() {
        AuthenticationInfo info = new AuthenticationInfo(AuthMethod.USER_PROXY, UUID.randomUUID().toString(),
                AuthHelper.ACME_USERNAME, List.of());
        SecurityContextHolder
                .getContext()
                .setAuthentication(new PlatformAuthenticationToken(new PlatformUserDetails(info)));
    }

    @Test
    void connectorBackedRegistrationAsProtocolUserSkipsCustomAttributes() throws Exception {
        // A protocol user (ACME/SCEP/CMP) registering on behalf of a device must not trip custom-attribute
        // validation/persistence at all — mirrors submitCertificateRequest's createCustomAttributes gate.
        authenticateAsProtocolUser();
        when(registeringAdapter().register(Mockito.any(), Mockito.any(), Mockito.any()))
                .thenReturn(AdapterOperationResult.syncOk(null, null, CertificateType.X509));
        ClientCertificateRegistrationDto request = registrationRequest();
        request.setCustomAttributes(List.of(mock(RequestAttribute.class)));

        ClientCertificateDataResponseDto response = clientOperationService
                .registerCertificate(authorityParent, securedRaProfile, request);

        X509CertificateEntity cert = X509CertificateEntity
                .from(certificateRepository.findByUuid(UUID.fromString(response.getUuid())).orElseThrow());
        Assertions.assertEquals(CertificateState.REGISTERED, cert.getState());
        verify(attributeEngine, never()).validateCustomAttributesContent(Mockito.any(), Mockito.any());
        verify(attributeEngine, never())
                .updateObjectCustomAttributesContent(Mockito.any(), Mockito.any(), Mockito.any());
    }

    @Test
    void platformLevelRegistrationAsProtocolUserSkipsCustomAttributes() throws Exception {
        // Same skip contract on the platform-level (non-connector-backed) path.
        authenticateAsProtocolUser();
        when(adapterFactory.forAuthority(Mockito.any())).thenReturn(mock(AuthorityProviderAdapter.class));
        ClientCertificateRegistrationDto request = registrationRequest();
        request.setCustomAttributes(List.of(mock(RequestAttribute.class)));

        ClientCertificateDataResponseDto response = clientOperationService
                .registerCertificate(authorityParent, securedRaProfile, request);

        X509CertificateEntity cert = X509CertificateEntity
                .from(certificateRepository.findByUuid(UUID.fromString(response.getUuid())).orElseThrow());
        Assertions.assertEquals(CertificateState.REGISTERED, cert.getState());
        verify(attributeEngine, never()).validateCustomAttributesContent(Mockito.any(), Mockito.any());
        verify(attributeEngine, never())
                .updateObjectCustomAttributesContent(Mockito.any(), Mockito.any(), Mockito.any());
    }

    @Test
    void registerRejectsBothFlatAndStructuredIdentity() {
        // Precedence: the pre-registration identity is either structured (csrAttributes) or flat, never both.
        ClientCertificateRegistrationDto request = new ClientCertificateRegistrationDto();
        request.setSubjectDn("CN=device-1,O=Acme");
        request.setCsrAttributes(List.of(mock(RequestAttribute.class)));

        Assertions
                .assertThrows(ValidationException.class,
                        () -> clientOperationService.registerCertificate(authorityParent, securedRaProfile, request));
        Assertions
                .assertEquals(0, certificateRepository.count(),
                        "no placeholder should be persisted on an ambiguous request");
    }

    @Test
    void registersTheProjectedIdentity_whenRequestCarriesCsrAttributes() throws Exception {
        // given — a csrAttribute mapping the CN RDN; the orchestrator projects it once, derives the placeholder DN
        // from that content and forwards the content to register()
        var cnUuid = UUID.randomUUID();
        var cnDefinition = aMappedDataAttribute().withUuid(cnUuid).withName("commonName").mappingRdn("2.5.4.3").build();
        when(issuanceDefinitionResolver.resolve(Mockito.any())).thenReturn(List.of(cnDefinition));
        var contentCaptor = ArgumentCaptor.forClass(X509RequestContent.class);
        when(registeringAdapter().register(Mockito.any(), Mockito.any(), contentCaptor.capture()))
                .thenReturn(AdapterOperationResult.syncOk(null, List.of(), CertificateType.X509));
        var commonName = "device-9";
        var commonNameValue = aCustomAttribute()
                .withUuid(cnUuid)
                .withName("commonName")
                .withStringContent(commonName)
                .build();
        var request = new ClientCertificateRegistrationDto();
        request.setCsrAttributes(List.of(commonNameValue));

        // when
        ClientCertificateDataResponseDto response = clientOperationService
                .registerCertificate(authorityParent, securedRaProfile, request);

        // then — the projected subject reaches register(), and the request values are stored on the new
        // certificate, connectorless at operation=null, the key getCertificate reads into
        // registrationRequestAttributes
        var certificateUuid = UUID.fromString(response.getUuid());
        var infoCaptor = ArgumentCaptor.forClass(ObjectAttributeContentInfo.class);
        verify(attributeEngine)
                .createObjectDataAttributesContent(infoCaptor.capture(), Mockito.eq(List.of(commonNameValue)));
        verify(attributeEngine, never()).updateObjectDataAttributesContent(Mockito.any(), Mockito.anyList());
        assertThat(contentCaptor.getValue().getSubject().getFirst().getValue()).isEqualTo(commonName);
        assertThat(certificateRepository.findByUuid(certificateUuid).orElseThrow().getState())
                .isEqualTo(CertificateState.REGISTERED);
        ObjectAttributeContentInfo info = infoCaptor.getValue();
        assertThat(info.objectType()).isEqualTo(Resource.CERTIFICATE);
        assertThat(info.objectUuid()).isEqualTo(certificateUuid);
        assertThat(info.operation()).isNull();
        assertThat(info.connectorUuid()).isNull();
    }

    // ── registered identity (SAN / extensions) on the placeholder ────────────

    @Test
    void registerPersistsProjectedSanOnPlaceholder() throws Exception {
        // A csrAttribute mapped to a DNS SAN must be recorded on the placeholder row, not reduced to the
        // subject DN. SAN-only identities are permitted (RFC 5280 §4.1.2.6), so the DN stays empty here.
        UUID sanUuid = UUID.randomUUID();
        DataAttributeV3 sanDef = new DataAttributeV3();
        sanDef.setUuid(sanUuid.toString());
        sanDef.setName("dnsName");
        SanMappedField san = new SanMappedField();
        san.setFieldType(FieldType.SAN);
        san.setGeneralNameType(GeneralNameType.DNS);
        FieldMapping fieldMapping = new FieldMapping();
        fieldMapping.setFields(List.of(san));
        sanDef.setFieldMapping(fieldMapping);
        when(issuanceDefinitionResolver.resolve(Mockito.any())).thenReturn(List.of(sanDef));
        when(registeringAdapter().register(Mockito.any(), Mockito.any(), Mockito.any()))
                .thenReturn(AdapterOperationResult.syncOk(null, List.of(), CertificateType.X509));

        ClientCertificateRegistrationDto request = new ClientCertificateRegistrationDto();
        request
                .setCsrAttributes(List
                        .of(new RequestAttributeV3(sanUuid, "dnsName", AttributeContentType.STRING, List
                                .<BaseAttributeContentV3<?>>of(new StringAttributeContentV3("device-9.example.com")))));

        ClientCertificateDataResponseDto response = clientOperationService
                .registerCertificate(authorityParent, securedRaProfile, request);

        X509CertificateEntity cert = X509CertificateEntity
                .from(certificateRepository.findByUuid(UUID.fromString(response.getUuid())).orElseThrow());
        Map<String, List<String>> sans = CertificateUtil.deserializeSans(cert.getSubjectAlternativeNames());
        Assertions
                .assertEquals(List.of("device-9.example.com"), sans.get("dNSName"),
                        "the projected DNS SAN must be persisted on the placeholder row");
    }

    @Test
    void registerPersistsFlatSanOnPlaceholder() throws Exception {
        // The flat subjectAltName string must be recorded on the placeholder row, same as the projected form.
        when(registeringAdapter().register(Mockito.any(), Mockito.any(), Mockito.any()))
                .thenReturn(AdapterOperationResult.syncOk(null, null, CertificateType.X509));
        ClientCertificateRegistrationDto request = registrationRequest();
        request.setSubjectAltName("DNS:device-1.example.com,IP:10.0.0.1");

        ClientCertificateDataResponseDto response = clientOperationService
                .registerCertificate(authorityParent, securedRaProfile, request);

        X509CertificateEntity cert = X509CertificateEntity
                .from(certificateRepository.findByUuid(UUID.fromString(response.getUuid())).orElseThrow());
        Map<String, List<String>> sans = CertificateUtil.deserializeSans(cert.getSubjectAlternativeNames());
        Assertions
                .assertEquals(List.of("device-1.example.com"), sans.get("dNSName"),
                        "the flat DNS SAN must be persisted on the placeholder row");
        Assertions
                .assertEquals(List.of("10.0.0.1"), sans.get("iPAddress"),
                        "the flat IP SAN must be persisted on the placeholder row");
    }

    @Test
    void registerPersistsOtherNameSanOnPlaceholder() throws Exception {
        // otherName rides the flat form as 'otherName:<oid>;UTF8:<value>' and must persist in the same
        // 'oid=value' serialized form used for issued certificates (the shared formatOtherNameSan).
        when(registeringAdapter().register(Mockito.any(), Mockito.any(), Mockito.any()))
                .thenReturn(AdapterOperationResult.syncOk(null, null, CertificateType.X509));
        ClientCertificateRegistrationDto request = registrationRequest();
        request.setSubjectAltName("otherName:1.3.6.1.4.1.311.20.2.3;UTF8:device-9@acme.test");

        ClientCertificateDataResponseDto response = clientOperationService
                .registerCertificate(authorityParent, securedRaProfile, request);

        X509CertificateEntity cert = X509CertificateEntity
                .from(certificateRepository.findByUuid(UUID.fromString(response.getUuid())).orElseThrow());
        Map<String, List<String>> sans = CertificateUtil.deserializeSans(cert.getSubjectAlternativeNames());
        Assertions
                .assertEquals(List.of("1.3.6.1.4.1.311.20.2.3=device-9@acme.test"), sans.get("otherName"),
                        "the otherName SAN must persist on the placeholder in the oid=value serialized form");
    }

    @Test
    void platformLevelRegistrationPersistsSanOnPlaceholder() throws Exception {
        // Platform-level path (no connector-backed registration): the requested SAN must be stored on the
        // placeholder, not silently dropped
        when(adapterFactory.forAuthority(Mockito.any())).thenReturn(mock(AuthorityProviderAdapter.class));
        ClientCertificateRegistrationDto request = registrationRequest();
        request.setSubjectAltName("DNS:device-1.example.com");

        ClientCertificateDataResponseDto response = clientOperationService
                .registerCertificate(authorityParent, securedRaProfile, request);

        X509CertificateEntity cert = X509CertificateEntity
                .from(certificateRepository.findByUuid(UUID.fromString(response.getUuid())).orElseThrow());
        Assertions.assertEquals(CertificateState.REGISTERED, cert.getState());
        Map<String, List<String>> sans = CertificateUtil.deserializeSans(cert.getSubjectAlternativeNames());
        Assertions
                .assertEquals(List.of("device-1.example.com"), sans.get("dNSName"),
                        "the platform-level placeholder must record the requested SAN");
        // The certificate detail must expose the SAN for a content-less placeholder too — the detail mapper
        // reads the SAN column unconditionally, not only for certificates that already carry issued content.
        X509CertificateDetail detail = (X509CertificateDetail) certificateExternalService
                .getCertificate(SecuredUUID.fromString(response.getUuid()));
        Assertions
                .assertEquals(List.of("device-1.example.com"), detail.getSubjectAlternativeNames().get("dNSName"),
                        "the certificate detail of a placeholder must expose the registered SAN");
    }

    @Test
    void platformLevelRegistrationAcceptsExtensions() throws Exception {
        // Extensions cannot be stored on the placeholder row or forwarded (no connector /register call), but
        // they must not fail a platform-level pre-registration: the request attributes returned for the
        // certificate carry what was requested, and the authoritative extensions arrive with the CSR at issuance.
        when(adapterFactory.forAuthority(Mockito.any())).thenReturn(mock(AuthorityProviderAdapter.class));
        ClientCertificateRegistrationDto request = registrationRequest();
        CertificateExtension extension = new CertificateExtension();
        extension.setOid("1.3.6.1.5.5.7.1.1");
        extension.setValueBase64(Base64.getEncoder().encodeToString(new byte[]{0x30, 0x00}));
        request.setExtensions(List.of(extension));

        ClientCertificateDataResponseDto response = clientOperationService
                .registerCertificate(authorityParent, securedRaProfile, request);

        X509CertificateEntity cert = X509CertificateEntity
                .from(certificateRepository.findByUuid(UUID.fromString(response.getUuid())).orElseThrow());
        Assertions
                .assertEquals(CertificateState.REGISTERED, cert.getState(),
                        "extensions must not fail a platform-level pre-registration");
    }

    @Test
    void registerRejectsMalformedFlatSanBeforePlaceholder() {
        // The flat identity is now projected in the orchestrator, before the placeholder — a malformed SAN
        // rejects with no row, uniform with the sibling register validations.
        registeringAdapter();
        ClientCertificateRegistrationDto request = registrationRequest();
        request.setSubjectAltName("BOGUS:device-1");

        Assertions
                .assertThrows(ValidationException.class,
                        () -> clientOperationService.registerCertificate(authorityParent, securedRaProfile, request));
        Assertions
                .assertEquals(0, certificateRepository.count(),
                        "a malformed flat SAN must be rejected before the placeholder is created");
    }

    @Test
    void registerRejectsStructuredCsrAttributesThatProjectNoIdentity() throws Exception {
        // Unmapped/extension-only csrAttributes project to no subject and no SAN — reject before placeholder creation.
        // The adapter must be register-capable so the flow passes the capability gate and actually reaches the
        // empty-projection check (otherwise the gate's ValidationException would satisfy the assertion by accident).
        registeringAdapter();
        when(issuanceDefinitionResolver.resolve(Mockito.any())).thenReturn(List.of());
        ClientCertificateRegistrationDto request = new ClientCertificateRegistrationDto();
        request
                .setCsrAttributes(List
                        .of(new RequestAttributeV3(UUID.randomUUID(), "unmapped", AttributeContentType.STRING,
                                List.<BaseAttributeContentV3<?>>of(new StringAttributeContentV3("x")))));

        ValidationException ex = Assertions
                .assertThrows(ValidationException.class,
                        () -> clientOperationService.registerCertificate(authorityParent, securedRaProfile, request));
        Assertions
                .assertTrue(ex.getMessage().contains("did not yield a subject or subjectAltName"),
                        "must fail on the empty-projection check, not the upstream capability gate");
        Assertions
                .assertEquals(0, certificateRepository.count(),
                        "no placeholder should be persisted when structured identity projects empty");
    }

    @Test
    void registerRejectsIssuanceWindowWithoutChallenge() {
        // An issuance window is enforced only within the challenge regime (it lives on the authorization, created
        // only with a secret), so a window without an authorizationSecret must be rejected up front rather than
        // silently dropped — before any placeholder is created.
        ClientCertificateRegistrationDto request = new ClientCertificateRegistrationDto();
        request.setSubjectDn("CN=device-nowindow,O=Test");
        request.setExpiresAt(OffsetDateTime.now().plusDays(1));

        ValidationException ex = Assertions
                .assertThrows(ValidationException.class,
                        () -> clientOperationService.registerCertificate(authorityParent, securedRaProfile, request));
        Assertions
                .assertTrue(ex.getMessage().contains("requires an authorization secret"),
                        "an issuance window without a challenge must be rejected");
        Assertions
                .assertEquals(0, certificateRepository.count(),
                        "no placeholder should be created when the window-without-challenge combination is rejected");
    }

    @Test
    void createsRegisterAttributeContent_whenRegisteringThroughAConnector() throws Exception {
        // given — connector register attributes, stored under the register operation and the connector so they
        // surface as registerAttributes on the detail
        var adapter = registeringAdapter();
        when(adapter.register(Mockito.any(), Mockito.any(), Mockito.any()))
                .thenReturn(AdapterOperationResult.syncOk(null, null, CertificateType.X509));
        when(adapter.listRegisterAttributes(Mockito.any(), Mockito.any())).thenReturn(List.of());
        var registerAttribute = aCustomAttribute()
                .withUuid(UUID.randomUUID())
                .withName("registerParam")
                .withStringContent("v")
                .build();
        var request = new ClientCertificateRegistrationDto();
        request.setSubjectDn("CN=device-conn-attrs,O=Acme");
        request.setAttributes(List.of(registerAttribute));

        // when
        ClientCertificateDataResponseDto response = clientOperationService
                .registerCertificate(authorityParent, securedRaProfile, request);

        // then
        var infoCaptor = ArgumentCaptor.forClass(ObjectAttributeContentInfo.class);
        verify(attributeEngine).createObjectDataAttributesContent(infoCaptor.capture(), Mockito.anyList());
        verify(attributeEngine, never()).updateObjectDataAttributesContent(Mockito.any(), Mockito.anyList());
        ObjectAttributeContentInfo info = infoCaptor.getValue();
        assertThat(info.objectType()).isEqualTo(Resource.CERTIFICATE);
        assertThat(info.objectUuid()).isEqualTo(UUID.fromString(response.getUuid()));
        assertThat(info.operation()).isEqualTo(AttributeOperation.CERTIFICATE_REGISTER);
        assertThat(info.connectorUuid()).isNotNull();
    }

    @Test
    void clearIssuanceWindowNullsExpiryAndKeepsStateActive() {
        // The window governs only the initial issuance; clearing it leaves the authorization ACTIVE and durable
        // for a later renew/rekey, with no stale deadline a future sweep could flip to EXPIRED.
        X509CertificateEntity cert = X509CertificateEntity.from(seedIssuedCert());
        activeAuthorizationFor(cert.getUuid());
        Assertions
                .assertNotNull(
                        authorizationRepository.findByCertificateUuid(cert.getUuid()).orElseThrow().getExpiresAt(),
                        "precondition: the authorization starts with an issuance window");

        registrationAuthorizationWriter.clearIssuanceWindow(cert.getUuid());

        CertificateRegistrationAuthorization after = authorizationRepository
                .findByCertificateUuid(cert.getUuid())
                .orElseThrow();
        Assertions.assertNull(after.getExpiresAt(), "the issuance window must be cleared on completion");
        Assertions
                .assertEquals(RegistrationState.ACTIVE, after.getState(),
                        "the authorization stays ACTIVE for renew/rekey");
    }

    @Test
    void registerWrapsCsrAttributeValidationFailure() throws Exception {
        // An AttributeException from the attribute engine's validation must surface as a client-facing
        // ValidationException ("Invalid csrAttributes...") and leave no placeholder behind.
        registeringAdapter();
        when(issuanceDefinitionResolver.resolve(Mockito.any())).thenReturn(List.of());
        doThrow(new AttributeException("content item is not part of predefined list"))
                .when(attributeEngine)
                .validateUpdateDataAttributes(Mockito.any(), Mockito.any(), Mockito.anyList(), Mockito.anyList());
        ClientCertificateRegistrationDto request = new ClientCertificateRegistrationDto();
        request
                .setCsrAttributes(List
                        .of(new RequestAttributeV3(UUID.randomUUID(), "commonName", AttributeContentType.STRING,
                                List.<BaseAttributeContentV3<?>>of(new StringAttributeContentV3("device-9")))));

        ValidationException ex = Assertions
                .assertThrows(ValidationException.class,
                        () -> clientOperationService.registerCertificate(authorityParent, securedRaProfile, request));
        Assertions
                .assertTrue(ex.getMessage().startsWith("Invalid csrAttributes for certificate registration"),
                        "the AttributeException must be wrapped as a csrAttributes validation error");
        Assertions
                .assertEquals(0, certificateRepository.count(),
                        "no placeholder should be persisted when csrAttributes validation fails");
    }

    @Test
    void registerRejectsInvalidSubjectDn() {
        registeringAdapter();
        ClientCertificateRegistrationDto request = new ClientCertificateRegistrationDto();
        request.setSubjectDn("@@@ not a valid dn @@@");
        Assertions
                .assertThrows(ValidationException.class,
                        () -> clientOperationService.registerCertificate(authorityParent, securedRaProfile, request));
    }

    @Test
    void issueExistingRejectsDisabledRaProfile() throws Exception {
        String certUuid = registerSyncRegistered();
        raProfile.setEnabled(false);
        raProfileRepository.save(raProfile);
        ClientCertificateIssueRequestDto issueRequest = new ClientCertificateIssueRequestDto();
        issueRequest.setRequest("x");
        Assertions
                .assertThrows(ValidationException.class, () -> clientOperationService
                        .issueExistingCertificate(authorityParent, securedRaProfile, certUuid, issueRequest));
    }

    @Test
    void issueExistingRejectsCertInNonIssuableState() {
        X509CertificateEntity issued = aCertificate()
                .withState(CertificateState.ISSUED)
                .withRaProfile(raProfile)
                .build();
        issued = certificateRepository.save(issued);
        String certUuid = issued.getUuid().toString();
        Assertions
                .assertThrows(ValidationException.class, () -> clientOperationService
                        .issueExistingCertificate(authorityParent, securedRaProfile, certUuid, null));
    }

    // ── owner & groups on registration (#1835) ───────────────────────────────

    private Group persistGroup(String name) {
        Group group = new Group();
        group.setName(name);
        return groupRepository.save(group);
    }

    private void stubResolvableOwner(UUID ownerUuid, String username) {
        UserDetailDto userDetail = new UserDetailDto();
        userDetail.setUuid(ownerUuid.toString());
        userDetail.setUsername(username);
        when(userManagementApiClient.getUserDetail(ownerUuid.toString())).thenReturn(userDetail);
    }

    @Test
    void registrationDefaultsOwnerToLoggedUserWhenNoneProvided() throws Exception {
        when(registeringAdapter().register(Mockito.any(), Mockito.any(), Mockito.any()))
                .thenReturn(AdapterOperationResult.syncOk(null, null, CertificateType.X509));

        ClientCertificateDataResponseDto response = register();

        NameAndUuidDto owner = objectAssociationService
                .getOwner(Resource.CERTIFICATE, UUID.fromString(response.getUuid()));
        Assertions.assertNotNull(owner, "an omitted owner defaults to the registering user");
        Assertions.assertEquals("tst-user", owner.getName());
    }

    @Test
    void registrationPersistsExplicitOwnerAndGroups() throws Exception {
        when(registeringAdapter().register(Mockito.any(), Mockito.any(), Mockito.any()))
                .thenReturn(AdapterOperationResult.syncOk(null, null, CertificateType.X509));
        UUID ownerUuid = UUID.randomUUID();
        stubResolvableOwner(ownerUuid, "device-owner");
        Group group = persistGroup("registration-group");

        ClientCertificateRegistrationDto request = registrationRequest();
        request.setOwnerUuid(ownerUuid.toString());
        request.setGroupUuids(Set.of(group.getUuid()));

        ClientCertificateDataResponseDto response = clientOperationService
                .registerCertificate(authorityParent, securedRaProfile, request);

        UUID certUuid = UUID.fromString(response.getUuid());
        Assertions
                .assertEquals(ownerUuid.toString(),
                        objectAssociationService.getOwner(Resource.CERTIFICATE, certUuid).getUuid());
        Assertions
                .assertEquals(List.of(group.getUuid()),
                        objectAssociationService.getGroupUuids(Resource.CERTIFICATE, certUuid));
    }

    @Test
    void platformLevelRegistrationPersistsOwnerAndGroups() throws Exception {
        when(adapterFactory.forAuthority(Mockito.any())).thenReturn(mock(AuthorityProviderAdapter.class));
        UUID ownerUuid = UUID.randomUUID();
        stubResolvableOwner(ownerUuid, "device-owner");
        Group group = persistGroup("platform-level-group");

        ClientCertificateRegistrationDto request = registrationRequest();
        request.setOwnerUuid(ownerUuid.toString());
        request.setGroupUuids(Set.of(group.getUuid()));

        ClientCertificateDataResponseDto response = clientOperationService
                .registerCertificate(authorityParent, securedRaProfile, request);

        UUID certUuid = UUID.fromString(response.getUuid());
        Assertions
                .assertEquals(ownerUuid.toString(),
                        objectAssociationService.getOwner(Resource.CERTIFICATE, certUuid).getUuid());
        Assertions
                .assertEquals(List.of(group.getUuid()),
                        objectAssociationService.getGroupUuids(Resource.CERTIFICATE, certUuid));
    }

    @Test
    void registrationWithUnknownGroupFailsPlaceholderPreAcceptance() throws Exception {
        RegisterCapability adapter = registeringAdapter();
        ClientCertificateRegistrationDto request = registrationRequest();
        request.setGroupUuids(Set.of(UUID.randomUUID())); // no such Group exists

        Assertions
                .assertThrows(NotFoundException.class,
                        () -> clientOperationService.registerCertificate(authorityParent, securedRaProfile, request));

        List<Certificate> certs = certificateRepository.findAll();
        Assertions.assertEquals(1, certs.size());
        Assertions
                .assertEquals(CertificateState.FAILED, certs.get(0).getState(),
                        "an unknown group must fail the placeholder before the connector call");
        verify(adapter, never()).register(Mockito.any(), Mockito.any(), Mockito.any());
    }

    @Test
    void issuingRegisteredCertificatePreservesOwnerAndGroups() throws Exception {
        when(registeringAdapter().register(Mockito.any(), Mockito.any(), Mockito.any()))
                .thenReturn(AdapterOperationResult.syncOk(null, null, CertificateType.X509));
        UUID ownerUuid = UUID.randomUUID();
        stubResolvableOwner(ownerUuid, "device-owner");
        Group group = persistGroup("preserved-group");
        ClientCertificateRegistrationDto request = registrationRequest();
        request.setOwnerUuid(ownerUuid.toString());
        request.setGroupUuids(Set.of(group.getUuid()));
        UUID certUuid = UUID
                .fromString(clientOperationService
                        .registerCertificate(authorityParent, securedRaProfile, request)
                        .getUuid());

        ClientCertificateIssueRequestDto issueRequest = new ClientCertificateIssueRequestDto();
        issueRequest.setRequest(generateCsrBase64());
        clientOperationService
                .issueExistingCertificate(authorityParent, securedRaProfile, certUuid.toString(), issueRequest);

        Assertions
                .assertEquals(ownerUuid.toString(),
                        objectAssociationService.getOwner(Resource.CERTIFICATE, certUuid).getUuid(),
                        "attaching the operator CSR at issuance must not change the registered owner");
        Assertions
                .assertEquals(List.of(group.getUuid()),
                        objectAssociationService.getGroupUuids(Resource.CERTIFICATE, certUuid),
                        "attaching the operator CSR at issuance must not change the registered groups");
    }

    // ── register->issue binding persistence ──────────────────────────────────

    private static MetadataAttribute caHandle(String name, String value) {
        MetadataAttributeV2 attribute = new MetadataAttributeV2();
        attribute.setUuid(UUID.randomUUID().toString());
        attribute.setName(name);
        attribute.setType(AttributeType.META);
        attribute.setContentType(AttributeContentType.STRING);
        attribute.setContent(List.of(new StringAttributeContentV2(value)));
        return attribute;
    }

    @Test
    void syncRegistrationPersistsRegisterIssueBinding() throws Exception {
        when(registeringAdapter().register(Mockito.any(), Mockito.any(), Mockito.any()))
                .thenReturn(AdapterOperationResult
                        .syncOk(null, List.of(caHandle("endEntityName", "device-1")), CertificateType.X509));

        ClientCertificateDataResponseDto response = register();

        CertificateRegistration binding = registrationRepository
                .findByCertificateUuid(UUID.fromString(response.getUuid()))
                .orElseThrow();
        Assertions.assertNotNull(binding.getMeta(), "the CA handle must be persisted on the binding");
        Assertions.assertTrue(binding.getMeta().contains("endEntityName"));
    }

    @Test
    void asyncRegistrationPersistsBindingWithTrackingHandle() throws Exception {
        when(registeringAdapter().register(Mockito.any(), Mockito.any(), Mockito.any()))
                .thenReturn(AdapterOperationResult.asyncAccepted(List.of(caHandle("trackingId", "t-1"))));

        ClientCertificateDataResponseDto response = register();

        CertificateRegistration binding = registrationRepository
                .findByCertificateUuid(UUID.fromString(response.getUuid()))
                .orElseThrow();
        Assertions.assertTrue(binding.getMeta().contains("trackingId"));
    }

    @Test
    void registrationWithoutMetaStillCreatesBinding() throws Exception {
        // The binding row's presence is the register-bound discriminator for the later issue,
        // independent of whether the connector returned a CA handle.
        when(registeringAdapter().register(Mockito.any(), Mockito.any(), Mockito.any()))
                .thenReturn(AdapterOperationResult.syncOk(null, null, CertificateType.X509));

        ClientCertificateDataResponseDto response = register();

        CertificateRegistration binding = registrationRepository
                .findByCertificateUuid(UUID.fromString(response.getUuid()))
                .orElseThrow();
        Assertions.assertNull(binding.getMeta());
    }

    @Test
    void bindingPersistenceFailureKeepsPendingStateAndSurfacesError() throws Exception {
        // Post-acceptance divergence: the connector accepted the registration, so a failed binding
        // write must NOT roll certificate state back — it surfaces a clear error and leaves the cert
        // PENDING_REGISTRATION for reconciliation (the sync REGISTERED transition never runs).
        when(registeringAdapter().register(Mockito.any(), Mockito.any(), Mockito.any()))
                .thenReturn(AdapterOperationResult.syncOk(null, null, CertificateType.X509));
        doThrow(new IllegalStateException("db down")).when(registrationWriter).upsert(Mockito.any(), Mockito.any());

        Assertions.assertThrows(ConnectorAcceptedButLocalFailureException.class, this::register);

        List<Certificate> certs = certificateRepository.findAll();
        Assertions.assertEquals(1, certs.size());
        Assertions.assertEquals(CertificateState.PENDING_REGISTRATION, certs.get(0).getState());
    }

    @Test
    void rejectedRegistrationLeavesNoBinding() throws Exception {
        when(registeringAdapter().register(Mockito.any(), Mockito.any(), Mockito.any()))
                .thenThrow(new ConnectorException("upstream refused"));

        Assertions.assertThrows(ConnectorException.class, this::register);

        Assertions
                .assertEquals(0, registrationRepository.count(),
                        "a rejected registration must not leave a register->issue binding behind");
    }

    // ── registration challenge authorization ────────────────────────────────

    private static final String CHALLENGE = "s3cret-value-1234";
    private static final String CHALLENGE_REQUIRED = "The certificate registration challenge is required.";
    // The default maximum failed challenge-verification attempts before the authorization locks.
    private static final int MAX_FAILED_ATTEMPTS = 5;

    @Test
    void registerWithSecretCreatesActiveEncryptedAuthorization() throws Exception {
        String certUuid = registerWithSecret(null);

        CertificateRegistrationAuthorization auth = authorizationRepository
                .findByCertificateUuid(UUID.fromString(certUuid))
                .orElseThrow();
        Assertions.assertEquals(1, authorizationRepository.count(), "exactly one authorization is created");
        Assertions.assertEquals(RegistrationState.ACTIVE, auth.getState());
        Assertions.assertEquals(0, auth.getFailedAttempts());
        Assertions
                .assertNotEquals(CHALLENGE, auth.getChallenge(),
                        "the challenge must be stored encrypted, not in plaintext");
        Assertions.assertTrue(registrationChallengeStore.verify(auth, CHALLENGE), "the stored challenge must verify");
        Assertions.assertNotNull(auth.getExpiresAt(), "a default issuance window is applied when none is supplied");
        Assertions
                .assertTrue(auth.getExpiresAt().isAfter(OffsetDateTime.now().plusDays(6)),
                        "the default window is ~7 days out");
    }

    @Test
    void registerWithSecretAndExplicitWindowStoresThatWindow() throws Exception {
        OffsetDateTime window = OffsetDateTime.now().plusDays(2).withNano(0);
        String certUuid = registerWithSecret(window);

        CertificateRegistrationAuthorization auth = authorizationRepository
                .findByCertificateUuid(UUID.fromString(certUuid))
                .orElseThrow();
        Assertions.assertEquals(window.toInstant(), auth.getExpiresAt().toInstant());
    }

    @Test
    void registerWithPastWindowIsRejectedAndLeavesNoRowOrPlaceholder() {
        registeringAdapter();
        ClientCertificateRegistrationDto request = new ClientCertificateRegistrationDto();
        request.setSubjectDn("CN=device-1,O=Acme");
        request.setAuthorizationSecret(CHALLENGE);
        request.setExpiresAt(OffsetDateTime.now().minusMinutes(1));

        Assertions
                .assertThrows(ValidationException.class,
                        () -> clientOperationService.registerCertificate(authorityParent, securedRaProfile, request));
        Assertions.assertEquals(0, authorizationRepository.count(), "a past window must create no authorization");
        Assertions
                .assertEquals(0, certificateRepository.count(),
                        "a past window is rejected before the placeholder, leaving no orphaned certificate");
    }

    @Test
    void registerWithoutSecretCreatesNoAuthorization() throws Exception {
        registerSyncRegistered();
        Assertions
                .assertEquals(0, authorizationRepository.count(),
                        "the operator register flow (no secret) must create no authorization");
    }

    @Test
    void refusesToAttachARequest_whenTheRegistrationIsArchived() throws Exception {
        // given
        String certUuid = registerWithSecret(null);
        certificateExternalService.archiveCertificate(SecuredUUID.fromString(certUuid));
        var completion = new ClientCertificateIssueRequestDto();
        completion.setRequest(generateCsrBase64());
        completion.setAuthorizationSecret(CHALLENGE);

        // when
        ThrowingCallable complete = () -> clientOperationService
                .issueExistingCertificate(authorityParent, securedRaProfile, certUuid, completion);

        // then
        assertThatThrownBy(complete).isInstanceOf(ValidationException.class).hasMessageContaining("archived");
        assertThat(
                certificateRepository.findByUuid(UUID.fromString(certUuid)).orElseThrow().getCertificateRequestUuid())
                .isNull();
        verify(actionProducer, never()).produceMessage(Mockito.any());
    }

    @ParameterizedTest
    @CsvSource({"true, false", "true, true", "false, false", "false, true"})
    void restoresTheRegistration_whenArchivedBeforeDispatch(boolean connectorBacked, boolean approved)
            throws Exception {
        // given
        when(capabilityService
                .supports(Mockito.any(AuthorityInstanceReference.class),
                        Mockito.eq(FeatureFlag.CERTIFICATE_REGISTRATION)))
                .thenReturn(connectorBacked);
        RegisterCapability adapter = registeringAdapter();
        when(adapter.register(Mockito.any(), Mockito.any(), Mockito.any()))
                .thenReturn(AdapterOperationResult.syncOk(null, null, CertificateType.X509));
        ClientCertificateRegistrationDto request = registrationRequest();
        request.setAuthorizationSecret(CHALLENGE);
        String certUuid = clientOperationService
                .registerCertificate(authorityParent, securedRaProfile, request)
                .getUuid();
        UUID registration = UUID.fromString(certUuid);
        var completion = new ClientCertificateIssueRequestDto();
        completion.setRequest(generateCsrBase64());
        completion.setAuthorizationSecret(CHALLENGE);
        clientOperationService.issueExistingCertificate(authorityParent, securedRaProfile, certUuid, completion);
        UUID attached = certificateRepository.findByUuid(registration).orElseThrow().getCertificateRequestUuid();
        if (approved) {
            clientOperationInternalService.approvalCreatedAction(registration);
        }
        certificateExternalService.archiveCertificate(SecuredUUID.fromUUID(registration));

        // when
        clientOperationInternalService.issueCertificateAction(registration, attached, approved);

        // then
        verify(adapter, never()).issueRegistered(Mockito.any(), Mockito.any(), Mockito.any());
        verify((AuthorityProviderAdapter) adapter, never()).issue(Mockito.any(), Mockito.any());
        Certificate restored = certificateRepository.findByUuid(registration).orElseThrow();
        assertThat(restored.isArchived()).isTrue();
        assertThat(restored.getState()).isEqualTo(CertificateState.REGISTERED);
        assertThat(restored.getCertificateRequestUuid()).isNull();
        assertThat(restored.getKeyUuid()).isNull();
        assertThat(certificateRequestRepository.findByUuid(attached)).isEmpty();
        assertThat(registrationRepository.findByCertificateUuid(registration)).isPresent();
        assertThat(authorizationRepository.findByCertificateUuid(registration).orElseThrow().getState())
                .isEqualTo(RegistrationState.ACTIVE);

        // when
        certificateExternalService.unarchiveCertificate(SecuredUUID.fromUUID(registration));
        clientOperationService.issueExistingCertificate(authorityParent, securedRaProfile, certUuid, completion);

        // then
        assertThat(certificateRepository.findByUuid(registration).orElseThrow().getCertificateRequestUuid())
                .isNotNull()
                .isNotEqualTo(attached);
    }

    @Test
    void acceptsACorrectedRequestWithTheSameChallenge_whenComplianceRefusesACompletion() throws Exception {
        // given
        String certUuid = registerWithSecret(null);
        UUID registration = UUID.fromString(certUuid);
        requestPolicies.requireRsaRequests(raProfile);
        var refused = new ClientCertificateIssueRequestDto();
        refused.setAuthorizationSecret(CHALLENGE);
        String ecCsr = new String(EstCsrFixtures.signedRequestBody("CN=device-1,O=Acme"), StandardCharsets.US_ASCII);
        refused.setRequest(ecCsr);
        long requestsBefore = certificateRequestRepository.count();
        var corrected = new ClientCertificateIssueRequestDto();
        corrected.setAuthorizationSecret(CHALLENGE);
        corrected.setRequest(generateCsrBase64());

        // when
        ThrowingCallable complete = () -> clientOperationService
                .issueExistingCertificate(authorityParent, securedRaProfile, certUuid, refused);

        // then
        assertThatThrownBy(complete)
                .isInstanceOfSatisfying(ValidationException.class,
                        refusal -> assertThat(refusal.getErrors())
                                .extracting(ValidationError::getErrorDescription)
                                .containsExactly("Certificate request is not compliant"));
        verify(actionProducer, never()).produceMessage(Mockito.any());
        Certificate restored = certificateRepository.findByUuid(registration).orElseThrow();
        assertThat(restored.getState()).isEqualTo(CertificateState.REGISTERED);
        assertThat(restored.getCertificateRequestUuid()).isNull();
        assertThat(restored.getKeyUuid()).isNull();
        assertThat(certificateRequestRepository.count()).isEqualTo(requestsBefore);
        assertThat(registrationRepository.findByCertificateUuid(registration)).isPresent();
        assertThat(authorizationRepository.findByCertificateUuid(registration).orElseThrow().getState())
                .isEqualTo(RegistrationState.ACTIVE);
        assertThat(eventHistoryRepository.findByCertificateOrderByCreatedDesc(restored))
                .filteredOn(event -> event.getEvent() == CertificateEvent.ISSUE
                        && event.getStatus() == CertificateEventStatus.FAILED)
                .extracting(CertificateEventHistory::getMessage)
                .containsExactly("Certificate request is not compliant");

        // when
        clientOperationService.issueExistingCertificate(authorityParent, securedRaProfile, certUuid, corrected);

        // then
        UUID accepted = certificateRepository.findByUuid(registration).orElseThrow().getCertificateRequestUuid();
        assertThat(certificateRequestRepository.findByUuid(accepted).orElseThrow().getComplianceStatus())
                .isEqualTo(ComplianceStatus.OK);
        verify(actionProducer).produceMessage(Mockito.argThat(m -> m.getResourceAction() == ResourceAction.ISSUE));
    }

    @Test
    void issueWithCorrectChallengeIsAuthorizedAndEnqueues() throws Exception {
        String certUuid = registerWithSecret(null);
        ClientCertificateIssueRequestDto issueRequest = new ClientCertificateIssueRequestDto();
        issueRequest.setRequest(generateCsrBase64());
        issueRequest.setAuthorizationSecret(CHALLENGE);

        clientOperationService.issueExistingCertificate(authorityParent, securedRaProfile, certUuid, issueRequest);

        verify(actionProducer).produceMessage(Mockito.argThat(m -> m.getResourceAction() == ResourceAction.ISSUE));
        CertificateRegistrationAuthorization auth = authorizationRepository
                .findByCertificateUuid(UUID.fromString(certUuid))
                .orElseThrow();
        Assertions.assertEquals(0, auth.getFailedAttempts(), "a successful challenge keeps the counter at zero");
        Assertions.assertEquals(RegistrationState.ACTIVE, auth.getState());
    }

    @Test
    void issueWithVerifiedChallengeNeedsNoCreatePermission() throws Exception {
        // The verified challenge IS the authorization for self-service completion. A holder that presents the
        // correct secret must not additionally need CERTIFICATE CREATE, or challenge-based completion becomes
        // unusable for the low-privilege identities it exists for.
        String certUuid = registerWithSecret(null);
        ClientCertificateIssueRequestDto issueRequest = new ClientCertificateIssueRequestDto();
        issueRequest.setRequest(generateCsrBase64());
        issueRequest.setAuthorizationSecret(CHALLENGE);
        denyResourceAccess(Resource.CERTIFICATE, ResourceAction.CREATE);

        clientOperationService.issueExistingCertificate(authorityParent, securedRaProfile, certUuid, issueRequest);

        verify(actionProducer).produceMessage(Mockito.argThat(m -> m.getResourceAction() == ResourceAction.ISSUE));
        Assertions
                .assertNotNull(
                        certificateRepository
                                .findByUuid(UUID.fromString(certUuid))
                                .orElseThrow()
                                .getCertificateRequestUuid(),
                        "the challenge-authorized completion must attach the CSR");
    }

    @Test
    void issueWithWrongChallengeIsDeniedAndIncrementSurvives() throws Exception {
        String certUuid = registerWithSecret(null);
        ClientCertificateIssueRequestDto issueRequest = new ClientCertificateIssueRequestDto();
        issueRequest.setRequest(generateCsrBase64());
        issueRequest.setAuthorizationSecret("wrong-secret-9999");

        Assertions
                .assertThrows(ValidationException.class, () -> clientOperationService
                        .issueExistingCertificate(authorityParent, securedRaProfile, certUuid, issueRequest));

        // The increment must be committed before the 422 is thrown, so a fresh read sees it.
        CertificateRegistrationAuthorization auth = authorizationRepository
                .findByCertificateUuid(UUID.fromString(certUuid))
                .orElseThrow();
        Assertions.assertEquals(1, auth.getFailedAttempts(), "the failed-attempt increment must survive the rejection");
        Assertions.assertEquals(RegistrationState.ACTIVE, auth.getState());
        verify(actionProducer, never()).produceMessage(Mockito.any());
        Assertions
                .assertEquals(CertificateState.REGISTERED,
                        certificateRepository.findByUuid(UUID.fromString(certUuid)).orElseThrow().getState(),
                        "a denied issue must not consume the placeholder");
    }

    @Test
    void repeatedWrongChallengeLocksTheAuthorization() throws Exception {
        String certUuid = registerWithSecret(null);
        ClientCertificateIssueRequestDto wrong = new ClientCertificateIssueRequestDto();
        wrong.setRequest(generateCsrBase64());
        wrong.setAuthorizationSecret("wrong-secret-9999");

        for (int i = 0; i < MAX_FAILED_ATTEMPTS; i++) {
            Assertions
                    .assertThrows(ValidationException.class, () -> clientOperationService
                            .issueExistingCertificate(authorityParent, securedRaProfile, certUuid, wrong));
        }
        Assertions
                .assertEquals(RegistrationState.LOCKED,
                        authorizationRepository
                                .findByCertificateUuid(UUID.fromString(certUuid))
                                .orElseThrow()
                                .getState());

        // Even the correct challenge is denied once locked.
        ClientCertificateIssueRequestDto correct = new ClientCertificateIssueRequestDto();
        correct.setRequest(generateCsrBase64());
        correct.setAuthorizationSecret(CHALLENGE);
        ValidationException ex = Assertions
                .assertThrows(ValidationException.class, () -> clientOperationService
                        .issueExistingCertificate(authorityParent, securedRaProfile, certUuid, correct));
        Assertions.assertTrue(ex.getMessage().toLowerCase().contains("locked"), "the denial must state the lock");
    }

    @Test
    void issueWithExpiredWindowIsDeniedAndFlipsToExpired() throws Exception {
        String certUuid = registerWithSecret(null);
        // Move the window into the past to exercise the lazy expiry check at the gate.
        CertificateRegistrationAuthorization seeded = authorizationRepository
                .findByCertificateUuid(UUID.fromString(certUuid))
                .orElseThrow();
        seeded.setExpiresAt(OffsetDateTime.now().minusMinutes(1));
        authorizationRepository.save(seeded);

        ClientCertificateIssueRequestDto issueRequest = new ClientCertificateIssueRequestDto();
        issueRequest.setRequest(generateCsrBase64());
        issueRequest.setAuthorizationSecret(CHALLENGE);
        ValidationException ex = Assertions
                .assertThrows(ValidationException.class, () -> clientOperationService
                        .issueExistingCertificate(authorityParent, securedRaProfile, certUuid, issueRequest));
        Assertions.assertTrue(ex.getMessage().toLowerCase().contains("expired"), "the denial must state the expiry");
        Assertions
                .assertEquals(RegistrationState.EXPIRED,
                        authorizationRepository
                                .findByCertificateUuid(UUID.fromString(certUuid))
                                .orElseThrow()
                                .getState());
    }

    @Test
    void issueWithoutSecretIsDeniedWithoutSpendingAnAttempt() throws Exception {
        String certUuid = registerWithSecret(null);
        ClientCertificateIssueRequestDto issueRequest = new ClientCertificateIssueRequestDto();
        issueRequest.setRequest(generateCsrBase64());

        ValidationException ex = Assertions
                .assertThrows(ValidationException.class, () -> clientOperationService
                        .issueExistingCertificate(authorityParent, securedRaProfile, certUuid, issueRequest));
        Assertions
                .assertTrue(ex.getMessage().contains(CHALLENGE_REQUIRED), "a missing secret must be denied as missing");
        assertNoAttemptSpent(UUID.fromString(certUuid));
        verify(actionProducer, never()).produceMessage(Mockito.any());
        Certificate placeholder = certificateRepository.findByUuid(UUID.fromString(certUuid)).orElseThrow();
        Assertions
                .assertEquals(CertificateState.REGISTERED, placeholder.getState(),
                        "a denied issue must not consume the placeholder");
        assertNotPresentedRecorded(placeholder, CertificateEvent.ISSUE);
    }

    @Test
    void renewWithoutSecretOfChallengeProtectedCertIsDeniedWithoutSpendingAnAttempt() {
        Certificate issued = seedIssuedCert();
        activeAuthorizationFor(issued.getUuid());
        ClientCertificateRenewRequestDto request = new ClientCertificateRenewRequestDto();
        String certUuid = issued.getUuid().toString();

        ValidationException ex = Assertions
                .assertThrows(ValidationException.class, () -> clientOperationService
                        .renewCertificate(authorityParent, securedRaProfile, certUuid, request));
        Assertions
                .assertTrue(ex.getMessage().contains(CHALLENGE_REQUIRED),
                        "the challenge gate must reject a missing secret as missing");
        assertNoAttemptSpent(issued.getUuid());
        assertNotPresentedRecorded(issued, CertificateEvent.RENEW);
        verify(actionProducer, never()).produceMessage(Mockito.any());
    }

    @Test
    void renewWithBlankSecretIsDeniedWithoutSpendingAnAttempt() {
        Certificate issued = seedIssuedCert();
        activeAuthorizationFor(issued.getUuid());
        ClientCertificateRenewRequestDto request = new ClientCertificateRenewRequestDto();
        request.setAuthorizationSecret("   ");
        String certUuid = issued.getUuid().toString();

        ValidationException ex = Assertions
                .assertThrows(ValidationException.class, () -> clientOperationService
                        .renewCertificate(authorityParent, securedRaProfile, certUuid, request));
        Assertions
                .assertTrue(ex.getMessage().contains(CHALLENGE_REQUIRED),
                        "the challenge gate must reject a blank secret, not some downstream step");
        assertNoAttemptSpent(issued.getUuid());
        assertNotPresentedRecorded(issued, CertificateEvent.RENEW);
    }

    @Test
    void renewWithoutSecretKeepsAPartlySpentCounter() {
        // A secretless call must neither add to nor reset the counter, or it could be interleaved with
        // wrong guesses to keep the authorization from ever locking.
        Certificate issued = seedIssuedCert();
        activeAuthorizationFor(issued.getUuid());
        CertificateRegistrationAuthorization seeded = authorizationRepository
                .findByCertificateUuid(issued.getUuid())
                .orElseThrow();
        seeded.setFailedAttempts(MAX_FAILED_ATTEMPTS - 1);
        authorizationRepository.save(seeded);
        String certUuid = issued.getUuid().toString();
        ClientCertificateRenewRequestDto secretless = new ClientCertificateRenewRequestDto();

        ValidationException ex = Assertions
                .assertThrows(ValidationException.class, () -> clientOperationService
                        .renewCertificate(authorityParent, securedRaProfile, certUuid, secretless));
        Assertions.assertTrue(ex.getMessage().contains(CHALLENGE_REQUIRED), "the gate must be what denied it");
        CertificateRegistrationAuthorization afterSecretless = authorizationRepository
                .findByCertificateUuid(issued.getUuid())
                .orElseThrow();
        Assertions.assertEquals(MAX_FAILED_ATTEMPTS - 1, afterSecretless.getFailedAttempts());
        Assertions.assertEquals(RegistrationState.ACTIVE, afterSecretless.getState());

        ClientCertificateRenewRequestDto wrong = new ClientCertificateRenewRequestDto();
        wrong.setAuthorizationSecret("wrong-secret-9999");
        Assertions
                .assertThrows(ValidationException.class, () -> clientOperationService
                        .renewCertificate(authorityParent, securedRaProfile, certUuid, wrong));
        Assertions
                .assertEquals(RegistrationState.LOCKED,
                        authorizationRepository.findByCertificateUuid(issued.getUuid()).orElseThrow().getState(),
                        "the next wrong secret must still reach the lockout");
    }

    @Test
    void renewWithoutSecretOfLockedAuthorizationIsDeniedAsLocked() {
        Certificate issued = seedIssuedCert();
        activeAuthorizationFor(issued.getUuid());
        CertificateRegistrationAuthorization seeded = authorizationRepository
                .findByCertificateUuid(issued.getUuid())
                .orElseThrow();
        seeded.setState(RegistrationState.LOCKED);
        authorizationRepository.save(seeded);
        String certUuid = issued.getUuid().toString();
        ClientCertificateRenewRequestDto secretless = new ClientCertificateRenewRequestDto();

        ValidationException ex = Assertions
                .assertThrows(ValidationException.class, () -> clientOperationService
                        .renewCertificate(authorityParent, securedRaProfile, certUuid, secretless));
        Assertions
                .assertTrue(ex.getMessage().toLowerCase().contains("locked"),
                        "the state checks run before the missing-secret check");
        // A Renew click after the lockout is not an attempt against the lock.
        assertNotPresentedRecorded(issued, CertificateEvent.RENEW);
    }

    @Test
    void renewWithoutSecretPastTheWindowExpiresTheAuthorization() {
        Certificate issued = seedIssuedCert();
        activeAuthorizationFor(issued.getUuid());
        CertificateRegistrationAuthorization seeded = authorizationRepository
                .findByCertificateUuid(issued.getUuid())
                .orElseThrow();
        seeded.setExpiresAt(OffsetDateTime.now().minusMinutes(1));
        authorizationRepository.save(seeded);
        String certUuid = issued.getUuid().toString();
        ClientCertificateRenewRequestDto secretless = new ClientCertificateRenewRequestDto();

        ValidationException ex = Assertions
                .assertThrows(ValidationException.class, () -> clientOperationService
                        .renewCertificate(authorityParent, securedRaProfile, certUuid, secretless));
        Assertions
                .assertTrue(ex.getMessage().toLowerCase().contains("expired"),
                        "the window check runs before the missing-secret check");
        Assertions
                .assertEquals(RegistrationState.EXPIRED,
                        authorizationRepository.findByCertificateUuid(issued.getUuid()).orElseThrow().getState());
    }

    @Test
    void repeatedRenewWithoutSecretNeverLocksAndTheCorrectSecretStillRenews() throws Exception {
        // The UI renew and a location renew never send a secret.
        KeyPair keyPair = generateKeyPair();
        Certificate issued = seedIssuedCertWithContent(keyPair);
        registeringAdapter();
        activeAuthorizationFor(issued.getUuid());
        String certUuid = issued.getUuid().toString();
        ClientCertificateRenewRequestDto secretless = new ClientCertificateRenewRequestDto();

        for (int i = 0; i < MAX_FAILED_ATTEMPTS; i++) {
            ValidationException ex = Assertions
                    .assertThrows(ValidationException.class, () -> clientOperationService
                            .renewCertificate(authorityParent, securedRaProfile, certUuid, secretless));
            Assertions.assertTrue(ex.getMessage().contains(CHALLENGE_REQUIRED), "the gate must be what denied it");
        }
        assertNoAttemptSpent(issued.getUuid());

        ClientCertificateRenewRequestDto correct = new ClientCertificateRenewRequestDto();
        correct.setRequest(csrBase64(keyPair, RENEWABLE_SUBJECT_DN));
        correct.setAuthorizationSecret(CHALLENGE);
        clientOperationService.renewCertificate(authorityParent, securedRaProfile, certUuid, correct);

        verify(actionProducer).produceMessage(Mockito.argThat(m -> m.getResourceAction() == ResourceAction.RENEW));
    }

    @Test
    void renewWithWrongSecretIsDeniedAndRecordsRenewEvent() {
        Certificate issued = seedIssuedCert();
        activeAuthorizationFor(issued.getUuid());
        ClientCertificateRenewRequestDto request = new ClientCertificateRenewRequestDto();
        request.setAuthorizationSecret("wrong-secret-9999");
        String certUuid = issued.getUuid().toString();

        Assertions
                .assertThrows(ValidationException.class, () -> clientOperationService
                        .renewCertificate(authorityParent, securedRaProfile, certUuid, request));

        Assertions
                .assertEquals(1,
                        authorizationRepository
                                .findByCertificateUuid(issued.getUuid())
                                .orElseThrow()
                                .getFailedAttempts());
        List<CertificateEventHistory> history = eventHistoryRepository.findByCertificateOrderByCreatedDesc(issued);
        Assertions
                .assertTrue(history.stream().anyMatch(h -> h.getEvent() == CertificateEvent.RENEW),
                        "the failed challenge on the renew path must be recorded as a RENEW event, not ISSUE");
    }

    @Test
    void rekeyWithoutSecretOfChallengeProtectedCertIsDeniedWithoutSpendingAnAttempt() {
        Certificate issued = seedIssuedCert();
        activeAuthorizationFor(issued.getUuid());
        ClientCertificateRekeyRequestDto request = new ClientCertificateRekeyRequestDto();
        String certUuid = issued.getUuid().toString();

        ValidationException ex = Assertions
                .assertThrows(ValidationException.class, () -> clientOperationService
                        .rekeyCertificate(authorityParent, securedRaProfile, certUuid, request));
        Assertions
                .assertTrue(ex.getMessage().contains(CHALLENGE_REQUIRED),
                        "the challenge gate must reject a missing secret as missing");
        assertNoAttemptSpent(issued.getUuid());
        assertNotPresentedRecorded(issued, CertificateEvent.REKEY);
        verify(actionProducer, never()).produceMessage(Mockito.any());
    }

    @Test
    void renewOfCertWithoutAuthorizationProceedsUngated() throws Exception {
        // A certificate without registration authorization renews without challenge verification
        KeyPair keyPair = generateKeyPair();
        Certificate issued = seedIssuedCertWithContent(keyPair);
        // The submit path validates issue attributes through the adapter since #1890, so the factory must
        // return a (no-op) adapter even though renew itself never registers anything.
        registeringAdapter();
        ClientCertificateRenewRequestDto request = new ClientCertificateRenewRequestDto();
        request.setRequest(csrBase64(keyPair, RENEWABLE_SUBJECT_DN));

        ClientCertificateDataResponseDto response = clientOperationService
                .renewCertificate(authorityParent, securedRaProfile, issued.getUuid().toString(), request);

        Assertions
                .assertEquals(0, authorizationRepository.count(),
                        "an unprotected renew must not create any authorization");
        verify(actionProducer).produceMessage(Mockito.argThat(m -> m.getResourceAction() == ResourceAction.RENEW));
        Assertions.assertNotNull(response.getUuid());
    }

    @Test
    void renewWithCorrectChallengeCopiesAuthorizationToSuccessor() throws Exception {
        KeyPair keyPair = generateKeyPair();
        Certificate issued = seedIssuedCertWithContent(keyPair);
        registeringAdapter();
        activeAuthorizationFor(issued.getUuid());
        ClientCertificateRenewRequestDto request = new ClientCertificateRenewRequestDto();
        request.setRequest(csrBase64(keyPair, RENEWABLE_SUBJECT_DN));
        request.setAuthorizationSecret(CHALLENGE);

        ClientCertificateDataResponseDto response = clientOperationService
                .renewCertificate(authorityParent, securedRaProfile, issued.getUuid().toString(), request);

        UUID successorUuid = UUID.fromString(response.getUuid());
        CertificateRegistrationAuthorization copied = authorizationRepository
                .findByCertificateUuid(successorUuid)
                .orElseThrow();
        Assertions.assertEquals(RegistrationState.ACTIVE, copied.getState());
        Assertions.assertEquals(0, copied.getFailedAttempts());
        Assertions
                .assertTrue(registrationChallengeStore.verify(copied, CHALLENGE),
                        "the successor's copied authorization must verify against the same challenge");
        Assertions
                .assertEquals(2, authorizationRepository.count(),
                        "the predecessor keeps its own authorization; the successor gets a copy");
        verify(actionProducer).produceMessage(Mockito.argThat(m -> m.getResourceAction() == ResourceAction.RENEW));
    }

    @Test
    void rekeyWithCorrectChallengeCopiesAuthorizationToSuccessor() throws Exception {
        KeyPair keyPair = generateKeyPair();
        Certificate issued = seedIssuedCertWithContent(keyPair);
        registeringAdapter();
        activeAuthorizationFor(issued.getUuid());
        ClientCertificateRekeyRequestDto request = new ClientCertificateRekeyRequestDto();
        // Rekey demands a different key under the same subject DN.
        request.setRequest(csrBase64(generateKeyPair(), RENEWABLE_SUBJECT_DN));
        request.setAuthorizationSecret(CHALLENGE);

        ClientCertificateDataResponseDto response = clientOperationService
                .rekeyCertificate(authorityParent, securedRaProfile, issued.getUuid().toString(), request);

        UUID successorUuid = UUID.fromString(response.getUuid());
        CertificateRegistrationAuthorization copied = authorizationRepository
                .findByCertificateUuid(successorUuid)
                .orElseThrow();
        Assertions.assertEquals(RegistrationState.ACTIVE, copied.getState());
        Assertions
                .assertTrue(registrationChallengeStore.verify(copied, CHALLENGE),
                        "the successor's copied authorization must verify against the same challenge");
        verify(actionProducer).produceMessage(Mockito.argThat(m -> m.getResourceAction() == ResourceAction.REKEY));
    }

    @Test
    void createsRenewAttributeContentOnTheSuccessor_whenRenewingWithAttributes() throws Exception {
        // given
        var keyPair = generateKeyPair();
        var issued = seedIssuedCertWithContent(keyPair);
        var adapter = (AuthorityProviderAdapter) registeringAdapter();
        when(adapter.listRenewAttributes(Mockito.any(), Mockito.any())).thenReturn(List.of(aDataAttribute().build()));
        var renewAttribute = aCustomAttribute()
                .withUuid(UUID.randomUUID())
                .withName("validityOverride")
                .withStringContent("P90D")
                .build();
        var request = new ClientCertificateRenewRequestDto();
        request.setRequest(csrBase64(keyPair, RENEWABLE_SUBJECT_DN));
        request.setAttributes(List.of(renewAttribute));

        // when
        ClientCertificateDataResponseDto response = clientOperationService
                .renewCertificate(authorityParent, securedRaProfile, issued.getUuid().toString(), request);

        // then
        var successorUuid = UUID.fromString(response.getUuid());
        verify(attributeEngine)
                .createObjectDataAttributesContent(
                        Mockito
                                .argThat(info -> successorUuid.equals(info.objectUuid())
                                        && info.operation() == AttributeOperation.CERTIFICATE_RENEW),
                        Mockito.eq(List.of(renewAttribute)));
        verify(attributeEngine, never()).updateObjectDataAttributesContent(Mockito.any(), Mockito.anyList());
    }

    @Test
    void renewCopyFailureFailsTheSuccessorInsteadOfOrphaningIt() throws Exception {
        // The successor and its PENDING relation commit before the authorization copy; a copy failure must
        // compensate (fail the successor, drop the relation, no enqueue) rather than orphan a REQUESTED
        // successor — and must leave the predecessor's authorization untouched so the holder can retry.
        KeyPair keyPair = generateKeyPair();
        Certificate issued = seedIssuedCertWithContent(keyPair);
        registeringAdapter();
        activeAuthorizationFor(issued.getUuid());
        doThrow(new IllegalStateException("db down"))
                .when(registrationAuthorizationWriter)
                .copyToSuccessor(Mockito.any(), Mockito.any());
        ClientCertificateRenewRequestDto request = new ClientCertificateRenewRequestDto();
        request.setRequest(csrBase64(keyPair, RENEWABLE_SUBJECT_DN));
        request.setAuthorizationSecret(CHALLENGE);
        String certUuid = issued.getUuid().toString();

        Assertions
                .assertThrows(CertificateOperationException.class, () -> clientOperationService
                        .renewCertificate(authorityParent, securedRaProfile, certUuid, request));

        Certificate successor = certificateRepository
                .findAll()
                .stream()
                .filter(c -> !c.getUuid().equals(issued.getUuid()))
                .findFirst()
                .orElseThrow();
        Assertions
                .assertEquals(CertificateState.FAILED, successor.getState(),
                        "the successor must be failed, not left orphaned in REQUESTED");
        Assertions
                .assertEquals(0, certificateRelationRepository.count(),
                        "the PENDING relation must be removed with the failed successor");
        verify(actionProducer, never()).produceMessage(Mockito.any());
        Assertions
                .assertEquals(RegistrationState.ACTIVE,
                        authorizationRepository.findByCertificateUuid(issued.getUuid()).orElseThrow().getState(),
                        "the predecessor's authorization is untouched so the holder can retry the renew");
    }

    @Test
    void rekeyCopyFailureFailsTheSuccessorInsteadOfOrphaningIt() throws Exception {
        KeyPair keyPair = generateKeyPair();
        Certificate issued = seedIssuedCertWithContent(keyPair);
        registeringAdapter();
        activeAuthorizationFor(issued.getUuid());
        doThrow(new IllegalStateException("db down"))
                .when(registrationAuthorizationWriter)
                .copyToSuccessor(Mockito.any(), Mockito.any());
        ClientCertificateRekeyRequestDto request = new ClientCertificateRekeyRequestDto();
        request.setRequest(csrBase64(generateKeyPair(), RENEWABLE_SUBJECT_DN));
        request.setAuthorizationSecret(CHALLENGE);
        String certUuid = issued.getUuid().toString();

        Assertions
                .assertThrows(CertificateOperationException.class, () -> clientOperationService
                        .rekeyCertificate(authorityParent, securedRaProfile, certUuid, request));

        Assertions
                .assertEquals(0, certificateRelationRepository.count(),
                        "the PENDING relation must be removed with the failed successor");
        verify(actionProducer, never()).produceMessage(Mockito.any());
        Assertions
                .assertEquals(1, authorizationRepository.count(),
                        "only the predecessor's authorization remains — no partial copy");
    }

    @Test
    void failsRenewal_whenCopyCompensationThrowsAfterFailingTheSuccessor() throws Exception {
        // given — the copy left the successor an authorization yet reported a failure, and closing that authorization
        // throws once the compensation has already moved the successor to FAILED
        KeyPair keyPair = generateKeyPair();
        Certificate issued = seedIssuedCertWithContent(keyPair);
        registeringAdapter();
        activeAuthorizationFor(issued.getUuid());
        doAnswer(invocation -> {
            UUID successorUuid = invocation.getArgument(1);
            runInOwnTransaction(() -> activeAuthorizationFor(successorUuid));
            throw new IllegalStateException("the copy reported a failure");
        }).when(registrationAuthorizationWriter).copyToSuccessor(Mockito.any(), Mockito.any());
        var closeFailure = new IllegalStateException("closing the copied authorization failed");
        doThrow(closeFailure).when(registrationAuthorizationWriter).close(Mockito.any());
        ClientCertificateRenewRequestDto request = new ClientCertificateRenewRequestDto();
        request.setRequest(csrBase64(keyPair, RENEWABLE_SUBJECT_DN));
        request.setAuthorizationSecret(CHALLENGE);
        String certUuid = issued.getUuid().toString();

        // when
        ThrowingCallable renew = () -> clientOperationService
                .renewCertificate(authorityParent, securedRaProfile, certUuid, request);

        // then
        assertThatThrownBy(renew).isSameAs(closeFailure);
        Certificate successor = certificateRepository
                .findAll()
                .stream()
                .filter(candidate -> !candidate.getUuid().equals(issued.getUuid()))
                .findFirst()
                .orElseThrow();
        assertThat(successor.getState()).isEqualTo(CertificateState.FAILED);
        verify(actionProducer, never()).produceMessage(Mockito.any());
    }

    @Test
    void renewWithCorrectChallengeOfLockedAuthorizationIsDenied() {
        Certificate issued = seedIssuedCert();
        activeAuthorizationFor(issued.getUuid());
        CertificateRegistrationAuthorization seeded = authorizationRepository
                .findByCertificateUuid(issued.getUuid())
                .orElseThrow();
        seeded.setState(RegistrationState.LOCKED);
        authorizationRepository.save(seeded);
        ClientCertificateRenewRequestDto request = new ClientCertificateRenewRequestDto();
        request.setAuthorizationSecret(CHALLENGE);
        String certUuid = issued.getUuid().toString();

        ValidationException ex = Assertions
                .assertThrows(ValidationException.class, () -> clientOperationService
                        .renewCertificate(authorityParent, securedRaProfile, certUuid, request));
        Assertions
                .assertTrue(ex.getMessage().toLowerCase().contains("locked"),
                        "a locked authorization stays fail-closed on the renew path");
    }

    @Test
    void approvalRejectedRestoresRegisteredPlaceholderKeepingAuthorizationActive() throws Exception {
        UUID certUuid = UUID.fromString(registerWithSecret(null)); // REGISTERED placeholder + ACTIVE authorization
        clientOperationInternalService.approvalCreatedAction(certUuid); // issuing it requires approval ->
                                                                        // PENDING_APPROVAL
        Assertions
                .assertEquals(CertificateState.PENDING_APPROVAL,
                        certificateRepository.findByUuid(certUuid).orElseThrow().getState());

        clientOperationInternalService.issueCertificateRejectedAction(certUuid);

        Assertions
                .assertEquals(CertificateState.REGISTERED,
                        certificateRepository.findByUuid(certUuid).orElseThrow().getState(),
                        "a rejected issuance approval restores the placeholder rather than terminating it REJECTED");
        CertificateRegistrationAuthorization auth = authorizationRepository
                .findByCertificateUuid(certUuid)
                .orElseThrow();
        Assertions
                .assertEquals(RegistrationState.ACTIVE, auth.getState(),
                        "the authorization stays ACTIVE so the holder can retry the issue");
        Assertions.assertEquals(1, authorizationRepository.count());
    }

    @Test
    void approvalRejectedDeletesTheRequestItDetaches() throws Exception {
        UUID certUuid = UUID.fromString(registerWithSecret(null));
        clientOperationInternalService.approvalCreatedAction(certUuid);
        String subjectDn = "CN=rejectedRequest";
        CertificateRequestEntity request = certificateRequestRepository
                .saveAndFlush(CertificateRequestEntityBuilder
                        .aCertificateRequest()
                        .withContent(Base64.getEncoder().encodeToString(subjectDn.getBytes(StandardCharsets.UTF_8)))
                        .withSubjectDn(subjectDn)
                        .build());
        Certificate placeholder = certificateRepository.findByUuid(certUuid).orElseThrow();
        placeholder.setCertificateRequest(request);
        placeholder.setCertificateRequestUuid(request.getUuid());
        certificateRepository.saveAndFlush(placeholder);
        ComplianceProfileFixtures
                .associateNewComplianceProfile(complianceProfileRepository, complianceProfileAssociationRepository,
                        Resource.CERTIFICATE_REQUEST, request.getUuid());

        clientOperationInternalService.issueCertificateRejectedAction(certUuid);

        Assertions.assertFalse(certificateRequestRepository.existsById(request.getUuid()));
        Assertions
                .assertFalse(complianceProfileAssociationRepository
                        .existsByResourceAndObjectUuidIn(Resource.CERTIFICATE_REQUEST, List.of(request.getUuid())));
    }

    @Test
    void approvalRejectedOfCertWithoutAuthorizationTerminatesRejected() throws Exception {
        // A cert carrying no registration authorization keeps the terminal REJECTED behaviour on approval rejection.
        X509CertificateEntity cert = aCertificate()
                .withState(CertificateState.PENDING_APPROVAL)
                .withRaProfile(raProfile)
                .withRaProfileUuid(raProfile.getUuid())
                .build();
        UUID uuid = certificateRepository.save(cert).getUuid();

        clientOperationInternalService.issueCertificateRejectedAction(uuid);

        Assertions
                .assertEquals(CertificateState.REJECTED,
                        certificateRepository.findByUuid(uuid).orElseThrow().getState());
        Assertions.assertEquals(0, authorizationRepository.count());
    }

    @Test
    void approvalRejectedRestoresRegisteredPlaceholderWithBindingButNoSecret() throws Exception {
        UUID certUuid = UUID.fromString(registerSyncRegistered()); // operator register: binding, no challenge
                                                                   // authorization
        clientOperationInternalService.approvalCreatedAction(certUuid);
        Assertions
                .assertEquals(CertificateState.PENDING_APPROVAL,
                        certificateRepository.findByUuid(certUuid).orElseThrow().getState());

        clientOperationInternalService.issueCertificateRejectedAction(certUuid);

        Assertions
                .assertEquals(CertificateState.REGISTERED,
                        certificateRepository.findByUuid(certUuid).orElseThrow().getState(),
                        "a no-secret pre-registration is restored too — the binding is the discriminator, not the challenge row");
        Assertions
                .assertTrue(registrationRepository.findByCertificateUuid(certUuid).isPresent(),
                        "the register->issue binding is preserved so the holder can retry");
        Assertions
                .assertEquals(0, authorizationRepository.count(),
                        "a no-secret flow carries no challenge authorization");
    }

    @Test
    void customIssuanceWindowSettingIsAppliedToNewAuthorizations() throws Exception {
        PlatformSettingsDto custom = settingService.getPlatformSettings();
        custom.getCertificates().getRegistration().setDefaultIssuanceWindowDays(30);
        settingsCache.cacheSettings(SettingsSection.PLATFORM, custom);
        try {
            String certUuid = registerWithSecret(null); // no explicit expiry, so the configured default window applies
            CertificateRegistrationAuthorization auth = authorizationRepository
                    .findByCertificateUuid(UUID.fromString(certUuid))
                    .orElseThrow();
            Assertions
                    .assertTrue(auth.getExpiresAt().isAfter(OffsetDateTime.now().plusDays(29)),
                            "the operator-configured 30-day window must be applied, not the 7-day fallback");
        } finally {
            settingsCache.cacheSettings(SettingsSection.PLATFORM, settingService.getPlatformSettings());
        }
    }

    @Test
    void customMaxFailedAttemptsSettingLocksTheAuthorization() throws Exception {
        PlatformSettingsDto custom = settingService.getPlatformSettings();
        custom.getCertificates().getRegistration().setMaxFailedAttempts(2);
        settingsCache.cacheSettings(SettingsSection.PLATFORM, custom);
        try {
            String certUuid = registerWithSecret(null);
            ClientCertificateIssueRequestDto wrong = new ClientCertificateIssueRequestDto();
            wrong.setRequest(generateCsrBase64());
            wrong.setAuthorizationSecret("wrong-secret-9999");
            for (int i = 0; i < 2; i++) {
                Assertions
                        .assertThrows(ValidationException.class, () -> clientOperationService
                                .issueExistingCertificate(authorityParent, securedRaProfile, certUuid, wrong));
            }
            Assertions
                    .assertEquals(RegistrationState.LOCKED,
                            authorizationRepository
                                    .findByCertificateUuid(UUID.fromString(certUuid))
                                    .orElseThrow()
                                    .getState(),
                            "the operator-configured lockout threshold of 2 must be applied, not the 5-attempt fallback");
        } finally {
            settingsCache.cacheSettings(SettingsSection.PLATFORM, settingService.getPlatformSettings());
        }
    }

    @Test
    void registerWithSecretFiresCertificateRegisteredEvent() throws Exception {
        when(registeringAdapter().register(Mockito.any(), Mockito.any(), Mockito.any()))
                .thenReturn(AdapterOperationResult.syncOk(null, null, CertificateType.X509));
        ClientCertificateRegistrationDto request = registrationRequest();
        request.setAuthorizationSecret(CHALLENGE);

        clientOperationService.registerCertificate(authorityParent, securedRaProfile, request);

        ArgumentCaptor<EventMessage> captor = ArgumentCaptor.forClass(EventMessage.class);
        verify(eventProducer).produceMessage(captor.capture());
        Assertions
                .assertEquals(ResourceEvent.CERTIFICATE_REGISTERED, captor.getValue().getEvent(),
                        "a challenge-protected pre-registration fires the Certificate Registered event");
    }

    @Test
    void registerWithoutSecretFiresNoRegistrationEvent() throws Exception {
        when(registeringAdapter().register(Mockito.any(), Mockito.any(), Mockito.any()))
                .thenReturn(AdapterOperationResult.syncOk(null, null, CertificateType.X509));

        clientOperationService.registerCertificate(authorityParent, securedRaProfile, registrationRequest());

        verify(eventProducer, never()).produceMessage(Mockito.any());
    }

    @Test
    void registerSucceedsWhenRegistrationEventProduceFails() throws Exception {
        when(registeringAdapter().register(Mockito.any(), Mockito.any(), Mockito.any()))
                .thenReturn(AdapterOperationResult.syncOk(null, null, CertificateType.X509));
        doThrow(new RuntimeException("broker down")).when(eventProducer).produceMessage(Mockito.any());
        ClientCertificateRegistrationDto request = registrationRequest();
        request.setAuthorizationSecret(CHALLENGE);

        // Best-effort fire: the cert is already committed REGISTERED, so a produce failure must not fail the caller.
        ClientCertificateDataResponseDto response = clientOperationService
                .registerCertificate(authorityParent, securedRaProfile, request);

        X509CertificateEntity cert = X509CertificateEntity
                .from(certificateRepository.findByUuid(UUID.fromString(response.getUuid())).orElseThrow());
        Assertions.assertEquals(CertificateState.REGISTERED, cert.getState());
    }

    @Test
    void registrationStoreFailureFailsPlaceholderInsteadOfOrphaning() {
        // A local authorization-store failure (encryption/persistence) must fail the placeholder via the
        // pre-acceptance catch, not leave it stranded in PENDING_REGISTRATION with no authorization.
        registeringAdapter();
        doThrow(new IllegalStateException("challenge encryption failed"))
                .when(registrationChallengeStore)
                .store(Mockito.any(), Mockito.any());
        ClientCertificateRegistrationDto request = registrationRequest();
        request.setAuthorizationSecret(CHALLENGE);

        Assertions
                .assertThrows(RuntimeException.class,
                        () -> clientOperationService.registerCertificate(authorityParent, securedRaProfile, request));

        Assertions.assertEquals(0, authorizationRepository.count(), "a store failure persists no authorization");
        Assertions
                .assertTrue(
                        certificateRepository
                                .findAll()
                                .stream()
                                .noneMatch(c -> c.getState() == CertificateState.PENDING_REGISTRATION),
                        "a store failure must fail the placeholder, not orphan it in PENDING_REGISTRATION");
    }

    @Test
    void connectorRejectionAfterAuthorizationSavedRemovesTheAuthorization() throws Exception {
        // The authorization row is committed before the connector call; a connector rejection then fails the
        // placeholder, and the registration never became effective, so its encrypted secret must not linger.
        when(registeringAdapter().register(Mockito.any(), Mockito.any(), Mockito.any()))
                .thenThrow(new ConnectorException("authority rejected the registration"));
        ClientCertificateRegistrationDto request = registrationRequest();
        request.setAuthorizationSecret(CHALLENGE);

        Assertions
                .assertThrows(ConnectorException.class,
                        () -> clientOperationService.registerCertificate(authorityParent, securedRaProfile, request));

        Assertions
                .assertEquals(0, authorizationRepository.count(),
                        "a connector rejection after the authorization was saved must remove it");
        Assertions
                .assertTrue(
                        certificateRepository
                                .findAll()
                                .stream()
                                .noneMatch(c -> c.getState() == CertificateState.PENDING_REGISTRATION),
                        "the placeholder is failed, not orphaned in PENDING_REGISTRATION");
    }

    // ── successor pre-registration (sourceCertificateUuid) ──────────────────

    @Test
    void registerWithSourceCertificateLinksPlaceholderAsPendingSuccessor() throws Exception {
        Certificate source = seedIssuedCert();
        when(registeringAdapter().register(Mockito.any(), Mockito.any(), Mockito.any()))
                .thenReturn(AdapterOperationResult.syncOk(null, null, CertificateType.X509));
        ClientCertificateRegistrationDto request = registrationRequest();
        request.setSourceCertificateUuid(source.getUuid());

        String certUuid = clientOperationService
                .registerCertificate(authorityParent, securedRaProfile, request)
                .getUuid();

        CertificateRelation relation = certificateRelationRepository
                .findFirstByIdSuccessorCertificateUuidAndRelationTypeOrderByCreatedAtAsc(UUID.fromString(certUuid),
                        CertificateRelationType.PENDING)
                .orElseThrow();
        Assertions
                .assertEquals(source.getUuid(), relation.getId().getPredecessorCertificateUuid(),
                        "the placeholder must be linked to the source certificate as its pending successor");
        Assertions
                .assertEquals(CertificateState.REGISTERED,
                        certificateRepository.findByUuid(UUID.fromString(certUuid)).orElseThrow().getState());
    }

    @Test
    void platformLevelRegisterWithSourceCertificateLinksToo() throws Exception {
        Certificate source = seedIssuedCert();
        // Adapter without RegisterCapability -> platform-level pre-registration path.
        when(adapterFactory.forAuthority(Mockito.any())).thenReturn(mock(AuthorityProviderAdapter.class));
        ClientCertificateRegistrationDto request = registrationRequest();
        request.setSourceCertificateUuid(source.getUuid());

        String certUuid = clientOperationService
                .registerCertificate(authorityParent, securedRaProfile, request)
                .getUuid();

        Assertions
                .assertTrue(
                        certificateRelationRepository
                                .findFirstByIdSuccessorCertificateUuidAndRelationTypeOrderByCreatedAtAsc(
                                        UUID.fromString(certUuid), CertificateRelationType.PENDING)
                                .isPresent(),
                        "the platform-level path must link the successor the same way as the connector-backed one");
    }

    @Test
    void registerWithUnknownSourceIsRejectedBeforePlaceholder() {
        registeringAdapter();
        ClientCertificateRegistrationDto request = registrationRequest();
        request.setSourceCertificateUuid(UUID.randomUUID());

        Assertions
                .assertThrows(NotFoundException.class,
                        () -> clientOperationService.registerCertificate(authorityParent, securedRaProfile, request));
        Assertions
                .assertEquals(0, certificateRepository.count(),
                        "an unknown source is rejected before the placeholder, leaving no orphaned certificate");
    }

    @Test
    void registerWithNonIssuedSourceIsRejectedBeforePlaceholder() {
        registeringAdapter();
        X509CertificateEntity requested = aCertificate()
                .withState(CertificateState.REQUESTED)
                .withRaProfile(raProfile)
                .withRaProfileUuid(raProfile.getUuid())
                .build();
        UUID sourceUuid = certificateRepository.save(requested).getUuid();
        ClientCertificateRegistrationDto request = registrationRequest();
        request.setSourceCertificateUuid(sourceUuid);

        Assertions
                .assertThrows(ValidationException.class,
                        () -> clientOperationService.registerCertificate(authorityParent, securedRaProfile, request));
        Assertions
                .assertEquals(1, certificateRepository.count(),
                        "only the seeded source row remains — the rejection leaves no placeholder");
    }

    @Test
    void registerWithArchivedSourceIsRejectedBeforePlaceholder() {
        registeringAdapter();
        Certificate archived = seedIssuedCert();
        archived.setArchived(true);
        certificateRepository.save(archived);
        ClientCertificateRegistrationDto request = registrationRequest();
        request.setSourceCertificateUuid(archived.getUuid());

        Assertions
                .assertThrows(ValidationException.class,
                        () -> clientOperationService.registerCertificate(authorityParent, securedRaProfile, request));
        Assertions
                .assertEquals(1, certificateRepository.count(),
                        "only the seeded source row remains — the rejection leaves no placeholder");
    }

    @Test
    void placeholderRollsBackWhenSourceVanishesDuringLinking() {
        // The fresh in-transaction source read aborts before the placeholder is written when the source
        // disappears between the up-front validation and the linking — a missing source must never leave
        // a committed orphan placeholder.
        Certificate source = seedIssuedCert();
        certificateRepository.delete(source);

        Assertions
                .assertThrows(NotFoundException.class, () -> certificateService
                        .createRegistrationPlaceholder(raProfile, "CN=device-1,O=Acme", null, source));

        Assertions
                .assertEquals(0, certificateRepository.count(),
                        "a checked failure during relation creation must roll the placeholder back, not commit an orphan");
    }

    @Test
    void registerWithSourceRequiresUpdatePermissionOnTheSource() {
        // The successor relation mutates the source certificate's lineage, so registering a successor demands
        // object-scoped CERTIFICATE UPDATE on the source — enforced by the proxied evaluatePermissionChain call
        // BEFORE the source is even read, so a denied caller learns nothing about the UUID's existence or state.
        Certificate source = seedIssuedCert();
        registeringAdapter();
        ClientCertificateRegistrationDto request = registrationRequest();
        request.setSourceCertificateUuid(source.getUuid());
        denyResourceAccess(Resource.CERTIFICATE, ResourceAction.UPDATE);

        Assertions
                .assertThrows(AccessDeniedException.class,
                        () -> clientOperationService.registerCertificate(authorityParent, securedRaProfile, request));

        Assertions
                .assertEquals(1, certificateRepository.count(),
                        "only the seeded source row remains — the denial leaves no placeholder");
        Assertions
                .assertEquals(0, certificateRelationRepository.count(),
                        "a denied successor registration must not create a relation");
    }

    @Test
    void connectorRejectionOfSuccessorRegistrationRemovesTheRelation() throws Exception {
        Certificate source = seedIssuedCert();
        when(registeringAdapter().register(Mockito.any(), Mockito.any(), Mockito.any()))
                .thenThrow(new ConnectorException("upstream refused"));
        ClientCertificateRegistrationDto request = registrationRequest();
        request.setSourceCertificateUuid(source.getUuid());

        Assertions
                .assertThrows(ConnectorException.class,
                        () -> clientOperationService.registerCertificate(authorityParent, securedRaProfile, request));

        Assertions
                .assertEquals(0, certificateRelationRepository.count(),
                        "a failed successor registration must not leave a dangling pending relation on the source");
    }

    private String registerWithSecret(OffsetDateTime expiresAt) throws Exception {
        when(registeringAdapter().register(Mockito.any(), Mockito.any(), Mockito.any()))
                .thenReturn(AdapterOperationResult.syncOk(null, null, CertificateType.X509));
        ClientCertificateRegistrationDto request = new ClientCertificateRegistrationDto();
        request.setSubjectDn("CN=device-1,O=Acme");
        request.setAuthorizationSecret(CHALLENGE);
        if (expiresAt != null) {
            request.setExpiresAt(expiresAt);
        }
        return clientOperationService.registerCertificate(authorityParent, securedRaProfile, request).getUuid();
    }

    private Certificate seedIssuedCert() {
        X509CertificateEntity issued = aCertificate()
                .withState(CertificateState.ISSUED)
                .withRaProfile(raProfile)
                .withRaProfileUuid(raProfile.getUuid())
                .build();
        return certificateRepository.save(issued);
    }

    // The subject DN CertificateTestUtil.generateRandomX509Certificate issues under; a rekey CSR must repeat it.
    private static final String RENEWABLE_SUBJECT_DN = "CN=generatedCertificate,O=random";

    /** An ISSUED certificate with real content, so the renew/rekey CSR validations can run against its key. */
    private Certificate seedIssuedCertWithContent(KeyPair keyPair) throws Exception {
        X509Certificate x509 = CertificateTestUtil.generateRandomX509Certificate(keyPair);
        CertificateContent content = new CertificateContent();
        content.setContent(Base64.getEncoder().encodeToString(x509.getEncoded()));
        content.setFingerprint(UUID.randomUUID().toString());
        content = certificateContentRepository.save(content);
        X509CertificateEntity issued = aCertificate()
                .withState(CertificateState.ISSUED)
                .withRaProfile(raProfile)
                .withRaProfileUuid(raProfile.getUuid())
                .withCertificateContent(content)
                .withCertificateContentId(content.getId())
                .build();
        return certificateRepository.save(issued);
    }

    /** Runs the step in a transaction of its own, so what it writes commits whatever the surrounding one does. */
    private void runInOwnTransaction(Runnable step) {
        TransactionTemplate ownTransaction = new TransactionTemplate(transactionManager);
        ownTransaction.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
        ownTransaction.executeWithoutResult(status -> step.run());
    }

    private void activeAuthorizationFor(UUID certificateUuid) {
        CertificateRegistrationAuthorization auth = new CertificateRegistrationAuthorization();
        auth.setCertificateUuid(certificateUuid);
        auth.setState(RegistrationState.ACTIVE);
        auth.setFailedAttempts(0);
        auth.setExpiresAt(OffsetDateTime.now().plusDays(7));
        registrationChallengeStore.store(auth, CHALLENGE);
        authorizationRepository.save(auth);
    }

    private void assertNoAttemptSpent(UUID certificateUuid) {
        CertificateRegistrationAuthorization auth = authorizationRepository
                .findByCertificateUuid(certificateUuid)
                .orElseThrow();
        Assertions.assertEquals(0, auth.getFailedAttempts(), "a missing secret is not a guess and must not be counted");
        Assertions.assertEquals(RegistrationState.ACTIVE, auth.getState());
    }

    private void assertNotPresentedRecorded(Certificate certificate, CertificateEvent event) {
        Assertions
                .assertTrue(
                        eventHistoryRepository
                                .findByCertificateOrderByCreatedDesc(certificate)
                                .stream()
                                .anyMatch(h -> h.getEvent() == event && h.getStatus() == CertificateEventStatus.FAILED
                                        && h.getMessage().contains("not presented")),
                        "the denied %s must be recorded as a challenge not presented".formatted(event));
    }

    private String registerSyncRegistered() throws Exception {
        when(registeringAdapter().register(Mockito.any(), Mockito.any(), Mockito.any()))
                .thenReturn(AdapterOperationResult.syncOk(null, null, CertificateType.X509));
        return register().getUuid();
    }

    private String generateCsrBase64() throws Exception {
        return csrBase64(generateKeyPair(), "CN=device-1,O=Acme");
    }

    private KeyPair generateKeyPair() throws Exception {
        KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("RSA");
        keyPairGenerator.initialize(2048);
        return keyPairGenerator.generateKeyPair();
    }

    private String csrBase64(KeyPair keyPair, String subjectDn) throws Exception {
        PKCS10CertificationRequest csr = new JcaPKCS10CertificationRequestBuilder(new X500Name(subjectDn),
                keyPair.getPublic()).build(new JcaContentSignerBuilder("SHA256withRSA").build(keyPair.getPrivate()));
        return Base64.getEncoder().encodeToString(csr.getEncoded());
    }

    @Test
    void issueExistingReturnsWarnings_whenLenientProfileAndUnmappedExtension() throws Exception {
        // given — a platform-level REGISTERED placeholder, then the RA profile reconfigured lenient with a
        // resolved set that maps only CommonName
        AuthorityProviderAdapter adapter = mock(AuthorityProviderAdapter.class);
        when(adapterFactory.forAuthority(Mockito.any())).thenReturn(adapter);
        String certUuid = register().getUuid();
        persistLenientCommonNameConfig();

        // and — an operator CSR whose subject is that CommonName but which also carries an unmapped extension
        ClientCertificateIssueRequestDto issueRequest = new ClientCertificateIssueRequestDto();
        issueRequest.setRequest(csrWithUnmappedExtensionBase64());

        ClientCertificateDataResponseDto response = clientOperationService
                .issueExistingCertificate(authorityParent, securedRaProfile, certUuid, issueRequest);

        // then — the CSR was accepted and the warning reached the operator
        Assertions
                .assertTrue(
                        response
                                .getRequestAttributeWarnings()
                                .stream()
                                .anyMatch(w -> w.contains("Extension '2.5.29.19' is not allowed")),
                        "the unmapped extension must surface as a warning, got: "
                                + response.getRequestAttributeWarnings());
    }

    @Test
    void issueExistingRejectsUnmappedExtension_whenStrictProfile() throws Exception {
        // given — the same placeholder and CSR, but the RA profile is strict
        AuthorityProviderAdapter adapter = mock(AuthorityProviderAdapter.class);
        when(adapterFactory.forAuthority(Mockito.any())).thenReturn(adapter);
        String certUuid = register().getUuid();
        persistCommonNameConfig(Boolean.TRUE);

        ClientCertificateIssueRequestDto issueRequest = new ClientCertificateIssueRequestDto();
        issueRequest.setRequest(csrWithUnmappedExtensionBase64());

        // when / then — strict rejects before the CSR is attached
        ValidationException ex = Assertions
                .assertThrows(ValidationException.class, () -> clientOperationService
                        .issueExistingCertificate(authorityParent, securedRaProfile, certUuid, issueRequest));
        Assertions.assertTrue(ex.getMessage().contains("request-attribute policy"), ex.getMessage());
        Assertions
                .assertNull(certificateRepository
                        .findByUuid(UUID.fromString(certUuid))
                        .orElseThrow()
                        .getCertificateRequestUuid(), "a rejected CSR must not be attached to the placeholder");
    }

    private void persistLenientCommonNameConfig() {
        persistCommonNameConfig(Boolean.FALSE);
    }

    private void persistCommonNameConfig(Boolean externalCsrValidationStrict) {
        persistCommonNameConfig(externalCsrValidationStrict, AttributeSetMergeMode.STATIC_ONLY);
    }

    private void persistCommonNameConfig(Boolean externalCsrValidationStrict, AttributeSetMergeMode mergeMode) {
        RaProfileCertificateRequestAttributesUpdateDto config = new RaProfileCertificateRequestAttributesUpdateDto();
        config.setRequestAttributes(List.of(CsrAttributes.commonNameAttribute()));
        config.setMergeMode(mergeMode);
        config.setExternalCsrValidationStrict(externalCsrValidationStrict);
        requestAttributeService.updateConfiguration(raProfile, config);
    }

    private String csrWithUnmappedExtensionBase64() throws Exception {
        ExtensionsGenerator extensionsGenerator = new ExtensionsGenerator();
        extensionsGenerator.addExtension(Extension.basicConstraints, false, new BasicConstraints(false));
        KeyPair keyPair = generateKeyPair();
        JcaPKCS10CertificationRequestBuilder builder = new JcaPKCS10CertificationRequestBuilder(
                new X500Name("CN=device-1"), keyPair.getPublic());
        builder.addAttribute(PKCSObjectIdentifiers.pkcs_9_at_extensionRequest, extensionsGenerator.generate());
        PKCS10CertificationRequest csr = builder
                .build(new JcaContentSignerBuilder("SHA256withRSA").build(keyPair.getPrivate()));
        return Base64.getEncoder().encodeToString(csr.getEncoded());
    }

    @Test
    void issueExistingReportsUnresolvableAttributeSetAsServerFailure_notClientFault() throws Exception {
        // given — a REGISTERED placeholder, then a strict RA profile whose merge mode admits the connector set
        // while the authority connector fails to serve it
        AuthorityProviderAdapter adapter = mock(AuthorityProviderAdapter.class);
        when(adapterFactory.forAuthority(Mockito.any())).thenReturn(adapter);
        String certUuid = register().getUuid();
        when(adapter.listCertificateRequestAttributes(Mockito.any(), Mockito.any()))
                .thenThrow(new ConnectorException("authority connector is unavailable"));
        persistCommonNameConfig(Boolean.TRUE, AttributeSetMergeMode.MERGE);

        ClientCertificateIssueRequestDto issueRequest = new ClientCertificateIssueRequestDto();
        issueRequest.setRequest(generateCsrBase64());

        // when / then — an authority outage is a server-side inability, so it must not be shaped into a 422
        // "Invalid certificate signing request" the way a malformed CSR is
        CertificateException ex = Assertions
                .assertThrows(CertificateException.class, () -> clientOperationService
                        .issueExistingCertificate(authorityParent, securedRaProfile, certUuid, issueRequest));
        Assertions.assertTrue(ex.getMessage().contains("the authority connector is unavailable"), ex.getMessage());
        // The connector exception's message is the authority's raw response body, and the CertificateException
        // advice appends cause messages to the response — so the cause must not travel with it.
        Assertions
                .assertNull(ex.getCause(),
                        "the connector cause must not reach the REST layer, which echoes cause messages");
    }
}
