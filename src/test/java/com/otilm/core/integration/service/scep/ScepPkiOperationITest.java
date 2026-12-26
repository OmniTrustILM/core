package com.otilm.core.integration.service.scep;

import com.github.tomakehurst.wiremock.WireMockServer;
import com.github.tomakehurst.wiremock.client.WireMock;
import com.github.tomakehurst.wiremock.extension.Extension;
import com.otilm.api.exception.MessageHandlingException;
import com.otilm.api.model.client.approval.ApprovalStatusEnum;
import com.otilm.api.model.client.connector.v2.ConnectorVersion;
import com.otilm.api.model.common.enums.cryptography.KeyAlgorithm;
import com.otilm.api.model.common.enums.cryptography.KeyFormat;
import com.otilm.api.model.common.enums.cryptography.KeyType;
import com.otilm.api.model.connector.cryptography.enums.TokenInstanceStatus;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.certificate.CertificateEvent;
import com.otilm.api.model.core.certificate.CertificateEventStatus;
import com.otilm.api.model.core.certificate.CertificateOperation;
import com.otilm.api.model.core.certificate.CertificateRelationType;
import com.otilm.api.model.core.certificate.CertificateState;
import com.otilm.api.model.core.certificate.CertificateValidationStatus;
import com.otilm.api.model.core.connector.ConnectorStatus;
import com.otilm.api.model.core.enums.CertificateProtocol;
import com.otilm.api.model.core.enums.CertificateRequestFormat;
import com.otilm.api.model.core.other.ResourceEvent;
import com.otilm.api.model.core.protocol.ProtocolChallengeSource;
import com.otilm.api.model.core.scep.FailInfo;
import com.otilm.api.model.core.scep.MessageType;
import com.otilm.api.model.core.scep.PkiStatus;
import com.otilm.api.model.core.v2.ClientCertificateRequestDto;
import com.otilm.core.certificate.type.CertificateTypeHandlerRegistry;
import com.otilm.core.certificate.type.X509CertificateTypeHandler;
import com.otilm.core.dao.entity.Approval;
import com.otilm.core.dao.entity.ApprovalProfileVersion;
import com.otilm.core.dao.entity.AuthorityInstanceReference;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.entity.CertificateContent;
import com.otilm.core.dao.entity.Connector;
import com.otilm.core.dao.entity.CryptographicKey;
import com.otilm.core.dao.entity.CryptographicKeyItem;
import com.otilm.core.dao.entity.RaProfile;
import com.otilm.core.dao.entity.TokenInstanceReference;
import com.otilm.core.dao.entity.X509CertificateEntity;
import com.otilm.core.dao.entity.scep.ScepProfile;
import com.otilm.core.dao.entity.scep.ScepTransaction;
import com.otilm.core.dao.repository.ApprovalProfileVersionRepository;
import com.otilm.core.dao.repository.ApprovalRepository;
import com.otilm.core.dao.repository.AuthorityInstanceReferenceRepository;
import com.otilm.core.dao.repository.CertificateContentRepository;
import com.otilm.core.dao.repository.CertificateProtocolAssociationRepository;
import com.otilm.core.dao.repository.CertificateRelationRepository;
import com.otilm.core.dao.repository.CertificateRepository;
import com.otilm.core.dao.repository.ConnectorInterfaceRepository;
import com.otilm.core.dao.repository.ConnectorRepository;
import com.otilm.core.dao.repository.CryptographicKeyItemRepository;
import com.otilm.core.dao.repository.RaProfileRepository;
import com.otilm.core.dao.repository.TokenInstanceReferenceRepository;
import com.otilm.core.dao.repository.scep.ScepProfileRepository;
import com.otilm.core.dao.repository.scep.ScepTransactionRepository;
import com.otilm.core.messaging.jms.listeners.ActionsListener;
import com.otilm.core.messaging.jms.producers.ActionProducer;
import com.otilm.core.messaging.jms.producers.EventProducer;
import com.otilm.core.messaging.model.ActionMessage;
import com.otilm.core.model.auth.CertificateProtocolInfo;
import com.otilm.core.model.auth.ResourceAction;
import com.otilm.core.serialization.ObjectMapperFactory;
import com.otilm.core.service.ApprovalInternalService;
import com.otilm.core.service.CertificateEventHistoryInternalService;
import com.otilm.core.service.CertificateInternalService;
import com.otilm.core.service.RaProfileExternalService;
import com.otilm.core.service.scep.ScepExternalService;
import com.otilm.core.service.scep.ScepMessageTestData;
import com.otilm.core.service.scep.impl.ScepServiceImpl;
import com.otilm.core.service.scep.message.ScepConstants;
import com.otilm.core.service.v2.impl.ClientOperationServiceImpl;
import com.otilm.core.util.AuthServiceWireMockStubs;
import com.otilm.core.util.BaseSpringBootTest;
import com.otilm.core.util.CertificateUtil;
import com.otilm.core.util.LoopbackWireMock;
import com.otilm.core.util.PkiFixtures;
import com.otilm.core.util.PkiFixtures.Ca;
import com.otilm.core.util.PkiFixtures.RevocationSources;
import com.otilm.core.util.SecretEncodingVersion;
import com.otilm.core.util.SecretsUtil;
import com.otilm.core.util.SqlCapture;
import com.otilm.core.util.WireMockResponseGate;
import com.otilm.core.util.builders.V3ConnectorStubs;
import com.otilm.core.util.mockbeans.ProducerMocks;
import com.otilm.core.util.seeders.ApprovalProfileSeeder;
import com.otilm.core.util.seeders.CertificateInventorySeeder;
import com.otilm.core.util.seeders.CryptographicKeySeeder;
import com.otilm.core.util.seeders.EstRouteSeeder;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.Security;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Stream;
import org.aopalliance.intercept.MethodInterceptor;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.ASN1String;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.cms.CMSException;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.cms.SignerInformation;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Named;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.NullSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.ArgumentCaptor;
import org.springframework.aop.framework.Advised;
import org.springframework.aop.support.NameMatchMethodPointcutAdvisor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.filter.annotation.TypeExcludeFilters;
import org.springframework.context.annotation.Import;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import static com.otilm.core.util.KeyMetaFixtures.keyIdMeta;
import static com.otilm.core.util.RestrictedTypeHandlerFixtures.registryWithX509Lacking;
import static com.otilm.core.util.builders.CertificateBuilder.aCertificate;
import static com.otilm.core.util.seeders.CryptographicKeySeeder.KeyItemSpec.signingPrivateKey;
import static com.otilm.core.util.seeders.CryptographicKeySeeder.KeyItemSpec.verifyingPublicKey;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Named.named;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

/**
 * End-to-end PKIOperation tests: a real signed CMS PKCSReq goes in, and the assertion is on what a SCEP client actually
 * receives. Issue #1887 was a renewal request answered with an {@code application/json} HTTP 500 the client cannot
 * parse, so the contract under test is that the endpoint always replies in {@code application/x-pki-message}.
 *
 * <p>
 * The profile's CA key is EC, so the request's password recipient is opened with the challenge password and no
 * connector decrypt call is needed. Signing the response does go through the token connector, which WireMock stubs —
 * the returned signature is not independently verified, so a well-formed value suffices to exercise the real
 * response-building path. Issuance is deliberately left unstubbed: these tests are about the protocol envelope, not
 * about the authority.
 * </p>
 */
@Import(ProducerMocks.class)
@TypeExcludeFilters(ProducerMocks.MockedProducersTypeExcludeFilter.class)
class ScepPkiOperationITest extends BaseSpringBootTest {

    private static final String SCEP_PROFILE_NAME = "pkiOperationProfile";
    private static final String CA_DN = "CN=Test SCEP CA";
    private static final String HELD_RENEWAL_DNS_NAME = "Device.lab.example";
    private static final UUID APPROVER_UUID = UUID.fromString("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa");

    static {
        Security.addProvider(new BouncyCastleProvider());
    }

    @Autowired
    private ScepExternalService scepService;
    @Autowired
    private ScepProfileRepository scepProfileRepository;
    @Autowired
    private RaProfileRepository raProfileRepository;
    @Autowired
    private JdbcTemplate jdbcTemplate;
    @Autowired
    private CertificateRepository certificateRepository;
    @Autowired
    private CertificateInternalService certificateService;
    @Autowired
    private CertificateEventHistoryInternalService certificateHistory;
    @Autowired
    private CertificateContentRepository certificateContentRepository;
    @Autowired
    private ConnectorRepository connectorRepository;
    @Autowired
    private ConnectorInterfaceRepository connectorInterfaces;
    @Autowired
    private AuthorityInstanceReferenceRepository authorityInstanceReferenceRepository;
    @Autowired
    private TokenInstanceReferenceRepository tokenInstanceReferenceRepository;
    @Autowired
    private ScepTransactionRepository scepTransactionRepository;
    @Autowired
    private CryptographicKeySeeder cryptographicKeySeeder;
    @Autowired
    private CryptographicKeyItemRepository cryptographicKeyItemRepository;
    @Autowired
    private ClientOperationServiceImpl clientOperationServiceImpl;
    @Autowired
    private X509CertificateTypeHandler x509Handler;
    @Autowired
    private CertificateTypeHandlerRegistry typeHandlerRegistry;

    @Autowired
    private ActionProducer actionProducer;
    @Autowired
    private EventProducer eventProducer;
    @Autowired
    private PlatformTransactionManager transactionManager;
    @Autowired
    private ApprovalInternalService approvalService;
    @Autowired
    private CertificateRelationRepository certificateRelations;
    @Autowired
    private CertificateProtocolAssociationRepository protocolAssociations;
    @Autowired
    private CertificateInventorySeeder certificateInventory;
    @Autowired
    private EstRouteSeeder routes;

    @Autowired
    private ApprovalProfileSeeder approvals;
    @Autowired
    private ApprovalRepository approvalRepository;
    @Autowired
    private ApprovalProfileVersionRepository approvalProfileVersions;
    @Autowired
    private RaProfileExternalService raProfileService;
    @Autowired
    private ActionsListener actionsListener;

    private WireMockServer mockServer;
    private WireMockServer renewalAuthority;
    private RaProfile raProfile;
    private ScepProfile scepProfile;

    @BeforeEach
    void setUp() throws Exception {
        mockServer = new WireMockServer(LoopbackWireMock.options());
        mockServer.start();
        WireMock.configureFor(LoopbackWireMock.HOST, mockServer.port());

        Connector connector = new Connector();
        connector.setName("scepTestConnector");
        connector.setUrl(LoopbackWireMock.url(mockServer));
        connector.setVersion(ConnectorVersion.V1);
        connector.setStatus(ConnectorStatus.CONNECTED);
        connector = connectorRepository.save(connector);

        AuthorityInstanceReference authorityInstance = new AuthorityInstanceReference();
        authorityInstance.setName("scepTestAuthority");
        authorityInstance.setConnector(connector);
        authorityInstance.setConnectorUuid(connector.getUuid());
        authorityInstance.setKind("sample");
        authorityInstance.setAuthorityInstanceUuid("1l");
        authorityInstance = authorityInstanceReferenceRepository.save(authorityInstance);

        raProfile = new RaProfile();
        raProfile.setName("scepTestRaProfile");
        raProfile.setEnabled(true);
        raProfile.setAuthorityInstanceReference(authorityInstance);
        raProfile = raProfileRepository.save(raProfile);

        TokenInstanceReference tokenInstance = new TokenInstanceReference();
        tokenInstance.setStatus(TokenInstanceStatus.CONNECTED);
        tokenInstance.setName("scepTestTokenInstance");
        tokenInstance.setConnector(connector);
        tokenInstance.setConnectorUuid(connector.getUuid());
        tokenInstance.setKind("sample");
        tokenInstance.setTokenInstanceUuid("22222222-2222-2222-2222-222222222222");
        tokenInstance = tokenInstanceReferenceRepository.save(tokenInstance);

        KeyPair caKeyPair = KeyPairGenerator.getInstance("EC").generateKeyPair();
        CryptographicKey caKey = cryptographicKeySeeder
                .seedKey("scepCaKey", null, tokenInstance,
                        signingPrivateKey(KeyAlgorithm.ECDSA).withMaterial(KeyFormat.PRKI, "placeholder"),
                        verifyingPublicKey(KeyAlgorithm.ECDSA)
                                .withMaterial(KeyFormat.SPKI,
                                        Base64.getEncoder().encodeToString(caKeyPair.getPublic().getEncoded())));

        Certificate caCertificate = storeCertificate(selfSignedEcCertificate(caKeyPair), caKey, null);

        scepProfile = new ScepProfile();
        scepProfile.setName(SCEP_PROFILE_NAME);
        scepProfile.setDescription("PKIOperation end-to-end profile");
        scepProfile.setEnabled(true);
        scepProfile.setRequireManualApproval(false);
        scepProfile.setIncludeCaCertificate(true);
        scepProfile.setChallengePassword(ScepMessageTestData.CHALLENGE_PASSWORD);
        scepProfile.setCaCertificate(caCertificate);
        scepProfile.setRaProfile(raProfile);
        scepProfile = scepProfileRepository.save(scepProfile);

        stubTokenSigning();
    }

    @AfterEach
    void tearDown() {
        if (renewalAuthority != null) {
            renewalAuthority.stop();
        }
        mockServer.stop();
    }

    /**
     * The reported defect (#1887) at the entry point: a renewal PKCSReq signed with an existing certificate and
     * carrying no challengePassword must not be rejected for a missing shared secret, and must be answered in the SCEP
     * format rather than as a JSON error.
     */
    @Test
    void renewalWithoutChallengePassword_isNotRejectedForAMissingSecret() throws Exception {
        registerSignerCertificate();

        ResponseEntity<Object> response = scepService
                .handlePost(SCEP_PROFILE_NAME, ScepServiceImpl.SCEP_OPERATION_PKI_OPERATION,
                        ScepMessageTestData.passwordEnvelopedPkcsReq(null));

        assertScepFormatted(response);
        // Issuance is unstubbed, so the outcome is a failure — but it must not be the challenge password one.
        assertNotEquals(FailInfo.BAD_MESSAGE_CHECK.getValue(),
                Integer.parseInt(attribute(response, ScepConstants.id_failInfo)),
                "the renewal must get past the challenge password gate");
    }

    @ParameterizedTest
    @MethodSource("renewalWireTypesAndOperations")
    void submitsOneSuccessorWithInheritedInventory_whenTheRenewalIsRetried(MessageType wireType, ResourceAction action)
            throws Exception {
        // given
        RenewalClient client = seedRenewalClient();
        var expected = certificateInventory.seedMetadata(client.predecessor());
        KeyPair requestKey = action == ResourceAction.RENEW ? client.keyPair() : rsaKeyPair();
        byte[] csr = ScepMessageTestData.renewalCsr(requestKey, null);
        byte[] request = renewalMessage(client, wireType, csr);

        doAnswer(invocation -> {
            ActionMessage submitted = invocation.getArgument(0);
            assertThat(loadTrackedSuccessor(client)).isEqualTo(submitted.getResourceUuid());
            return null;
        }).when(actionProducer).produceMessage(any());

        // when
        ResponseEntity<Object> submission = postRenewalRequest(request);
        ResponseEntity<Object> retry = postRenewalRequest(request);

        // then
        assertRenewalStatus(submission, PkiStatus.PENDING);
        assertRenewalStatus(retry, PkiStatus.PENDING);
        ArgumentCaptor<ActionMessage> message = ArgumentCaptor.forClass(ActionMessage.class);
        verify(actionProducer).produceMessage(message.capture());
        UUID successor = loadTrackedSuccessor(client);
        assertThat(message.getValue().getResourceAction()).isEqualTo(action);
        assertThat(message.getValue().isManualApprovalRequired()).isFalse();
        assertThat(message.getValue().getResourceUuid()).isEqualTo(successor);
        assertThat(certificateRelations
                .findFirstByIdSuccessorCertificateUuidAndRelationTypeOrderByCreatedAtAsc(successor,
                        CertificateRelationType.PENDING))
                .get()
                .satisfies(relation -> assertThat(relation.getId().getPredecessorCertificateUuid())
                        .isEqualTo(client.predecessor().getUuid()));
        assertThat(certificateInventory.readMetadata(successor)).isEqualTo(expected);
        assertThat(protocolAssociations.findByCertificateUuid(successor)).get().satisfies(attribution -> {
            assertThat(attribution.getProtocol()).isEqualTo(CertificateProtocol.SCEP);
            assertThat(attribution.getProtocolProfileUuid()).isEqualTo(scepProfile.getUuid());
        });
    }

    @Test
    void renews_whenCoreIssuedThePredecessorWithoutScepAttribution() throws Exception {
        // given
        RenewalClient fixture = seedRenewalClient();
        KeyPair keys = rsaKeyPair();
        byte[] csr = ScepMessageTestData.renewalCsr(keys, null);
        var directRequest = new ClientCertificateRequestDto();
        directRequest.setFormat(CertificateRequestFormat.PKCS10);
        directRequest.setRequest(Base64.getEncoder().encodeToString(csr));
        directRequest.setRaProfileUuid(raProfile.getUuid());
        UUID predecessorUuid = UUID
                .fromString(clientOperationServiceImpl.submitCertificateRequest(directRequest, null).getUuid());
        Instant now = Instant.now();
        X509Certificate signer = PkiFixtures
                .clientCertificateFor(fixture.issuer(), keys, now.minus(30, ChronoUnit.DAYS),
                        now.plus(10, ChronoUnit.DAYS), ScepMessageTestData.SUBJECT_DN);
        Certificate predecessor = completeIssuance(predecessorUuid, signer);
        var client = new RenewalClient(predecessor, signer, keys, fixture.issuer());
        assertThat(protocolAssociations.findByCertificateUuid(predecessorUuid)).isEmpty();

        // when
        assertRenewalStatus(renewalMessage(client, MessageType.RENEWAL_REQ, csr), PkiStatus.PENDING);

        // then
        assertThat(publishedAction().getResourceUuid()).isEqualTo(loadTrackedSuccessor(client));
    }

    @ParameterizedTest
    @EnumSource(value = CertificateProtocol.class, names = {"SCEP", "CMP"})
    void preservesTheRenewalRoute_whenAttributingTheSuccessorAgain(CertificateProtocol protocol) throws Exception {
        // given
        RenewalClient client = seedRenewalClient();
        byte[] request = renewalMessage(client, MessageType.RENEWAL_REQ,
                ScepMessageTestData.renewalCsr(client.keyPair(), null));
        assertRenewalStatus(request, PkiStatus.PENDING);
        UUID successor = loadTrackedSuccessor(client);
        CertificateProtocolInfo attribution = protocol == CertificateProtocol.SCEP
                ? CertificateProtocolInfo.Scep(scepProfile.getUuid())
                : CertificateProtocolInfo.Cmp(null);

        // when
        certificateService.applyProtocolAssociations(successor, attribution);

        // then
        assertThat(protocolAssociations.findByCertificateUuid(successor)).get().satisfies(association -> {
            assertThat(association.getProtocol()).isEqualTo(protocol);
            assertThat(association.getScepRenewalRaProfileUuid()).isEqualTo(raProfile.getUuid());
            assertThat(association.getScepRenewalAuthorityUuid())
                    .isEqualTo(raProfile.getAuthorityInstanceReferenceUuid());
            assertThat(association.getScepRenewalAuthorityRevision())
                    .isEqualTo(raProfile.getAuthorityBindingRevision());
        });
    }

    @ParameterizedTest
    @EnumSource(value = MessageType.class, names = {"RENEWAL_REQ", "PKCS_REQ"})
    void renews_whenTheRequestedDnsSanDiffersOnlyInCase(MessageType wireType) throws Exception {
        // given
        RenewalClient client = seedRenewalClient(
                new GeneralName[]{new GeneralName(GeneralName.dNSName, HELD_RENEWAL_DNS_NAME)});
        long certificates = certificateRepository.count();
        String caseOnlyDnsName = "device.lab.example";
        byte[] csr = ScepMessageTestData.renewalCsr(client.keyPair(), null, caseOnlyDnsName);

        // when
        ResponseEntity<Object> response = postRenewalRequest(renewalMessage(client, wireType, csr));

        // then
        assertRenewalStatus(response, PkiStatus.PENDING);
        UUID successor = loadTrackedSuccessor(client);
        assertThat(certificateRepository.count()).isEqualTo(certificates + 1);
        assertThat(certificateRelations
                .findFirstByIdSuccessorCertificateUuidAndRelationTypeOrderByCreatedAtAsc(successor,
                        CertificateRelationType.PENDING))
                .get()
                .extracting(relation -> relation.getId().getPredecessorCertificateUuid())
                .isEqualTo(client.predecessor().getUuid());
        ActionMessage action = publishedAction();
        assertThat(action.getResourceAction()).isEqualTo(ResourceAction.RENEW);
        assertThat(action.getResourceUuid()).isEqualTo(successor);
    }

    @ParameterizedTest
    @CsvSource({"RENEWAL_REQ, BAD_REQUEST", "PKCS_REQ, BAD_MESSAGE_CHECK"})
    void refusesRenewal_whenARequestedDnsSanIsNotHeld(MessageType wireType, FailInfo failInfo) throws Exception {
        // given
        RenewalClient client = seedRenewalClient(
                new GeneralName[]{new GeneralName(GeneralName.dNSName, HELD_RENEWAL_DNS_NAME)});
        long certificates = certificateRepository.count();
        String caseOnlyDnsName = "device.lab.example";
        String unheldDnsName = "other.lab.example";
        byte[] csr = ScepMessageTestData.renewalCsr(client.keyPair(), null, caseOnlyDnsName, unheldDnsName);

        // when
        ResponseEntity<Object> response = postRenewalRequest(renewalMessage(client, wireType, csr));

        // then
        assertRenewalStatus(response, PkiStatus.FAILURE);
        assertThat(attribute(response, ScepConstants.id_failInfo)).isEqualTo(String.valueOf(failInfo.getValue()));
        assertThat(certificateRepository.count()).isEqualTo(certificates);
        assertThat(scepTransactionRepository
                .findAllByTransactionIdAndScepProfile(ScepMessageTestData.TRANSACTION_ID, scepProfile)).isEmpty();
        verify(actionProducer, never()).produceMessage(any());
    }

    @ParameterizedTest
    @EnumSource(value = MessageType.class, names = {"RENEWAL_REQ", "PKCS_REQ"})
    void renews_whenTheSameRaProfileIsEdited(MessageType wireType) throws Exception {
        // given
        RenewalClient client = seedRenewalClient();
        // This is the initial legacy generation with the migration's saved audit cutoff.
        jdbcTemplate
                .update("UPDATE ra_profile SET authority_binding_revision = NULL, authority_bound_since = i_upd WHERE uuid = ?",
                        raProfile.getUuid());
        LocalDateTime boundSince = authorityBindingDate();
        RaProfile editable = raProfileRepository.findByUuid(raProfile.getUuid()).orElseThrow();
        editable.setDescription("Edited after the original request");
        RaProfile edited = raProfileRepository.saveAndFlush(editable);
        assertThat(edited.getUpdated()).isAfter(client.predecessor().getCreated());
        assertThat(edited.getAuthorityBindingRevision()).isNull();
        assertThat(authorityBindingDate()).isEqualTo(boundSince);
        byte[] request = renewalMessage(client, wireType, ScepMessageTestData.renewalCsr(client.keyPair(), null));

        // when
        assertRenewalStatus(request, PkiStatus.PENDING);

        // then
        ActionMessage action = publishedAction();
        assertThat(action.getResourceAction()).isEqualTo(ResourceAction.RENEW);
        assertThat(action.getResourceUuid()).isEqualTo(loadTrackedSuccessor(client));
    }

    @Test
    void rollsBack_whenTheAuthorityIsReboundAfterRenewalAuthentication() throws Exception {
        // given
        WireMockResponseGate gate = new WireMockResponseGate();
        RenewalClient client = seedRenewalClient(gate);
        UUID originalAuthority = raProfile.getAuthorityInstanceReferenceUuid();
        UUID alternateAuthority = authorityInstanceReferenceRepository.save(new AuthorityInstanceReference()).getUuid();
        LocalDateTime boundSince = authorityBindingDate();
        long certificates = certificateRepository.count();
        byte[] request = renewalMessage(client, MessageType.RENEWAL_REQ,
                ScepMessageTestData.renewalCsr(client.keyPair(), null));

        // when
        CountDownLatch release = gate.hold("/v3/authorityProvider/certificates/renew/attributes");
        ResponseEntity<Object> response;
        try (var threads = Executors.newSingleThreadExecutor()) {
            var renewal = threads.submit(renewalRequestOnAnotherThread(new CountDownLatch(0), request));
            try {
                gate.awaitHeld();
                rebindAuthority(alternateAuthority);
                rebindAuthority(originalAuthority);
                restoreAuthorityBindingDate(boundSince);
            } finally {
                release.countDown();
            }
            response = renewal.get(30, TimeUnit.SECONDS);
        }

        // then
        assertThat(gate.timedOut()).isFalse();
        assertScepFormatted(response);
        assertThat(attribute(response, ScepConstants.id_pkiStatus))
                .isEqualTo(String.valueOf(PkiStatus.FAILURE.getValue()));
        assertThat(certificateRepository.count()).isEqualTo(certificates);
        assertThat(scepTransactionRepository
                .findAllByTransactionIdAndScepProfile(ScepMessageTestData.TRANSACTION_ID, scepProfile)).isEmpty();
        verify(actionProducer, never()).produceMessage(any());
    }

    @ParameterizedTest
    @EnumSource(value = ResourceAction.class, names = {"RENEW", "REKEY"})
    void holdsTheSuccessorInCoreApproval_whenTheProfileRequiresManualRenewalApproval(ResourceAction operation)
            throws Exception {
        // given
        RenewalClient client = seedRenewalClient();
        requireManualApproval();
        approvals.requireApproval(raProfile, APPROVER_UUID);
        KeyPair requestKey = operation == ResourceAction.RENEW ? client.keyPair() : rsaKeyPair();
        byte[] request = renewalMessage(client, MessageType.RENEWAL_REQ,
                ScepMessageTestData.renewalCsr(requestKey, null));
        byte[] poll = renewalMessage(client, MessageType.CERT_POLL, renewalPollData(client));

        // when
        ResponseEntity<Object> submission = postRenewalRequest(request);

        // then
        assertRenewalStatus(submission, PkiStatus.PENDING);
        ActionMessage action = publishedAction();
        assertThat(action.getResourceAction()).isEqualTo(operation);
        assertThat(action.isManualApprovalRequired()).isTrue();

        // when
        actionsListener.processMessage(action);
        actionsListener.processMessage(action);
        ResponseEntity<Object> awaitingApproval = postRenewalRequest(poll);

        // then
        UUID successor = loadTrackedSuccessor(client);
        assertThat(certificateRepository.findByUuid(successor))
                .get()
                .extracting(Certificate::getState)
                .isEqualTo(CertificateState.PENDING_APPROVAL);
        var approval = approvalRepository
                .findByResourceAndObjectUuidAndStatus(Resource.CERTIFICATE, successor, ApprovalStatusEnum.PENDING);
        assertThat(approval).isNotNull();
        assertThat(approval.getAction()).isEqualTo(operation);
        assertThat(approvalRepository.count()).isEqualTo(1);
        assertRenewalStatus(awaitingApproval, PkiStatus.PENDING);
        assertNoAuthorityIssueOrRenew();

        // given
        V3ConnectorStubs.stubV3RenewAsync(renewalAuthority);

        // when
        approvals.approveAs(APPROVER_UUID, approval.getUuid());

        // then
        ArgumentCaptor<ActionMessage> messages = ArgumentCaptor.forClass(ActionMessage.class);
        verify(actionProducer, times(2)).produceMessage(messages.capture());
        ActionMessage decision = messages.getAllValues().getLast();
        assertThat(decision.getApprovalUuid()).isEqualTo(approval.getUuid());

        // given
        WireMockServer auth = AuthServiceWireMockStubs.startImpersonating(action.getUserUuid(), "scep-test-user");

        // when
        try {
            actionsListener.processMessage(onTheWire(decision));
        } finally {
            auth.stop();
        }

        // then
        assertThat(certificateRepository.findByUuid(successor))
                .get()
                .extracting(Certificate::getState)
                .isEqualTo(CertificateState.PENDING_ISSUE);
        renewalAuthority.verify(1, WireMock.postRequestedFor(WireMock.urlEqualTo(V3ConnectorStubs.RENEW_PATH)));
    }

    @ParameterizedTest
    @CsvSource({
            "RENEW, false, false",
            "RENEW, true, false",
            "REKEY, false, false",
            "REKEY, true, false",
            "RENEW, false, true",
            "REKEY, true, true"})
    void rejectsApprovedScepReplacement_whenTheAuthorityBindingChanged(ResourceAction operation, boolean movesBack,
            boolean profileDeleted) throws Exception {
        // given
        RenewalClient client = seedRenewalClient();
        requireManualApproval();
        approvals.requireApproval(raProfile, APPROVER_UUID);
        KeyPair requestKey = operation == ResourceAction.RENEW ? client.keyPair() : rsaKeyPair();
        byte[] request = renewalMessage(client, MessageType.RENEWAL_REQ,
                ScepMessageTestData.renewalCsr(requestKey, null));
        assertRenewalStatus(request, PkiStatus.PENDING);
        ActionMessage action = publishedAction();
        assertThat(action.getResourceAction()).isEqualTo(operation);
        actionsListener.processMessage(action);
        UUID successor = loadTrackedSuccessor(client);
        var approval = approvalRepository
                .findByResourceAndObjectUuidAndStatus(Resource.CERTIFICATE, successor, ApprovalStatusEnum.PENDING);
        assertThat(approval).isNotNull();
        WireMockServer alternate = LoopbackWireMock.start();
        WireMockServer auth = AuthServiceWireMockStubs.startImpersonating(action.getUserUuid(), "scep-test-user");
        try {
            UUID originalAuthority = raProfile.getAuthorityInstanceReferenceUuid();
            UUID alternateAuthority = routes
                    .seedRaProfileOnV3Authority(alternate, "replacement-ra")
                    .getAuthorityInstanceReferenceUuid();
            V3ConnectorStubs.stubV3RenewAsync(renewalAuthority);
            V3ConnectorStubs.stubV3RenewAsync(alternate);
            LocalDateTime boundSince = authorityBindingDate();
            rebindAuthority(alternateAuthority);
            if (movesBack) {
                rebindAuthority(originalAuthority);
                // The worker must reject a new revision even when the binding date has not advanced.
                restoreAuthorityBindingDate(boundSince);
            }
            if (profileDeleted) {
                // The production SCEP profile FK removes these mappings on deletion.
                scepTransactionRepository
                        .deleteAllInBatch(scepTransactionRepository
                                .findAllByTransactionIdAndScepProfile(ScepMessageTestData.TRANSACTION_ID, scepProfile));
                scepProfileRepository.delete(scepProfile);
            }
            approvals.approveAs(APPROVER_UUID, approval.getUuid());
            ArgumentCaptor<ActionMessage> messages = ArgumentCaptor.forClass(ActionMessage.class);
            verify(actionProducer, times(2)).produceMessage(messages.capture());
            ActionMessage decision = onTheWire(messages.getAllValues().getLast());

            // when
            ThrowingCallable dispatch = () -> actionsListener.processMessage(decision);

            // then
            assertThatThrownBy(dispatch)
                    .isInstanceOf(MessageHandlingException.class)
                    .hasMessageContaining("authority binding changed");
            assertThat(certificateRepository.findByUuid(successor))
                    .get()
                    .extracting(Certificate::getState, Certificate::getPendingIssueClaimedAt)
                    .containsExactly(CertificateState.FAILED, null);
            assertThat(certificateRepository.findByUuid(client.predecessor().getUuid()))
                    .get()
                    .extracting(Certificate::getState)
                    .isEqualTo(CertificateState.ISSUED);
            assertNoAuthorityIssueOrRenew();
            alternate.verify(0, WireMock.postRequestedFor(WireMock.urlEqualTo(V3ConnectorStubs.RENEW_PATH)));
        } finally {
            auth.stop();
            alternate.stop();
        }
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void refusesManualRenewal_whenNoApprovalPolicyCanHoldTheSuccessor(boolean emptyLatestVersion) throws Exception {
        // given
        RenewalClient client = seedRenewalClient();
        requireManualApproval();
        if (emptyLatestVersion) {
            var profile = approvals.requireApproval(raProfile, APPROVER_UUID);
            ApprovalProfileVersion version = new ApprovalProfileVersion();
            version.setApprovalProfileUuid(profile.getUuid());
            version.setApprovalProfile(profile);
            version.setVersion(2);
            approvalProfileVersions.save(version);
        }
        long before = certificateRepository.count();
        byte[] request = renewalMessage(client, MessageType.PKCS_REQ,
                ScepMessageTestData.renewalCsr(client.keyPair(), null));

        // when
        ResponseEntity<Object> response = postRenewalRequest(request);

        // then
        assertRefusesWithoutSuccessor(response, before);
    }

    @Test
    void rejectsQueuedManualRenewal_whenTheApprovalPolicyIsRemoved() throws Exception {
        // given
        RenewalClient client = seedRenewalClient();
        requireManualApproval();
        var profile = approvals.requireApproval(raProfile, APPROVER_UUID);
        byte[] request = renewalMessage(client, MessageType.RENEWAL_REQ,
                ScepMessageTestData.renewalCsr(client.keyPair(), null));
        byte[] poll = renewalMessage(client, MessageType.CERT_POLL, renewalPollData(client));

        // when
        ResponseEntity<Object> submission = postRenewalRequest(request);

        // then
        assertRenewalStatus(submission, PkiStatus.PENDING);
        ActionMessage action = publishedAction();

        // given
        raProfileService
                .disassociateApprovalProfile(raProfile.getAuthorityInstanceReferenceUuid().toString(),
                        raProfile.getUuid().toString(), profile.getSecuredUuid());

        // when
        actionsListener.processMessage(action);
        ResponseEntity<Object> afterPolicyRemoval = postRenewalRequest(poll);

        // then
        assertThat(certificateRepository.findByUuid(loadTrackedSuccessor(client)))
                .get()
                .extracting(Certificate::getState)
                .isEqualTo(CertificateState.REJECTED);
        assertThat(approvalRepository.count()).isZero();
        assertRenewalStatus(afterPolicyRemoval, PkiStatus.FAILURE);
        assertNoAuthorityIssueOrRenew();
    }

    @Test
    void rollsBackAutomaticApproval_whenTheSelectedPolicyStopsHoldingManualRenewal() throws Exception {
        // given
        RenewalClient client = seedRenewalClient();
        requireManualApproval();
        approvals.requireApproval(raProfile, APPROVER_UUID);
        byte[] request = renewalMessage(client, MessageType.RENEWAL_REQ,
                ScepMessageTestData.renewalCsr(client.keyPair(), null));
        assertRenewalStatus(request, PkiStatus.PENDING);
        ActionMessage action = publishedAction();
        UUID successor = loadTrackedSuccessor(client);
        TransactionTemplate policyEdit = new TransactionTemplate(transactionManager);
        policyEdit.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
        AtomicReference<ApprovalStatusEnum> automaticApprovalStatus = new AtomicReference<>();
        MethodInterceptor editPolicyAfterSelection = invocation -> {
            if (!successor.equals(invocation.getArguments()[3])) {
                return invocation.proceed();
            }
            ApprovalProfileVersion selected = (ApprovalProfileVersion) invocation.getArguments()[0];
            policyEdit.executeWithoutResult(status -> assertThat(jdbcTemplate.update("""
                    UPDATE approval_step SET required_approvals = 0 WHERE approval_profile_version_uuid = ?
                    """, selected.getUuid())).isOne());
            Approval automaticApproval = (Approval) invocation.proceed();
            automaticApprovalStatus.set(automaticApproval.getStatus());
            return automaticApproval;
        };
        var advisor = new NameMatchMethodPointcutAdvisor(editPolicyAfterSelection);
        advisor.setMappedName("createApproval");
        Advised approvalProxy = (Advised) approvalService;

        // when
        ThrowingCallable requestApproval = () -> {
            approvalProxy.addAdvisor(advisor);
            try {
                actionsListener.processMessage(action);
            } finally {
                approvalProxy.removeAdvisor(advisor);
            }
        };

        // then
        assertThatThrownBy(requestApproval)
                .isInstanceOf(MessageHandlingException.class)
                .hasMessageContaining("no approval policy that holds this request for manual approval");
        assertThat(automaticApprovalStatus).hasValue(ApprovalStatusEnum.APPROVED);
        assertThat(approvalRepository.count()).isZero();
        assertThat(certificateRepository.findByUuid(successor))
                .get()
                .extracting(Certificate::getState)
                .isEqualTo(CertificateState.REQUESTED);
        verify(actionProducer).produceMessage(any());
        verify(eventProducer, never())
                .produceMessage(argThat(message -> message.getEvent() == ResourceEvent.APPROVAL_CLOSED));
        assertNoAuthorityIssueOrRenew();
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void refusesAReplacement_whenARequiredRenewalAttributeIsMissing(boolean rekey) throws Exception {
        // given
        RenewalClient client = seedRenewalClient();
        V3ConnectorStubs.stubRenewSchemaRequiringAnAttribute(renewalAuthority);
        KeyPair requestKey = rekey ? rsaKeyPair() : client.keyPair();
        long before = certificateRepository.count();
        byte[] request = renewalMessage(client, MessageType.PKCS_REQ, ScepMessageTestData.renewalCsr(requestKey, null));

        // when
        ResponseEntity<Object> response = postRenewalRequest(request);

        // then
        assertRefusesWithoutSuccessor(response, before);
        renewalAuthority
                .verify(1, WireMock.postRequestedFor(WireMock.urlEqualTo(V3ConnectorStubs.RENEW_PATH + "/attributes")));
    }

    @Test
    void refusesRenewal_whenTheAuthorityInterfaceIsUnsupported() throws Exception {
        // given
        RenewalClient client = seedRenewalClient();
        var authority = authorityInstanceReferenceRepository
                .findByUuid(raProfile.getAuthorityInstanceReferenceUuid())
                .orElseThrow();
        var connectorInterface = connectorInterfaces.findById(authority.getConnectorInterfaceUuid()).orElseThrow();
        connectorInterface.setVersion("v999");
        connectorInterfaces.save(connectorInterface);
        long before = certificateRepository.count();
        byte[] request = renewalMessage(client, MessageType.PKCS_REQ,
                ScepMessageTestData.renewalCsr(client.keyPair(), null));

        // when
        ResponseEntity<Object> response = postRenewalRequest(request);

        // then
        assertRefusesWithoutSuccessor(response, before);
        renewalAuthority
                .verify(0, WireMock.postRequestedFor(WireMock.urlEqualTo(V3ConnectorStubs.RENEW_PATH + "/attributes")));
    }

    @Test
    void submitsRenewal_whenOnlyAnIssuanceAttributeIsMissing() throws Exception {
        // given
        RenewalClient client = seedRenewalClient();
        V3ConnectorStubs.stubIssueSchemaRequiringAnAttribute(renewalAuthority);
        byte[] request = renewalMessage(client, MessageType.RENEWAL_REQ,
                ScepMessageTestData.renewalCsr(client.keyPair(), null));

        // when
        ResponseEntity<Object> response = postRenewalRequest(request);

        // then
        assertRenewalStatus(response, PkiStatus.PENDING);
        assertThat(publishedAction().getResourceAction()).isEqualTo(ResourceAction.RENEW);
    }

    @ParameterizedTest
    @EnumSource(value = MessageType.class, names = {"RENEWAL_REQ", "PKCS_REQ"})
    void refusesTheBoundRetry_whenTheCsrChanges(MessageType wireType) throws Exception {
        // given
        RenewalClient client = seedBoundRenewal();
        UUID successor = loadTrackedSuccessor(client);
        storeTransaction(client.predecessor().getUuid());
        byte[] differentCsr = ScepMessageTestData.renewalCsr(rsaKeyPair(), ScepMessageTestData.CHALLENGE_PASSWORD);
        byte[] retry = renewalMessage(client, wireType, differentCsr);

        // when
        ResponseEntity<Object> response = postRenewalRequest(retry);

        // then
        assertRenewalBindingFailure(response);
        assertThat(loadTrackedSuccessor(client)).isEqualTo(successor);
        verify(actionProducer).produceMessage(any());
    }

    @Test
    void allowsFreshEnrollment_whenTheTransactionIdIsBoundToAnotherSignersRenewal() throws Exception {
        // given
        RenewalClient client = seedBoundRenewal();
        UUID renewalSuccessor = loadTrackedSuccessor(client);
        requireManualApproval();
        byte[] pollData = renewalPollData(client);
        byte[] unmatchedPoll = ScepMessageTestData.passwordEnvelopedMessageWithCsr(MessageType.CERT_POLL, pollData);

        // when
        ResponseEntity<Object> unmatched = postRenewalRequest(unmatchedPoll);

        // then
        assertRenewalBindingFailure(unmatched);
        assertThat(scepTransactionRepository
                .findByTransactionIdAndScepProfileAndRenewalIsNull(ScepMessageTestData.TRANSACTION_ID, scepProfile))
                .isEmpty();

        // given
        byte[] enrollment = ScepMessageTestData.passwordEnvelopedPkcsReq(ScepMessageTestData.CHALLENGE_PASSWORD);

        // when
        ResponseEntity<Object> enrollmentResponse = postRenewalRequest(enrollment);
        ResponseEntity<Object> renewalPoll = postRenewalRequest(
                renewalMessage(client, MessageType.CERT_POLL, pollData));

        // then
        assertRenewalStatus(enrollmentResponse, PkiStatus.PENDING);
        UUID enrollmentUuid = scepTransactionRepository
                .findByTransactionIdAndScepProfileAndRenewalIsNull(ScepMessageTestData.TRANSACTION_ID, scepProfile)
                .orElseThrow()
                .getCertificateUuid();
        assertThat(enrollmentUuid).isNotEqualTo(renewalSuccessor);
        assertThat(certificateRepository.findByUuid(enrollmentUuid))
                .get()
                .extracting(Certificate::getState)
                .isEqualTo(CertificateState.REQUESTED);
        assertRenewalStatus(renewalPoll, PkiStatus.PENDING);
        assertThat(loadTrackedSuccessor(client)).isEqualTo(renewalSuccessor);
        verify(actionProducer).produceMessage(any());
    }

    @Test
    void returnsTheBoundRenewalThroughCompletion_whenThePredecessorExpires() throws Exception {
        // given
        RenewalClient client = seedRenewalClient();
        byte[] csr = ScepMessageTestData.renewalCsr(client.keyPair(), null);
        byte[] request = renewalMessage(client, MessageType.RENEWAL_REQ, csr);
        assertRenewalStatus(request, PkiStatus.PENDING);
        UUID successor = loadTrackedSuccessor(client);

        // The original signer and signed CSR still retrieve the queued result after the predecessor expires.
        Certificate expired = certificateRepository.findByUuid(client.predecessor().getUuid()).orElseThrow();
        expired.setNotAfter(new Date(System.currentTimeMillis() - 3_600_000));
        certificateRepository.save(expired);
        byte[] poll = renewalMessage(client, MessageType.CERT_POLL, renewalPollData(client));

        // when
        ResponseEntity<Object> originalRetry = postRenewalRequest(request);
        ResponseEntity<Object> pendingPoll = postRenewalRequest(poll);

        // then
        assertRenewalStatus(originalRetry, PkiStatus.PENDING);
        assertRenewalStatus(pendingPoll, PkiStatus.PENDING);

        // given
        // Complete the already bound certificate, as the worker does after the authority returns it.
        X509Certificate issued = PkiFixtures
                .clientCertificateFor(client.issuer(), client.keyPair(), Instant.now().minus(1, ChronoUnit.DAYS),
                        Instant.now().plus(30, ChronoUnit.DAYS), ScepMessageTestData.SUBJECT_DN);
        completeIssuance(successor, issued);
        scepProfile.setIncludeCaCertificate(false);
        scepProfileRepository.save(scepProfile);

        // when
        ResponseEntity<Object> completedPoll = postRenewalRequest(poll);

        // then
        assertRenewalStatus(completedPoll, PkiStatus.SUCCESS);
        verify(actionProducer).produceMessage(any());
        assertThat(loadTrackedSuccessor(client)).isEqualTo(successor);
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void refusesPoll_whenAnotherRaRouteUsesTheSameScepProfile(boolean rotatePassword) throws Exception {
        // given
        RenewalClient client = rotatePassword
                ? seedRenewalClient(KeyPairGenerator.getInstance("EC").generateKeyPair(), new GeneralName[0])
                : seedRenewalClient();
        byte[] request = renewalMessage(client, MessageType.RENEWAL_REQ,
                ScepMessageTestData.renewalCsr(client.keyPair(), null));
        ResponseEntity<Object> submission = postRenewalRequest(request);
        assertRenewalStatus(submission, PkiStatus.PENDING);
        UUID bound = loadTrackedSuccessor(client);
        byte[] poll = renewalMessage(client, MessageType.CERT_POLL, renewalPollData(client));
        if (rotatePassword) {
            scepProfile.setChallengePassword("rotated-profile-password");
            scepProfile = scepProfileRepository.save(scepProfile);
        }

        RaProfile otherRoute = new RaProfile();
        otherRoute.setName("other-scep-ra");
        otherRoute.setEnabled(true);
        otherRoute.setAuthorityInstanceReference(raProfile.getAuthorityInstanceReference());
        otherRoute.setScepProfile(scepProfile);
        raProfileRepository.save(otherRoute);
        var originalRequest = RequestContextHolder.getRequestAttributes();
        ServletRequestAttributes attributes = new ServletRequestAttributes(new MockHttpServletRequest("POST",
                ScepServiceImpl.SCEP_URL_PREFIX + "/raProfile/" + otherRoute.getName() + "/pkiclient.exe"));

        // when
        RequestContextHolder.setRequestAttributes(attributes);
        ResponseEntity<Object> response;
        try {
            response = scepService.handlePost(otherRoute.getName(), ScepServiceImpl.SCEP_OPERATION_PKI_OPERATION, poll);
        } finally {
            attributes.requestCompleted();
            RequestContextHolder.setRequestAttributes(originalRequest);
        }
        ResponseEntity<Object> originalRoutePoll = postRenewalRequest(poll);

        // then
        assertThat(attribute(response, ScepConstants.id_pkiStatus))
                .isEqualTo(String.valueOf(PkiStatus.FAILURE.getValue()));
        assertThat(attribute(response, ScepConstants.id_failInfo))
                .isEqualTo(String.valueOf(FailInfo.BAD_MESSAGE_CHECK.getValue()));
        assertRenewalStatus(originalRoutePoll, PkiStatus.PENDING);
        assertThat(loadTrackedSuccessor(client)).isEqualTo(bound);
        verify(actionProducer).produceMessage(any());
    }

    @ParameterizedTest
    @EnumSource(value = MessageType.class, names = {"RENEWAL_REQ", "PKCS_REQ"})
    void storesOneRenewalAndPreservesEnrollment_whenTheTransactionIdIsReused(MessageType wireType) throws Exception {
        // given
        RenewalClient client = seedRenewalClient();
        UUID enrolled = client.predecessor().getUuid();
        storeTransaction(enrolled);
        scepProfile.setIncludeCaCertificate(false);
        scepProfileRepository.save(scepProfile);
        long before = certificateRepository.count();
        byte[] request = renewalMessage(client, wireType, ScepMessageTestData.renewalCsr(client.keyPair(), null));
        byte[] pollData = renewalPollData(client);
        byte[] renewalPoll = renewalMessage(client, MessageType.CERT_POLL, pollData);
        byte[] enrollmentPoll = ScepMessageTestData.passwordEnvelopedMessageWithCsr(MessageType.CERT_POLL, pollData);

        // when
        ResponseEntity<Object> submission = postRenewalRequest(request);
        ResponseEntity<Object> retry = postRenewalRequest(request);
        ResponseEntity<Object> renewalPollResponse = postRenewalRequest(renewalPoll);
        ResponseEntity<Object> enrollmentPollResponse = postRenewalRequest(enrollmentPoll);

        // then
        assertRenewalStatus(submission, PkiStatus.PENDING);
        assertRenewalStatus(retry, PkiStatus.PENDING);
        assertRenewalStatus(renewalPollResponse, PkiStatus.PENDING);
        assertRenewalStatus(enrollmentPollResponse, PkiStatus.SUCCESS);
        UUID successor = loadTrackedSuccessor(client);
        assertThat(successor).isNotEqualTo(enrolled);
        assertThat(scepTransactionRepository
                .findByTransactionIdAndScepProfileAndRenewalIsNull(ScepMessageTestData.TRANSACTION_ID, scepProfile))
                .get()
                .extracting(ScepTransaction::getCertificateUuid)
                .isEqualTo(enrolled);
        assertThat(certificateRepository.count()).isEqualTo(before + 1);
        assertThat(publishedAction().getResourceUuid()).isEqualTo(successor);
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void keepsSeparateResults_whenSuccessiveSameKeyRenewalsReuseTheTransactionId(boolean legacyBinding)
            throws Exception {
        // given
        RenewalClient enrolled = seedRenewalClient();
        if (legacyBinding) {
            jdbcTemplate
                    .update("UPDATE ra_profile SET authority_binding_revision = NULL, authority_bound_since = NULL WHERE uuid = ?",
                            raProfile.getUuid());
        }
        scepProfile.setIncludeCaCertificate(false);
        scepProfileRepository.save(scepProfile);
        byte[] csr = ScepMessageTestData.renewalCsr(enrolled.keyPair(), null);
        byte[] firstRequest = renewalMessage(enrolled, MessageType.RENEWAL_REQ, csr);
        assertRenewalStatus(firstRequest, PkiStatus.PENDING);
        UUID firstSuccessor = loadTrackedSuccessor(enrolled);
        Instant now = Instant.now();
        X509Certificate nextSigner = PkiFixtures
                .clientCertificateFor(enrolled.issuer(), enrolled.keyPair(), now.minus(30, ChronoUnit.DAYS),
                        now.plus(10, ChronoUnit.DAYS), ScepMessageTestData.SUBJECT_DN);
        Certificate issued = completeIssuance(firstSuccessor, nextSigner);
        RaProfile editable = raProfileRepository.findByUuid(raProfile.getUuid()).orElseThrow();
        editable.setDescription("Edited after the successor was issued");
        raProfileRepository.saveAndFlush(editable);
        if (legacyBinding) {
            assertThat(raProfileRepository
                    .wasAuthorityBoundBeforeCertificate(raProfile.getUuid(),
                            raProfile.getAuthorityInstanceReferenceUuid(), issued.getUuid()))
                    .isFalse();
        }
        RenewalClient renewed = new RenewalClient(issued, nextSigner, enrolled.keyPair(), enrolled.issuer());
        byte[] secondRequest = renewalMessage(renewed, MessageType.RENEWAL_REQ, csr);
        byte[] firstPoll = renewalMessage(enrolled, MessageType.CERT_POLL, renewalPollData(enrolled));
        byte[] secondPoll = renewalMessage(renewed, MessageType.CERT_POLL, renewalPollData(renewed));

        // when
        ResponseEntity<Object> submission = postRenewalRequest(secondRequest);
        ResponseEntity<Object> firstRetry = postRenewalRequest(firstRequest);
        ResponseEntity<Object> firstPollResponse = postRenewalRequest(firstPoll);
        ResponseEntity<Object> secondPollResponse = postRenewalRequest(secondPoll);

        // then
        assertRenewalStatus(submission, PkiStatus.PENDING);
        assertRenewalStatus(firstRetry, PkiStatus.SUCCESS);
        assertRenewalStatus(firstPollResponse, PkiStatus.SUCCESS);
        assertRenewalStatus(secondPollResponse, PkiStatus.PENDING);
        UUID secondSuccessor = loadTrackedSuccessor(renewed);
        assertThat(secondSuccessor).isNotEqualTo(firstSuccessor);
        assertThat(loadTrackedSuccessor(enrolled)).isEqualTo(firstSuccessor);
        assertThat(certificateRelations
                .findFirstByIdSuccessorCertificateUuidAndRelationTypeOrderByCreatedAtAsc(secondSuccessor,
                        CertificateRelationType.PENDING))
                .get()
                .extracting(relation -> relation.getId().getPredecessorCertificateUuid())
                .isEqualTo(firstSuccessor);
        verify(actionProducer, times(2)).produceMessage(any());
    }

    @ParameterizedTest
    @EnumSource(value = MessageType.class, names = {"RENEWAL_REQ", "CERT_POLL"})
    void preservesTheBoundResult_whenARequestHasAnInvalidOuterSignature(MessageType wireType) throws Exception {
        // given
        RenewalClient client = seedRenewalClient();
        storeTransaction(client.predecessor().getUuid());
        byte[] csr = ScepMessageTestData.renewalCsr(client.keyPair(), null);
        byte[] renewal = renewalMessage(client, MessageType.RENEWAL_REQ, csr);
        assertRenewalStatus(renewal, PkiStatus.PENDING);
        UUID successor = loadTrackedSuccessor(client);
        byte[] data = wireType == MessageType.CERT_POLL ? renewalPollData(client) : csr;
        byte[] invalidRequest = ScepMessageTestData
                .passwordEnvelopedMessageSignedBy(wireType, data, client.signer(), rsaKeyPair().getPrivate());
        byte[] validRequest = renewalMessage(client, wireType, data);

        // when
        ResponseEntity<Object> response = postRenewalRequest(invalidRequest);

        // then
        assertRenewalStatus(response, PkiStatus.FAILURE);
        assertThat(attribute(response, ScepConstants.id_failInfo))
                .isEqualTo(String.valueOf(FailInfo.BAD_MESSAGE_CHECK.getValue()));
        assertThat(attribute(response, ScepConstants.id_scep_failInfoText)).containsIgnoringCase("signature");

        // when
        ResponseEntity<Object> afterRefusal = postRenewalRequest(validRequest);

        // then
        assertRenewalStatus(afterRefusal, PkiStatus.PENDING);
        assertThat(loadTrackedSuccessor(client)).isEqualTo(successor);
        verify(actionProducer).produceMessage(any());
    }

    @Test
    void bindsOneSuccessor_whenIdenticalRenewalsArriveConcurrently() throws Exception {
        // given
        RenewalClient client = seedRenewalClient();
        renewalAuthority
                .stubFor(WireMock
                        .post(WireMock.urlMatching("/v3/authorityProvider/certificates/renew/attributes"))
                        .willReturn(WireMock.okJson("[]").withFixedDelay(900)));
        long before = certificateRepository.count();
        byte[] request = renewalMessage(client, MessageType.RENEWAL_REQ,
                ScepMessageTestData.renewalCsr(client.keyPair(), null));
        CountDownLatch start = new CountDownLatch(1);
        Callable<ResponseEntity<Object>> submit = renewalRequestOnAnotherThread(start, request);

        // when
        ResponseEntity<Object> firstResponse;
        ResponseEntity<Object> secondResponse;
        try (var threads = Executors.newFixedThreadPool(2)) {
            var first = threads.submit(submit);
            var second = threads.submit(submit);
            start.countDown();
            firstResponse = first.get(30, TimeUnit.SECONDS);
            secondResponse = second.get(30, TimeUnit.SECONDS);
        }

        // then
        assertRenewalStatus(firstResponse, PkiStatus.PENDING);
        assertRenewalStatus(secondResponse, PkiStatus.PENDING);
        renewalAuthority
                .verify(2, WireMock
                        .postRequestedFor(WireMock.urlMatching("/v3/authorityProvider/certificates/renew/attributes")));
        assertThat(certificateRepository.count()).isEqualTo(before + 1);
        verify(actionProducer).produceMessage(any());
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void retainsTheBoundSuccessor_whenPublishingReportsFailure(boolean alreadyPickedUp) throws Exception {
        // given
        RenewalClient client = seedRenewalClient();
        long before = certificateRepository.count();
        if (alreadyPickedUp) {
            doAnswer(invocation -> {
                ActionMessage published = invocation.getArgument(0);
                Certificate taken = certificateRepository.findByUuid(published.getResourceUuid()).orElseThrow();
                taken.setState(CertificateState.PENDING_ISSUE);
                certificateRepository.save(taken);
                throw new IllegalStateException("acknowledgement lost");
            }).when(actionProducer).produceMessage(any());
        } else {
            doThrow(new IllegalStateException("broker unavailable")).when(actionProducer).produceMessage(any());
        }
        byte[] request = renewalMessage(client, MessageType.RENEWAL_REQ,
                ScepMessageTestData.renewalCsr(client.keyPair(), null));
        byte[] poll = renewalMessage(client, MessageType.CERT_POLL, renewalPollData(client));
        PkiStatus expected = alreadyPickedUp ? PkiStatus.PENDING : PkiStatus.FAILURE;

        // when
        ResponseEntity<Object> submission = postRenewalRequest(request);

        // then
        assertRenewalStatus(submission, expected);
        UUID bound = loadTrackedSuccessor(client);

        // when
        ResponseEntity<Object> pollResponse = postRenewalRequest(poll);
        ResponseEntity<Object> retry = postRenewalRequest(request);

        // then
        assertRenewalStatus(pollResponse, expected);
        assertRenewalStatus(retry, expected);
        assertThat(loadTrackedSuccessor(client)).isEqualTo(bound);
        assertThat(certificateRepository.count()).isEqualTo(before + 1);
        verify(actionProducer).produceMessage(any());
    }

    @Test
    void requiresTheChallengePassword_whenTheSignerWasImportedWithAnAssignedRaProfile() throws Exception {
        // given
        storeSignerCertificate();
        byte[] request = ScepMessageTestData.passwordEnvelopedPkcsReq(null);

        // when
        ResponseEntity<Object> response = postRenewalRequest(request);

        // then
        assertSignerDoesNotWaiveChallengePassword(response);
    }

    @Test
    void requiresTheChallengePassword_whenTheSignerCertificateWasReassignedToTheRaProfile() throws Exception {
        // given
        Certificate signer = registerSignerCertificate();
        certificateHistory
                .addEventHistory(signer.getUuid(), CertificateEvent.UPDATE_RA_PROFILE, CertificateEventStatus.SUCCESS,
                        "another-profile -> " + raProfile.getName(), "");
        byte[] request = ScepMessageTestData.passwordEnvelopedPkcsReq(null);

        // when
        ResponseEntity<Object> response = postRenewalRequest(request);

        // then
        assertSignerDoesNotWaiveChallengePassword(response);
    }

    /** An initial enrollment with no challenge password is still rejected — with a SCEP failure, not a crash. */
    @Test
    void initialEnrollmentWithoutChallengePassword_isRejectedWithBadMessageCheck() throws Exception {
        ResponseEntity<Object> response = scepService
                .handlePost(SCEP_PROFILE_NAME, ScepServiceImpl.SCEP_OPERATION_PKI_OPERATION,
                        ScepMessageTestData.passwordEnvelopedPkcsReq(null));

        assertScepFormatted(response);
        assertEquals(String.valueOf(PkiStatus.FAILURE.getValue()), attribute(response, ScepConstants.id_pkiStatus));
        assertEquals(String.valueOf(FailInfo.BAD_MESSAGE_CHECK.getValue()),
                attribute(response, ScepConstants.id_failInfo));
    }

    /** A matching challenge password gets past the gate and is answered in the SCEP format. */
    @Test
    void initialEnrollmentWithChallengePassword_isNotRejectedForAMissingSecret() throws Exception {
        ResponseEntity<Object> response = scepService
                .handlePost(SCEP_PROFILE_NAME, ScepServiceImpl.SCEP_OPERATION_PKI_OPERATION,
                        ScepMessageTestData.passwordEnvelopedPkcsReq(ScepMessageTestData.CHALLENGE_PASSWORD));

        assertScepFormatted(response);
        assertNotEquals(FailInfo.BAD_MESSAGE_CHECK.getValue(),
                Integer.parseInt(attribute(response, ScepConstants.id_failInfo)),
                "a matching challenge password must not be reported as an integrity failure");
    }

    @Test
    void answersBadRequestAndStoresNothing_whenTheTypeCannotBeEnrolledThroughScep() throws Exception {
        // given
        scepProfile.setRequireManualApproval(true);
        scepProfileRepository.save(scepProfile);
        long storedCertificates = certificateRepository.count();
        clientOperationServiceImpl
                .setTypeHandlerRegistry(registryWithX509Lacking(x509Handler, CertificateOperation.ENROLL_SCEP));

        // when
        ResponseEntity<Object> response;
        try {
            response = scepService
                    .handlePost(SCEP_PROFILE_NAME, ScepServiceImpl.SCEP_OPERATION_PKI_OPERATION,
                            ScepMessageTestData.passwordEnvelopedPkcsReq(ScepMessageTestData.CHALLENGE_PASSWORD));
        } finally {
            clientOperationServiceImpl.setTypeHandlerRegistry(typeHandlerRegistry);
        }

        // then
        assertScepFormatted(response);
        assertThat(attribute(response, ScepConstants.id_pkiStatus))
                .isEqualTo(String.valueOf(PkiStatus.FAILURE.getValue()));
        assertThat(attribute(response, ScepConstants.id_failInfo))
                .isEqualTo(String.valueOf(FailInfo.BAD_REQUEST.getValue()));
        assertThat(certificateRepository.count()).isEqualTo(storedCertificates);
        assertThat(scepTransactionRepository.count()).isZero();
    }

    @ParameterizedTest
    @CsvSource({"false, false, rotated-profile-password", "true, false,", "false, true,"})
    void deliversEcEnrollment_whenTheSharedPasswordChanges(boolean manualApproval, boolean historical,
            String replacementPassword) throws Exception {
        // given
        configureEcEnrollmentProfile(manualApproval);
        String transactionId = ScepMessageTestData.TRANSACTION_ID;
        String oldPassword = ScepMessageTestData.CHALLENGE_PASSWORD;
        Ca issuer = PkiFixtures.rootCa("SCEP enrollment issuer");
        KeyPair keys = KeyPairGenerator.getInstance("EC").generateKeyPair();
        X509Certificate signer = selfSignedEcCertificate(keys);
        assertRenewalStatus(ecEnrollmentRequest(keys, signer, oldPassword, transactionId), PkiStatus.PENDING);
        ScepTransaction transaction = loadEnrollmentTransaction();
        UUID uuid = transaction.getCertificateUuid();
        if (historical) {
            transaction.setDeliveryChallengeSource(null);
            transaction.setDeliveryChallengeCiphertext(null);
            transaction.setLegacySignerKeyFingerprint(null);
            scepTransactionRepository.save(transaction);
        } else {
            scepProfile.setChallengePassword(replacementPassword);
            scepProfile = scepProfileRepository.save(scepProfile);
        }

        X509Certificate pollSigner = historical ? signer : selfSignedEcCertificate(keys);
        byte[] poll = ScepMessageTestData
                .passwordEnvelopedMessageSignedBy(MessageType.CERT_POLL,
                        ScepMessageTestData.certPollPayload(pollSigner), pollSigner, keys.getPrivate(), oldPassword,
                        transactionId);
        assertRenewalStatus(poll, PkiStatus.PENDING);
        X509Certificate issued = PkiFixtures
                .clientCertificateFor(issuer, keys, Instant.now().minus(1, ChronoUnit.DAYS),
                        Instant.now().plus(30, ChronoUnit.DAYS), ScepMessageTestData.SUBJECT_DN);
        completeIssuance(uuid, issued);

        // when
        byte[] response = assertEcReplyDelivers(poll, issued);
        ThrowingCallable openWithReplacementPassword = () -> ScepMessageTestData
                .passwordEnvelopedReplyCertificates(response, replacementPassword);

        // then
        assertEcReplyDelivers(poll, issued);
        ScepTransaction stored = loadEnrollmentTransaction();
        assertThat(stored.getCertificateUuid()).isEqualTo(uuid);
        if (!historical) {
            assertThat(pollSigner).isNotEqualTo(signer);
            assertStoredDefaultChallenge(stored);
            assertThat(stored.getLegacySignerKeyFingerprint())
                    .isEqualTo(CertificateUtil.getThumbprint(keys.getPublic().getEncoded()));
        }
        if (replacementPassword != null) {
            assertThatThrownBy(openWithReplacementPassword).isInstanceOf(CMSException.class);
        }
        verify(actionProducer, times(manualApproval ? 0 : 1)).produceMessage(any());
    }

    @ParameterizedTest
    @CsvSource({"false, does not match the certificate transaction", "true, signature"})
    void refusesEcCertPoll_whenTheRequestCannotAuthenticateToTheEnrollment(boolean usesOriginalCertificate,
            String expectedFailure) throws Exception {
        // given
        configureEcEnrollmentProfile(false);
        String transactionId = ScepMessageTestData.TRANSACTION_ID;
        String oldPassword = ScepMessageTestData.CHALLENGE_PASSWORD;
        KeyPair keys = KeyPairGenerator.getInstance("EC").generateKeyPair();
        X509Certificate signer = selfSignedEcCertificate(keys);
        assertRenewalStatus(ecEnrollmentRequest(keys, signer, oldPassword, transactionId), PkiStatus.PENDING);
        ScepTransaction original = loadEnrollmentTransaction();
        scepProfile.setChallengePassword("rotated-profile-password");
        scepProfile = scepProfileRepository.save(scepProfile);
        Ca issuer = PkiFixtures.rootCa("SCEP enrollment issuer");
        X509Certificate issued = PkiFixtures
                .clientCertificateFor(issuer, keys, Instant.now().minus(1, ChronoUnit.DAYS),
                        Instant.now().plus(30, ChronoUnit.DAYS), ScepMessageTestData.SUBJECT_DN);
        completeIssuance(original.getCertificateUuid(), issued);

        byte[] pollPayload = ScepMessageTestData.certPollPayload(signer);
        KeyPair unrelatedKeys = KeyPairGenerator.getInstance("EC").generateKeyPair();
        X509Certificate untrustedSigner = usesOriginalCertificate ? signer : selfSignedEcCertificate(unrelatedKeys);
        byte[] untrustedPoll = ScepMessageTestData
                .passwordEnvelopedMessageSignedBy(MessageType.CERT_POLL, pollPayload, untrustedSigner,
                        unrelatedKeys.getPrivate(), oldPassword, transactionId);
        byte[] originalPoll = ScepMessageTestData
                .passwordEnvelopedMessageSignedBy(MessageType.CERT_POLL, pollPayload, signer, keys.getPrivate(),
                        oldPassword, transactionId);

        // when
        ResponseEntity<Object> response = postRenewalRequest(untrustedPoll);

        // then
        assertScepFormatted(response);
        ScepMessageTestData.assertCertRep((byte[]) response.getBody(), transactionId, PkiStatus.FAILURE);
        assertThat(attribute(response, ScepConstants.id_failInfo))
                .isEqualTo(String.valueOf(FailInfo.BAD_MESSAGE_CHECK.getValue()));
        assertThat(attribute(response, ScepConstants.id_scep_failInfoText)).containsIgnoringCase(expectedFailure);
        ScepTransaction stored = loadEnrollmentTransaction();
        assertThat(stored.getUuid()).isEqualTo(original.getUuid());
        assertThat(stored.getCertificateUuid()).isEqualTo(original.getCertificateUuid());
        assertThat(stored.getLegacySignerKeyFingerprint()).isEqualTo(original.getLegacySignerKeyFingerprint());
        assertThat(stored.getDeliveryChallengeSource()).isEqualTo(original.getDeliveryChallengeSource());
        assertThat(stored.getDeliveryChallengeCiphertext()).isEqualTo(original.getDeliveryChallengeCiphertext());
        assertEcReplyDelivers(originalPoll, issued);
    }

    @ParameterizedTest
    @NullSource
    @ValueSource(strings = "rotated-profile-password")
    void refusesFreshEcEnrollment_whenTheSharedPasswordChanges(String replacementPassword) throws Exception {
        // given
        String transactionId = "fresh-transaction";
        String envelopePassword = replacementPassword == null
                ? ScepMessageTestData.CHALLENGE_PASSWORD
                : replacementPassword;
        scepProfile.setChallengePassword(replacementPassword);
        scepProfile = scepProfileRepository.save(scepProfile);
        KeyPair keys = KeyPairGenerator.getInstance("EC").generateKeyPair();
        byte[] request = ecEnrollmentRequest(keys, selfSignedEcCertificate(keys), envelopePassword, transactionId);

        // when
        ResponseEntity<Object> response = postRenewalRequest(request);

        // then
        ScepMessageTestData.assertCertRep((byte[]) response.getBody(), transactionId, PkiStatus.FAILURE);
        assertThat(
                scepTransactionRepository.findByTransactionIdAndScepProfileAndRenewalIsNull(transactionId, scepProfile))
                .isEmpty();
    }

    @ParameterizedTest
    @NullSource
    @ValueSource(strings = "unreadable-encoded-secret")
    void refusesEcCertPoll_whenTheCapturedPasswordIsUnavailable(String ciphertext) throws Exception {
        // given
        configureEcEnrollmentProfile(false);
        String transactionId = ScepMessageTestData.TRANSACTION_ID;
        String oldPassword = ScepMessageTestData.CHALLENGE_PASSWORD;
        KeyPair keys = KeyPairGenerator.getInstance("EC").generateKeyPair();
        X509Certificate signer = selfSignedEcCertificate(keys);
        assertRenewalStatus(ecEnrollmentRequest(keys, signer, oldPassword, transactionId), PkiStatus.PENDING);
        ScepTransaction transaction = loadEnrollmentTransaction();
        transaction.setDeliveryChallengeCiphertext(ciphertext);
        scepTransactionRepository.save(transaction);
        byte[] poll = ScepMessageTestData
                .passwordEnvelopedMessageSignedBy(MessageType.CERT_POLL, ScepMessageTestData.certPollPayload(signer),
                        signer, keys.getPrivate(), oldPassword, transactionId);

        // when
        ResponseEntity<Object> response = postRenewalRequest(poll);

        // then
        ScepMessageTestData.assertCertRep((byte[]) response.getBody(), transactionId, PkiStatus.FAILURE);
        assertThat(attribute(response, ScepConstants.id_scep_failInfoText))
                .isEqualTo("Unable to resolve the SCEP delivery challenge");
    }

    @Test
    void retriesEcEnrollment_whenTheIssueCouldNotBeQueued() throws Exception {
        // given
        configureEcEnrollmentProfile(false);
        String transactionId = ScepMessageTestData.TRANSACTION_ID;
        KeyPair keys = KeyPairGenerator.getInstance("EC").generateKeyPair();
        byte[] request = ecEnrollmentRequest(keys, selfSignedEcCertificate(keys),
                ScepMessageTestData.CHALLENGE_PASSWORD, transactionId);
        doThrow(new IllegalStateException("broker unavailable")).doNothing().when(actionProducer).produceMessage(any());
        assertRenewalStatus(request, PkiStatus.FAILURE);
        assertThat(
                scepTransactionRepository.findByTransactionIdAndScepProfileAndRenewalIsNull(transactionId, scepProfile))
                .isEmpty();

        // when
        ResponseEntity<Object> retry = postRenewalRequest(request);

        // then
        assertRenewalStatus(retry, PkiStatus.PENDING);
        assertStoredDefaultChallenge(loadEnrollmentTransaction());
        verify(actionProducer, times(2)).produceMessage(any());
    }

    @Test
    void returnsScepFailure_whenFailedEnrollmentMappingCleanupThrows() throws Exception {
        // given
        configureEcEnrollmentProfile(false);
        String transactionId = ScepMessageTestData.TRANSACTION_ID;
        KeyPair keys = KeyPairGenerator.getInstance("EC").generateKeyPair();
        byte[] request = ecEnrollmentRequest(keys, selfSignedEcCertificate(keys),
                ScepMessageTestData.CHALLENGE_PASSWORD, transactionId);
        doThrow(new IllegalStateException("broker unavailable")).when(actionProducer).produceMessage(any());
        AtomicReference<UUID> cleanupAttempt = new AtomicReference<>();
        MethodInterceptor failCleanup = invocation -> {
            cleanupAttempt.set((UUID) invocation.getArguments()[0]);
            jdbcTemplate.execute("SELECT 1 / 0");
            return invocation.proceed();
        };
        var advisor = new NameMatchMethodPointcutAdvisor(failCleanup);
        advisor.setMappedName("deleteFailedEnrollmentMapping");
        Advised repositoryProxy = (Advised) scepTransactionRepository;

        // when
        ResponseEntity<Object> submission;
        repositoryProxy.addAdvisor(0, advisor);
        try {
            submission = postRenewalRequest(request);
        } finally {
            repositoryProxy.removeAdvisor(advisor);
        }

        // then
        assertScepFormatted(submission);
        ScepMessageTestData.assertCertRep((byte[]) submission.getBody(), transactionId, PkiStatus.FAILURE);
        assertThat(attribute(submission, ScepConstants.id_failInfo))
                .isEqualTo(String.valueOf(FailInfo.BAD_REQUEST.getValue()));
        assertThat(attribute(submission, ScepConstants.id_scep_failInfoText)).isEqualTo("Unable to issue certificate");
        ScepTransaction retained = loadEnrollmentTransaction();
        assertThat(cleanupAttempt).hasValue(retained.getUuid());
        assertThat(certificateRepository.findByUuid(retained.getCertificateUuid()))
                .get()
                .extracting(Certificate::getState)
                .isEqualTo(CertificateState.FAILED);
    }

    @Test
    void retainsEcEnrollment_whenFailureToQueueCouldNotBeRecorded() throws Exception {
        // given
        configureEcEnrollmentProfile(false);
        String transactionId = ScepMessageTestData.TRANSACTION_ID;
        String password = ScepMessageTestData.CHALLENGE_PASSWORD;
        KeyPair keys = KeyPairGenerator.getInstance("EC").generateKeyPair();
        X509Certificate signer = selfSignedEcCertificate(keys);
        X509Certificate issued = PkiFixtures
                .clientCertificateFor(PkiFixtures.rootCa("SCEP enrollment issuer"), keys,
                        Instant.now().minus(1, ChronoUnit.DAYS), Instant.now().plus(30, ChronoUnit.DAYS),
                        ScepMessageTestData.SUBJECT_DN);
        V3ConnectorStubs.stubV3IssueSync(renewalAuthority, Base64.getEncoder().encodeToString(issued.getEncoded()));
        long before = certificateRepository.count();
        byte[] request = ecEnrollmentRequest(keys, signer, password, transactionId);
        byte[] poll = ScepMessageTestData
                .passwordEnvelopedMessageSignedBy(MessageType.CERT_POLL, ScepMessageTestData.certPollPayload(signer),
                        signer, keys.getPrivate(), password, transactionId);

        AtomicReference<UUID> publishedCertificate = new AtomicReference<>();
        doAnswer(invocation -> {
            ActionMessage action = invocation.getArgument(0);
            publishedCertificate.set(action.getResourceUuid());
            throw new IllegalStateException("broker acknowledgement lost");
        }).when(actionProducer).produceMessage(any());
        MethodInterceptor failFailureRecording = invocation -> {
            if (invocation.getArguments()[0].equals(publishedCertificate.get())) {
                throw new IllegalStateException("certificate lock unavailable during failure recording");
            }
            return invocation.proceed();
        };
        var advisor = new NameMatchMethodPointcutAdvisor(failFailureRecording);
        advisor.setMappedName("findAndLockFreshByUuid");
        Advised repositoryProxy = (Advised) certificateRepository;

        // when
        ResponseEntity<Object> submission;
        repositoryProxy.addAdvisor(advisor);
        try {
            submission = postRenewalRequest(request);
        } finally {
            repositoryProxy.removeAdvisor(advisor);
        }

        // then
        assertRenewalStatus(submission, PkiStatus.FAILURE);
        ActionMessage action = publishedAction();
        UUID certificateUuid = action.getResourceUuid();
        assertThat(certificateRepository.findByUuid(certificateUuid))
                .get()
                .extracting(Certificate::getState)
                .isEqualTo(CertificateState.REQUESTED);
        ScepTransaction transaction = loadEnrollmentTransaction();
        assertThat(transaction.getCertificateUuid()).isEqualTo(certificateUuid);
        assertStoredDefaultChallenge(transaction);

        // given
        WireMockServer auth = AuthServiceWireMockStubs.startImpersonating(action.getUserUuid(), "scep-test-user");

        // when
        ResponseEntity<Object> retry;
        try {
            retry = postRenewalRequest(request);
            actionsListener.processMessage(action);
        } finally {
            auth.stop();
        }
        ResponseEntity<Object> delivery = postRenewalRequest(poll);

        // then
        assertRenewalStatus(retry, PkiStatus.PENDING);
        assertRenewalStatus(delivery, PkiStatus.SUCCESS);
        assertThat(ScepMessageTestData.passwordEnvelopedReplyCertificates((byte[]) delivery.getBody(), password))
                .containsExactly(new JcaX509CertificateHolder(issued));
        assertThat(loadEnrollmentTransaction().getUuid()).isEqualTo(transaction.getUuid());
        assertThat(certificateRepository.count()).isEqualTo(before + 1);
        verify(actionProducer).produceMessage(any());
    }

    @ParameterizedTest
    @CsvSource({"RENEWAL_REQ, rotated-profile-password", "PKCS_REQ,"})
    void deliversEcRekeyToTheOriginalSigner_whenTheSharedPasswordChanges(MessageType wireType,
            String replacementPassword) throws Exception {
        // given
        KeyPair originalKeys = KeyPairGenerator.getInstance("EC").generateKeyPair();
        RenewalClient client = seedRenewalClient(originalKeys, new GeneralName[0]);
        KeyPair successorKeys = rsaKeyPair();
        byte[] csr = ScepMessageTestData.renewalCsr(successorKeys, null);
        assertRenewalStatus(renewalMessage(client, wireType, csr), PkiStatus.PENDING);
        UUID uuid = loadTrackedSuccessor(client);
        byte[] poll = renewalMessage(client, MessageType.CERT_POLL, renewalPollData(client));

        scepProfile.setChallengePassword(replacementPassword);
        scepProfile.setIncludeCaCertificate(false);
        scepProfile = scepProfileRepository.save(scepProfile);
        assertRenewalStatus(poll, PkiStatus.PENDING);
        X509Certificate issued = PkiFixtures
                .clientCertificateFor(client.issuer(), successorKeys, Instant.now().minus(1, ChronoUnit.DAYS),
                        Instant.now().plus(30, ChronoUnit.DAYS), ScepMessageTestData.SUBJECT_DN);
        completeIssuance(uuid, issued);

        // when
        byte[] response = assertEcReplyDelivers(poll, issued);
        ThrowingCallable openWithReplacementPassword = () -> ScepMessageTestData
                .passwordEnvelopedReplyCertificates(response, replacementPassword);

        // then
        if (replacementPassword != null) {
            assertThatThrownBy(openWithReplacementPassword).isInstanceOf(CMSException.class);
            byte[] retry = ScepMessageTestData
                    .passwordEnvelopedMessageSignedBy(wireType, csr, client.signer(), originalKeys.getPrivate(),
                            replacementPassword, ScepMessageTestData.TRANSACTION_ID);
            assertEcReplyDelivers(retry, issued);
        }
        byte[] forged = ScepMessageTestData
                .passwordEnvelopedMessageSignedBy(MessageType.CERT_POLL, renewalPollData(client), client.signer(),
                        KeyPairGenerator.getInstance("EC").generateKeyPair().getPrivate());
        ScepMessageTestData
                .assertCertRep((byte[]) postRenewalRequest(forged).getBody(), ScepMessageTestData.TRANSACTION_ID,
                        PkiStatus.FAILURE);
        ScepTransaction stored = loadRenewalTransaction(client);
        assertStoredDefaultChallenge(stored);
        assertThat(stored.getCertificateUuid()).isEqualTo(uuid);
        verify(actionProducer)
                .produceMessage(argThat(action -> action.getResourceAction() == ResourceAction.REKEY
                        && action.getResourceUuid().equals(uuid)));
    }

    /**
     * A request whose transaction is already known is answered from that transaction rather than enrolled again.
     * PENDING is the discriminator: only the transaction branch can produce it for this profile, which has manual
     * approval disabled.
     */
    @Test
    void knownTransaction_isAnsweredFromTheTransaction() throws Exception {
        // A certificate unrelated to the request's signer, so the request is not classified as its renewal.
        Certificate pending = storeCertificate(
                selfSignedEcCertificate(KeyPairGenerator.getInstance("EC").generateKeyPair()), null, raProfile);
        pending.setState(CertificateState.PENDING_ISSUE);
        certificateRepository.save(pending);
        storeTransaction(pending.getUuid());

        ResponseEntity<Object> response = scepService
                .handlePost(SCEP_PROFILE_NAME, ScepServiceImpl.SCEP_OPERATION_PKI_OPERATION,
                        ScepMessageTestData.passwordEnvelopedPkcsReq(ScepMessageTestData.CHALLENGE_PASSWORD));

        assertScepFormatted(response);
        assertEquals(String.valueOf(PkiStatus.PENDING.getValue()), attribute(response, ScepConstants.id_pkiStatus));
    }

    /**
     * A request the platform cannot decrypt — enveloped to a password the profile does not hold — is answered as a SCEP
     * failure rather than escaping as a checked exception to the JSON error handler.
     */
    @Test
    void undecryptableRequest_isAnsweredAsAScepFailure() throws Exception {
        ResponseEntity<Object> response = scepService
                .handlePost(SCEP_PROFILE_NAME, ScepServiceImpl.SCEP_OPERATION_PKI_OPERATION,
                        ScepMessageTestData.pkcsReqEnvelopedWith("someOtherPassword"));

        assertScepFormatted(response);
        assertEquals(String.valueOf(PkiStatus.FAILURE.getValue()), attribute(response, ScepConstants.id_pkiStatus));
        assertEquals(String.valueOf(FailInfo.BAD_REQUEST.getValue()), attribute(response, ScepConstants.id_failInfo));
    }

    /** A CertPoll message is dispatched to polling rather than treated as an enrollment. */
    @Test
    void certPoll_isAnsweredInScepFormat() throws Exception {
        ResponseEntity<Object> response = scepService
                .handlePost(SCEP_PROFILE_NAME, ScepServiceImpl.SCEP_OPERATION_PKI_OPERATION,
                        ScepMessageTestData.passwordEnvelopedMessage(MessageType.CERT_POLL, null));

        assertScepFormatted(response);
    }

    @Test
    void rejectsRenewalReq_whenNoPredecessorMatchesTheSigner() throws Exception {
        // given
        byte[] request = ScepMessageTestData
                .passwordEnvelopedMessage(MessageType.RENEWAL_REQ, ScepMessageTestData.CHALLENGE_PASSWORD);

        // when
        ResponseEntity<Object> response = postRenewalRequest(request);

        // then
        assertScepFormatted(response);
        assertThat(attribute(response, ScepConstants.id_failInfo))
                .isEqualTo(String.valueOf(FailInfo.BAD_REQUEST.getValue()));
        assertThat(attribute(response, ScepConstants.id_scep_failInfoText))
                .isEqualTo("Certificate renewal could not be authenticated");
    }

    /**
     * A renewal whose PKCS#10 request is signed with another key is refused, although its known transaction would
     * answer PENDING.
     */
    @Test
    void rejectsRenewalReq_whenCsrIsSignedWithAnotherKey() throws Exception {
        // given
        registerSignerCertificate();
        Certificate pending = storeCertificate(
                selfSignedEcCertificate(KeyPairGenerator.getInstance("EC").generateKeyPair()), null, raProfile);
        pending.setState(CertificateState.PENDING_ISSUE);
        certificateRepository.save(pending);
        storeTransaction(pending.getUuid());
        PrivateKey anotherRsaKey = KeyPairGenerator.getInstance("RSA").generateKeyPair().getPrivate();
        byte[] renewalWithCsrSignedByAnotherKey = ScepMessageTestData
                .passwordEnvelopedMessageWithCsrSignedBy(MessageType.RENEWAL_REQ, anotherRsaKey, "SHA256withRSA");

        // when
        ResponseEntity<Object> response = scepService
                .handlePost(SCEP_PROFILE_NAME, ScepServiceImpl.SCEP_OPERATION_PKI_OPERATION,
                        renewalWithCsrSignedByAnotherKey);

        // then
        assertScepFormatted(response);
        assertThat(attribute(response, ScepConstants.id_pkiStatus))
                .isEqualTo(String.valueOf(PkiStatus.FAILURE.getValue()));
        assertThat(attribute(response, ScepConstants.id_failInfo))
                .isEqualTo(String.valueOf(FailInfo.BAD_REQUEST.getValue()));
        assertThat(attribute(response, ScepConstants.id_scep_failInfoText))
                .startsWith("Failed to verify PKCS#10 request POP");
    }

    /**
     * Answering loads the CA key's items, and an item with provider metadata must not be written back: the write would
     * lock the row until the request commits and make every request on the CA key wait for the one before.
     */
    @ParameterizedTest
    @MethodSource("enrolmentAndPoll")
    void writesNoKeyItemRow_whenAnsweringAPkiOperation(byte[] pkiOperation) throws Exception {
        // given
        storeProviderMetadataOnTheCaPublicKey();

        // when
        SqlCapture.Captured<ResponseEntity<Object>> answered = SqlCapture
                .during(() -> scepService
                        .handlePost(SCEP_PROFILE_NAME, ScepServiceImpl.SCEP_OPERATION_PKI_OPERATION, pkiOperation));

        // then
        assertScepFormatted(answered.result());
        assertThat(answered.statements()).noneMatch(sql -> sql.startsWith("update core.cryptographic_key_item"));
    }

    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void deliversIssuedLeaf_whenOnlyItsOcspResponderIsUnavailable(boolean includeCa) throws Exception {
        // given
        scepProfile.setIncludeCaCertificate(includeCa);
        scepProfileRepository.save(scepProfile);
        Ca issuer = PkiFixtures.rootCa("SCEP issuer");
        Certificate leaf = storeIssuedLeafWithUnavailableOcsp(issuer);
        certificateService.validate(leaf);

        // when
        ResponseEntity<Object> response = scepService
                .handlePost(SCEP_PROFILE_NAME, ScepServiceImpl.SCEP_OPERATION_PKI_OPERATION,
                        ScepMessageTestData.passwordEnvelopedPkcsReq(ScepMessageTestData.CHALLENGE_PASSWORD));

        // then
        assertScepFormatted(response);
        assertThat(attribute(response, ScepConstants.id_pkiStatus))
                .isEqualTo(String.valueOf(PkiStatus.SUCCESS.getValue()));
        Certificate stored = certificateRepository.findByUuid(leaf.getUuid()).orElseThrow();
        assertThat(stored.getState()).isEqualTo(CertificateState.ISSUED);
        assertThat(stored.getValidationStatus()).isEqualTo(CertificateValidationStatus.FAILED);
    }

    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void rejectsDelivery_whenIncludedIssuerBecomesIneligibleAfterLeafValidation(boolean revoked) throws Exception {
        // given
        scepProfile.setIncludeCaCertificate(true);
        scepProfile.setIncludeCaCertificateChain(false);
        scepProfileRepository.save(scepProfile);
        Certificate leaf = storeIssuedLeafWithUnavailableOcsp(PkiFixtures.rootCa("SCEP issuer"));
        certificateService.validate(leaf);
        X509CertificateEntity issuer = X509CertificateEntity
                .from(certificateRepository.findByUuid(leaf.getIssuerCertificateUuid()).orElseThrow());
        if (revoked) {
            issuer.setState(CertificateState.REVOKED);
        } else {
            issuer.setTrustedCa(false);
        }
        certificateRepository.save(issuer);

        // when
        ResponseEntity<Object> response = scepService
                .handlePost(SCEP_PROFILE_NAME, ScepServiceImpl.SCEP_OPERATION_PKI_OPERATION,
                        ScepMessageTestData.passwordEnvelopedPkcsReq(ScepMessageTestData.CHALLENGE_PASSWORD));

        // then
        assertThat(certificateRepository.findValidationStatusByUuid(leaf.getUuid()))
                .contains(CertificateValidationStatus.FAILED);
        assertScepFormatted(response);
        assertThat(attribute(response, ScepConstants.id_pkiStatus))
                .isEqualTo(String.valueOf(PkiStatus.FAILURE.getValue()));
    }

    @Test
    void rejectsDelivery_whenOmittedIssuerFailedAfterLeafValidation() throws Exception {
        // given
        scepProfile.setIncludeCaCertificate(false);
        scepProfile.setIncludeCaCertificateChain(false);
        scepProfileRepository.save(scepProfile);
        Ca issuer = PkiFixtures.rootCa("SCEP issuer");
        Certificate leaf = storeIssuedLeafWithUnavailableOcsp(issuer);
        certificateService.validate(leaf);
        Certificate failedIssuer = certificateRepository.findByUuid(leaf.getIssuerCertificateUuid()).orElseThrow();
        failedIssuer.setValidationStatus(CertificateValidationStatus.FAILED);
        certificateRepository.save(failedIssuer);

        // when
        ResponseEntity<Object> response = scepService
                .handlePost(SCEP_PROFILE_NAME, ScepServiceImpl.SCEP_OPERATION_PKI_OPERATION,
                        ScepMessageTestData.passwordEnvelopedPkcsReq(ScepMessageTestData.CHALLENGE_PASSWORD));

        // then
        assertThat(certificateRepository.findValidationStatusByUuid(leaf.getUuid()))
                .contains(CertificateValidationStatus.FAILED);
        assertScepFormatted(response);
        assertThat(attribute(response, ScepConstants.id_pkiStatus))
                .isEqualTo(String.valueOf(PkiStatus.FAILURE.getValue()));
    }

    @Test
    void deliversLeafOnly_whenTheIntermediateReachesItsTrustedRoot() throws Exception {
        // given
        LeafUnderIntermediate stored = storeLeafOnlyDeliveryUnderAnIntermediate("SCEP root");
        certificateService.validate(stored.leaf());

        // when
        ResponseEntity<Object> response = scepService
                .handlePost(SCEP_PROFILE_NAME, ScepServiceImpl.SCEP_OPERATION_PKI_OPERATION,
                        ScepMessageTestData.passwordEnvelopedPkcsReq(ScepMessageTestData.CHALLENGE_PASSWORD));

        // then
        assertThat(certificateRepository.findValidationStatusByUuid(stored.leaf().getUuid()))
                .contains(CertificateValidationStatus.FAILED);
        assertScepFormatted(response);
        assertThat(attribute(response, ScepConstants.id_pkiStatus))
                .isEqualTo(String.valueOf(PkiStatus.SUCCESS.getValue()));
    }

    @Test
    void rejectsLeafOnlyDelivery_whenTheIntermediateHasLostItsRoot() throws Exception {
        // given
        LeafUnderIntermediate stored = storeLeafOnlyDeliveryUnderAnIntermediate("SCEP missing root");
        Certificate leaf = stored.leaf();
        certificateService.validate(leaf);
        Certificate issuer = certificateRepository.findByUuid(leaf.getIssuerCertificateUuid()).orElseThrow();
        issuer.setIssuerCertificateUuid(null);
        certificateRepository.saveAndFlush(issuer);
        certificateRepository.deleteById(stored.rootUuid());

        // when
        ResponseEntity<Object> response = scepService
                .handlePost(SCEP_PROFILE_NAME, ScepServiceImpl.SCEP_OPERATION_PKI_OPERATION,
                        ScepMessageTestData.passwordEnvelopedPkcsReq(ScepMessageTestData.CHALLENGE_PASSWORD));

        // then
        assertThat(certificateRepository.findValidationStatusByUuid(issuer.getUuid()))
                .contains(CertificateValidationStatus.VALID);
        assertThat(certificateRepository.findValidationStatusByUuid(leaf.getUuid()))
                .contains(CertificateValidationStatus.FAILED);
        assertScepFormatted(response);
        assertThat(attribute(response, ScepConstants.id_pkiStatus))
                .isEqualTo(String.valueOf(PkiStatus.FAILURE.getValue()));
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private void requireManualApproval() {
        scepProfile.setRequireManualApproval(true);
        scepProfile = scepProfileRepository.save(scepProfile);
    }

    private void assertRefusesWithoutSuccessor(ResponseEntity<Object> response, long certificateCount)
            throws Exception {
        assertScepFormatted(response);
        assertThat(attribute(response, ScepConstants.id_pkiStatus))
                .isEqualTo(String.valueOf(PkiStatus.FAILURE.getValue()));
        assertThat(attribute(response, ScepConstants.id_scep_failInfoText))
                .isEqualTo("Unable to submit certificate renewal");
        assertThat(certificateRepository.count()).isEqualTo(certificateCount);
        assertThat(scepTransactionRepository
                .findAllByTransactionIdAndScepProfile(ScepMessageTestData.TRANSACTION_ID, scepProfile)).isEmpty();
        verify(actionProducer, never()).produceMessage(any());
        assertNoAuthorityIssueOrRenew();
    }

    private ActionMessage publishedAction() throws Exception {
        ArgumentCaptor<ActionMessage> message = ArgumentCaptor.forClass(ActionMessage.class);
        verify(actionProducer).produceMessage(message.capture());
        return onTheWire(message.getValue());
    }

    private static ActionMessage onTheWire(ActionMessage message) throws Exception {
        var mapper = ObjectMapperFactory.wire();
        return mapper.readValue(mapper.writeValueAsBytes(message), ActionMessage.class);
    }

    private void assertNoAuthorityIssueOrRenew() {
        renewalAuthority.verify(0, WireMock.postRequestedFor(WireMock.urlEqualTo(V3ConnectorStubs.RENEW_PATH)));
        renewalAuthority
                .verify(0, WireMock.postRequestedFor(WireMock.urlEqualTo("/v3/authorityProvider/certificates/issue")));
    }

    private Callable<ResponseEntity<Object>> renewalRequestOnAnotherThread(CountDownLatch start, byte[] request) {
        var caller = SecurityContextHolder.getContext();
        return () -> {
            ServletRequestAttributes attributes = new ServletRequestAttributes(new MockHttpServletRequest("POST",
                    ScepServiceImpl.SCEP_URL_PREFIX + "/" + SCEP_PROFILE_NAME + "/pkiclient.exe"));
            SecurityContextHolder.setContext(caller);
            RequestContextHolder.setRequestAttributes(attributes);
            try {
                assertThat(start.await(10, TimeUnit.SECONDS)).isTrue();
                return scepService.handlePost(SCEP_PROFILE_NAME, ScepServiceImpl.SCEP_OPERATION_PKI_OPERATION, request);
            } finally {
                attributes.requestCompleted();
                RequestContextHolder.resetRequestAttributes();
                SecurityContextHolder.clearContext();
            }
        };
    }

    private static byte[] renewalPollData(RenewalClient client) throws Exception {
        return new DERSequence(new X500Name[]{
                X500Name.getInstance(client.signer().getIssuerX500Principal().getEncoded()),
                new X500Name(ScepMessageTestData.SUBJECT_DN)}).getEncoded();
    }

    private static Stream<Arguments> renewalWireTypesAndOperations() {
        return Stream
                .of(MessageType.RENEWAL_REQ, MessageType.PKCS_REQ)
                .flatMap(wireType -> Stream
                        .of(ResourceAction.RENEW, ResourceAction.REKEY)
                        .map(action -> Arguments.of(wireType, action)));
    }

    private void rebindAuthority(UUID authorityUuid) {
        var profile = raProfileRepository.findByUuid(raProfile.getUuid()).orElseThrow();
        profile
                .setAuthorityInstanceReference(
                        authorityInstanceReferenceRepository.findByUuid(authorityUuid).orElseThrow());
        raProfileRepository.saveAndFlush(profile);
    }

    private LocalDateTime authorityBindingDate() {
        return jdbcTemplate
                .queryForObject("SELECT authority_bound_since FROM ra_profile WHERE uuid = ?", LocalDateTime.class,
                        raProfile.getUuid());
    }

    private void restoreAuthorityBindingDate(LocalDateTime boundSince) {
        jdbcTemplate
                .update("UPDATE ra_profile SET authority_bound_since = ? WHERE uuid = ?", boundSince,
                        raProfile.getUuid());
    }

    private RenewalClient seedBoundRenewal() throws Exception {
        RenewalClient client = seedRenewalClient();
        assertRenewalStatus(
                renewalMessage(client, MessageType.RENEWAL_REQ, ScepMessageTestData.renewalCsr(client.keyPair(), null)),
                PkiStatus.PENDING);
        return client;
    }

    private RenewalClient seedRenewalClient(Extension... extensions) throws Exception {
        return seedRenewalClient(new GeneralName[0], extensions);
    }

    private RenewalClient seedRenewalClient(GeneralName[] alternativeNames, Extension... extensions) throws Exception {
        return seedRenewalClient(rsaKeyPair(), alternativeNames, extensions);
    }

    private RenewalClient seedRenewalClient(KeyPair keys, GeneralName[] alternativeNames, Extension... extensions)
            throws Exception {
        renewalAuthority = LoopbackWireMock.start(extensions);
        V3ConnectorStubs.stubAttributesAndValidate(renewalAuthority);
        raProfile = routes.seedRaProfileOnV3Authority(renewalAuthority, "scep-renew-ra");
        scepProfile.setRaProfile(raProfile);
        scepProfile = scepProfileRepository.save(scepProfile);

        Ca issuer = PkiFixtures.rootCa("SCEP renewing device issuer");
        Instant now = Instant.now();
        X509Certificate signer = PkiFixtures
                .clientCertificateFor(issuer, keys, now.minus(30, ChronoUnit.DAYS), now.plus(10, ChronoUnit.DAYS),
                        ScepMessageTestData.SUBJECT_DN, alternativeNames);
        Certificate predecessor = storeCertificate(signer, null, raProfile);
        certificateHistory
                .addEventHistory(predecessor.getUuid(), CertificateEvent.ISSUE, CertificateEventStatus.SUCCESS,
                        CertificateEventHistoryInternalService.ISSUED_USING_RA_PROFILE + raProfile.getName(), "");
        return new RenewalClient(predecessor, signer, keys, issuer);
    }

    private static KeyPair rsaKeyPair() throws Exception {
        return KeyPairGenerator.getInstance("RSA").generateKeyPair();
    }

    private static byte[] renewalMessage(RenewalClient client, MessageType wireType, byte[] csr) throws Exception {
        return ScepMessageTestData
                .passwordEnvelopedMessageSignedBy(wireType, csr, client.signer(), client.keyPair().getPrivate());
    }

    private ResponseEntity<Object> postRenewalRequest(byte[] request) throws Exception {
        return scepService.handlePost(SCEP_PROFILE_NAME, ScepServiceImpl.SCEP_OPERATION_PKI_OPERATION, request);
    }

    private void assertRenewalBindingFailure(ResponseEntity<Object> response) throws Exception {
        assertRenewalStatus(response, PkiStatus.FAILURE);
        assertThat(attribute(response, ScepConstants.id_failInfo))
                .isEqualTo(String.valueOf(FailInfo.BAD_MESSAGE_CHECK.getValue()));
        assertThat(attribute(response, ScepConstants.id_scep_failInfoText))
                .isEqualTo("The request does not match the certificate renewal transaction");
    }

    private void assertRenewalStatus(byte[] request, PkiStatus status) throws Exception {
        assertRenewalStatus(postRenewalRequest(request), status);
    }

    private void assertRenewalStatus(ResponseEntity<Object> response, PkiStatus status) throws Exception {
        assertScepFormatted(response);
        assertThat(attribute(response, ScepConstants.id_pkiStatus)).isEqualTo(String.valueOf(status.getValue()));
    }

    private byte[] assertEcReplyDelivers(byte[] poll, X509Certificate issued) throws Exception {
        ResponseEntity<Object> response = postRenewalRequest(poll);
        assertScepFormatted(response);
        byte[] reply = (byte[]) response.getBody();
        ScepMessageTestData.assertCertRep(reply, ScepMessageTestData.TRANSACTION_ID, PkiStatus.SUCCESS);
        assertThat(
                ScepMessageTestData.passwordEnvelopedReplyCertificates(reply, ScepMessageTestData.CHALLENGE_PASSWORD))
                .containsExactly(new JcaX509CertificateHolder(issued));
        return reply;
    }

    private void configureEcEnrollmentProfile(boolean manualApproval) throws Exception {
        renewalAuthority = LoopbackWireMock.start();
        V3ConnectorStubs.stubAttributesAndValidate(renewalAuthority);
        raProfile = routes.seedRaProfileOnV3Authority(renewalAuthority, "scep-ec-enrollment-ra");
        scepProfile.setRaProfile(raProfile);
        scepProfile.setRequireManualApproval(manualApproval);
        scepProfile.setIncludeCaCertificate(false);
        scepProfile = scepProfileRepository.save(scepProfile);
    }

    private static byte[] ecEnrollmentRequest(KeyPair keys, X509Certificate signer, String envelopePassword,
            String transactionId) throws Exception {
        byte[] csr = ScepMessageTestData.renewalCsr(keys, ScepMessageTestData.CHALLENGE_PASSWORD);
        return ScepMessageTestData
                .passwordEnvelopedMessageSignedBy(MessageType.PKCS_REQ, csr, signer, keys.getPrivate(),
                        envelopePassword, transactionId);
    }

    private static void assertStoredDefaultChallenge(ScepTransaction transaction) {
        assertThat(transaction.getDeliveryChallengeSource()).isEqualTo(ProtocolChallengeSource.PROTOCOL_DEFAULT);
        String ciphertext = transaction.getDeliveryChallengeCiphertext();
        assertThat(ciphertext).isNotBlank().doesNotContain(ScepMessageTestData.CHALLENGE_PASSWORD);
        assertThat(SecretsUtil.decodeAndDecryptSecretString(ciphertext, SecretEncodingVersion.V1))
                .isEqualTo(ScepMessageTestData.CHALLENGE_PASSWORD);
    }

    private ScepTransaction loadEnrollmentTransaction() {
        return scepTransactionRepository
                .findByTransactionIdAndScepProfileAndRenewalIsNull(ScepMessageTestData.TRANSACTION_ID, scepProfile)
                .orElseThrow();
    }

    private UUID loadTrackedSuccessor(RenewalClient client) {
        return loadRenewalTransaction(client).getCertificateUuid();
    }

    private ScepTransaction loadRenewalTransaction(RenewalClient client) {
        return scepTransactionRepository
                .findByTransactionIdAndScepProfileAndRenewalSignerFingerprintAndRenewalIsTrue(
                        ScepMessageTestData.TRANSACTION_ID, scepProfile, client.predecessor().getFingerprint())
                .orElseThrow();
    }

    private Certificate completeIssuance(UUID successor, X509Certificate issued) throws Exception {
        Certificate requested = certificateRepository.findByUuid(successor).orElseThrow();
        requested.setState(CertificateState.PENDING_ISSUE);
        certificateRepository.save(requested);
        certificateService
                .issueRequestedCertificate(successor, Base64.getEncoder().encodeToString(issued.getEncoded()),
                        List.of());
        Certificate issuedRecord = certificateRepository.findByUuid(successor).orElseThrow();
        issuedRecord.setValidationStatus(CertificateValidationStatus.VALID);
        return certificateRepository.save(issuedRecord);
    }

    private record RenewalClient(Certificate predecessor, X509Certificate signer, KeyPair keyPair, Ca issuer) {
    }

    private void assertSignerDoesNotWaiveChallengePassword(ResponseEntity<Object> response) throws Exception {
        assertScepFormatted(response);
        assertThat(attribute(response, ScepConstants.id_pkiStatus))
                .isEqualTo(String.valueOf(PkiStatus.FAILURE.getValue()));
        assertThat(attribute(response, ScepConstants.id_failInfo))
                .isEqualTo(String.valueOf(FailInfo.BAD_MESSAGE_CHECK.getValue()));
        assertThat(scepTransactionRepository
                .findAllByTransactionIdAndScepProfile(ScepMessageTestData.TRANSACTION_ID, scepProfile)).isEmpty();
    }

    private LeafUnderIntermediate storeLeafOnlyDeliveryUnderAnIntermediate(String rootName) throws Exception {
        scepProfile.setIncludeCaCertificate(false);
        scepProfile.setIncludeCaCertificateChain(false);
        scepProfileRepository.save(scepProfile);
        Ca root = PkiFixtures.rootCa(rootName);
        var anchor = X509CertificateEntity.from(certificateService.createCertificateEntity(root.certificate()));
        anchor.setTrustedCa(true);
        certificateRepository.save(anchor);
        Ca intermediate = PkiFixtures.intermediateCa(root, "SCEP intermediate");
        Certificate leaf = storeIssuedLeafWithUnavailableOcsp(intermediate);
        return new LeafUnderIntermediate(leaf, anchor.getUuid());
    }

    private record LeafUnderIntermediate(Certificate leaf, UUID rootUuid) {
    }

    private Certificate storeIssuedLeafWithUnavailableOcsp(Ca issuer) throws Exception {
        X509CertificateEntity storedIssuer = X509CertificateEntity
                .from(certificateService.createCertificateEntity(issuer.certificate()));
        storedIssuer.setTrustedCa(true);
        certificateRepository.save(storedIssuer);
        String unavailableOcsp = LoopbackWireMock.url(mockServer) + "/unavailable-ocsp";
        X509Certificate certificate = PkiFixtures.clientCertificate(issuer, RevocationSources.ocsp(unavailableOcsp));
        Certificate leaf = certificateRepository.save(certificateService.createCertificateEntity(certificate));
        storeTransaction(leaf.getUuid());
        return leaf;
    }

    private void storeTransaction(UUID certificateUuid) {
        ScepTransaction transaction = new ScepTransaction();
        transaction.setTransactionId(ScepMessageTestData.TRANSACTION_ID);
        transaction.setCertificateUuid(certificateUuid);
        transaction.setScepProfile(scepProfile);
        scepTransactionRepository.save(transaction);
    }

    private void assertScepFormatted(ResponseEntity<Object> response) throws Exception {
        assertEquals("application/x-pki-message", response.getHeaders().getFirst("Content-Type"),
                "a SCEP client can only parse application/x-pki-message");
        assertNotNull(response.getBody());
        assertNotNull(new CMSSignedData((byte[]) response.getBody()).getSignerInfos().getSigners());
    }

    /** Reads a SCEP attribute out of the signed response. */
    private String attribute(ResponseEntity<Object> response, String oid) throws Exception {
        CMSSignedData signedData = new CMSSignedData((byte[]) response.getBody());
        SignerInformation signer = signedData.getSignerInfos().getSigners().iterator().next();
        ASN1Primitive value = signer
                .getSignedAttributes()
                .get(new ASN1ObjectIdentifier(oid))
                .getAttrValues()
                .getObjectAt(0)
                .toASN1Primitive();
        return ((ASN1String) value).getString();
    }

    /**
     * Registers the request's signer certificate as an issued certificate of this RA profile, with the subject the
     * request asks for and a validity inside the default half-life renewal window.
     */
    private Certificate registerSignerCertificate() throws Exception {
        Certificate certificate = storeSignerCertificate();
        certificateHistory
                .addEventHistory(certificate.getUuid(), CertificateEvent.ISSUE, CertificateEventStatus.SUCCESS,
                        CertificateEventHistoryInternalService.ISSUED_USING_RA_PROFILE + raProfile.getName(), "");
        return certificate;
    }

    private Certificate storeSignerCertificate() throws Exception {
        X509Certificate signerCertificate = ScepMessageTestData.signerCertificate();
        X509CertificateEntity certificate = X509CertificateEntity
                .from(storeCertificate(signerCertificate, null, raProfile));
        certificate.setSubjectDn(new X500Name(ScepMessageTestData.SUBJECT_DN).toString());
        certificate.setNotBefore(new Date(System.currentTimeMillis() - 30L * 24 * 3600 * 1000));
        certificate.setNotAfter(new Date(System.currentTimeMillis() + 10L * 24 * 3600 * 1000));
        return certificateRepository.save(certificate);
    }

    private Certificate storeCertificate(X509Certificate x509Certificate, CryptographicKey key, RaProfile owner)
            throws Exception {
        String encoded = Base64.getEncoder().encodeToString(x509Certificate.getEncoded());
        String fingerprint = CertificateUtil.getThumbprint(x509Certificate);

        CertificateContent content = new CertificateContent();
        content.setContent(encoded);
        content.setFingerprint(fingerprint);
        content = certificateContentRepository.save(content);

        X509CertificateEntity certificate = aCertificate()
                .withCertificateContent(content)
                .withCertificateContentId(content.getId())
                .withFingerprint(fingerprint)
                .withSubjectDn(x509Certificate.getSubjectX500Principal().getName())
                .withIssuerDn(x509Certificate.getIssuerX500Principal().getName())
                .withSerialNumber(x509Certificate.getSerialNumber().toString(16))
                .withState(CertificateState.ISSUED)
                .withValidationStatus(CertificateValidationStatus.VALID)
                .withNotBefore(x509Certificate.getNotBefore())
                .withNotAfter(x509Certificate.getNotAfter())
                .build();
        if (key != null) {
            certificate.setKey(key);
        }
        if (owner != null) {
            certificate.setRaProfile(owner);
        }
        return certificateRepository.save(certificate);
    }

    private static X509Certificate selfSignedEcCertificate(KeyPair keyPair) throws Exception {
        X500Name dn = new X500Name(CA_DN);
        Date notBefore = new Date(System.currentTimeMillis() - 3_600_000L);
        Date notAfter = new Date(System.currentTimeMillis() + 365L * 24 * 3600 * 1000);
        JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(dn,
                BigInteger.valueOf(System.currentTimeMillis()), notBefore, notAfter, dn, keyPair.getPublic());
        ContentSigner signer = new JcaContentSignerBuilder("SHA256withECDSA")
                .setProvider(BouncyCastleProvider.PROVIDER_NAME)
                .build(keyPair.getPrivate());
        return new JcaX509CertificateConverter()
                .setProvider(BouncyCastleProvider.PROVIDER_NAME)
                .getCertificate(builder.build(signer));
    }

    /**
     * The token connector signs the response. The value is passed through without verification here, so a fixed
     * well-formed signature is enough to exercise the real response-building path.
     */
    private void stubTokenSigning() throws Exception {
        KeyPair throwaway = KeyPairGenerator.getInstance("EC").generateKeyPair();
        java.security.Signature signature = java.security.Signature.getInstance("SHA256withECDSA");
        signature.initSign(throwaway.getPrivate());
        signature.update("scep".getBytes());
        String signed = Base64.getEncoder().encodeToString(signature.sign());

        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v1/cryptographyProvider/tokens/[^/]+/keys/[^/]+/sign"))
                        .willReturn(WireMock.okJson("""
                                {"signatures": [{"data": "%s"}]}
                                """.formatted(signed))));
        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v1/cryptographyProvider/tokens/[^/]+/keys/[^/]+/verify"))
                        .willReturn(WireMock.okJson("""
                                {"verifications": [{"result": true}]}
                                """)));
    }

    /**
     * Gives the CA key's public item the metadata a v2 key provider stores. The private item keeps the v1 reference the
     * connector mock signs with.
     */
    private void storeProviderMetadataOnTheCaPublicKey() {
        CryptographicKeyItem publicKey = cryptographicKeyItemRepository
                .findByKeyUuidIn(List.of(scepProfile.getCaCertificate().getKeyUuid()))
                .stream()
                .filter(item -> item.getType() == KeyType.PUBLIC_KEY)
                .findFirst()
                .orElseThrow();
        publicKey.setKeyMeta(keyIdMeta("ca-public-key-id"));
        cryptographicKeyItemRepository.save(publicKey);
    }

    private static Stream<Named<byte[]>> enrolmentAndPoll() throws Exception {
        return Stream
                .of(named("enrolment",
                        ScepMessageTestData.passwordEnvelopedPkcsReq(ScepMessageTestData.CHALLENGE_PASSWORD)),
                        named("poll", ScepMessageTestData.passwordEnvelopedMessage(MessageType.CERT_POLL, null)));
    }
}
