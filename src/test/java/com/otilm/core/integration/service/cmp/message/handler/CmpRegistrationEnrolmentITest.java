package com.otilm.core.integration.service.cmp.message.handler;

import com.github.tomakehurst.wiremock.WireMockServer;
import com.otilm.api.interfaces.core.cmp.error.CmpProcessingException;
import com.otilm.api.model.client.connector.v2.ConnectorVersion;
import com.otilm.api.model.common.enums.cryptography.KeyAlgorithm;
import com.otilm.api.model.common.enums.cryptography.KeyType;
import com.otilm.api.model.common.enums.cryptography.SignatureAlgorithm;
import com.otilm.api.model.connector.cryptography.enums.TokenInstanceStatus;
import com.otilm.api.model.core.certificate.CertificateEventStatus;
import com.otilm.api.model.core.certificate.CertificateRelationType;
import com.otilm.api.model.core.certificate.CertificateState;
import com.otilm.api.model.core.certificate.CertificateValidationStatus;
import com.otilm.api.model.core.cmp.CmpProfileVariant;
import com.otilm.api.model.core.cmp.CmpTransactionState;
import com.otilm.api.model.core.cmp.ProtectionMethod;
import com.otilm.api.model.core.connector.ConnectorStatus;
import com.otilm.api.model.core.connector.FunctionGroupCode;
import com.otilm.api.model.core.enums.CertificateProtocol;
import com.otilm.api.model.core.protocol.ProtocolChallengeSource;
import com.otilm.core.dao.entity.AuthorityInstanceReference;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.entity.CertificateContent;
import com.otilm.core.dao.entity.CertificateEventHistory;
import com.otilm.core.dao.entity.CertificateRegistrationAuthorization;
import com.otilm.core.dao.entity.CertificateRelation;
import com.otilm.core.dao.entity.CertificateRequestEntity;
import com.otilm.core.dao.entity.Connector;
import com.otilm.core.dao.entity.Connector2FunctionGroup;
import com.otilm.core.dao.entity.CryptographicKey;
import com.otilm.core.dao.entity.CryptographicKeyItem;
import com.otilm.core.dao.entity.FunctionGroup;
import com.otilm.core.dao.entity.RaProfile;
import com.otilm.core.dao.entity.RegistrationState;
import com.otilm.core.dao.entity.TokenInstanceReference;
import com.otilm.core.dao.entity.X509CertificateEntity;
import com.otilm.core.dao.entity.cmp.CmpProfile;
import com.otilm.core.dao.entity.cmp.CmpTransaction;
import com.otilm.core.dao.repository.AuthorityInstanceReferenceRepository;
import com.otilm.core.dao.repository.CertificateContentRepository;
import com.otilm.core.dao.repository.CertificateEventHistoryRepository;
import com.otilm.core.dao.repository.CertificateRegistrationAuthorizationRepository;
import com.otilm.core.dao.repository.CertificateRelationRepository;
import com.otilm.core.dao.repository.CertificateRepository;
import com.otilm.core.dao.repository.CertificateRequestRepository;
import com.otilm.core.dao.repository.Connector2FunctionGroupRepository;
import com.otilm.core.dao.repository.ConnectorRepository;
import com.otilm.core.dao.repository.CryptographicKeyItemRepository;
import com.otilm.core.dao.repository.FunctionGroupRepository;
import com.otilm.core.dao.repository.RaProfileRepository;
import com.otilm.core.dao.repository.TokenInstanceReferenceRepository;
import com.otilm.core.dao.repository.cmp.CmpProfileRepository;
import com.otilm.core.dao.repository.cmp.CmpTransactionRepository;
import com.otilm.core.service.CertificateInternalService;
import com.otilm.core.service.cmp.CmpEntityUtil;
import com.otilm.core.service.cmp.CmpExternalService;
import com.otilm.core.service.cmp.CmpTestUtil;
import com.otilm.core.service.cmp.message.handler.PollFeature;
import com.otilm.core.service.cmp.message.handler.PollResult;
import com.otilm.core.service.cmp.registration.CmpRegistrationResolver;
import com.otilm.core.service.registration.RegistrationChallengeStore;
import com.otilm.core.util.BaseSpringBootTest;
import com.otilm.core.util.CertificateUtil;
import com.otilm.core.util.LoopbackWireMock;
import com.otilm.core.util.MetaDefinitions;
import com.otilm.core.util.SqlCapture;
import com.otilm.core.util.mockbeans.PollMocks;
import com.otilm.core.util.mocks.ConnectorMockFactory;
import com.otilm.core.util.mocks.CryptographyProviderConnectorMock;
import com.otilm.core.util.seeders.CertificateRequestPolicySeeder;
import com.otilm.core.util.seeders.CryptographicKeySeeder;
import jakarta.persistence.EntityManager;
import jakarta.persistence.EntityManagerFactory;
import jakarta.persistence.PersistenceContext;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.time.OffsetDateTime;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.cmp.CertRepMessage;
import org.bouncycastle.asn1.cmp.CertResponse;
import org.bouncycastle.asn1.cmp.ErrorMsgContent;
import org.bouncycastle.asn1.cmp.PKIBody;
import org.bouncycastle.asn1.cmp.PKIFailureInfo;
import org.bouncycastle.asn1.cmp.PKIMessage;
import org.bouncycastle.asn1.cmp.PKIStatus;
import org.bouncycastle.asn1.cmp.PKIStatusInfo;
import org.bouncycastle.asn1.cmp.PollReqContent;
import org.bouncycastle.cert.cmp.GeneralPKIMessage;
import org.bouncycastle.cert.cmp.ProtectedPKIMessage;
import org.bouncycastle.cert.crmf.PKMACBuilder;
import org.bouncycastle.cert.crmf.jcajce.JcePKMACValuesCalculator;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Import;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.orm.jpa.EntityManagerHolder;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionStatus;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import static com.otilm.core.util.KeyMetaFixtures.keyIdMeta;
import static com.otilm.core.util.builders.CertificateBuilder.aCertificate;
import static com.otilm.core.util.builders.CertificateRequestEntityBuilder.aCertificateRequest;
import static com.otilm.core.util.builders.ConnectorBuilder.aConnector;
import static com.otilm.core.util.seeders.CryptographicKeySeeder.KeyItemSpec.signingPrivateKey;
import static com.otilm.core.util.seeders.CryptographicKeySeeder.KeyItemSpec.verifyingPublicKey;
import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.BDDMockito.given;

/**
 * End-to-end CMP registration-mode enrolment through {@link CmpExternalService#handlePost}: a real MAC-protected
 * PKIMessage whose senderKID references a pre-registration and whose MAC key is the registration challenge. Drives the
 * full path (header/body/protection validation, where the registration gate lives, then the ir/cr and kur handlers)
 * rather than a handler in isolation.
 */
// Deliberately NOT @Transactional: the completion runs issueExistingCertificate with NOT_SUPPORTED, which
// would suspend a spanning test transaction still holding the protection-layer gate's row lock and
// self-deadlock on the completion's re-gate. Seeds commit directly; BaseSpringBootTest truncates per test.
@Import(PollMocks.class)
class CmpRegistrationEnrolmentITest extends BaseSpringBootTest {

    private static final String PROFILE_NAME = "cmpRegistrationProfile";
    private static final String SUBJECT_DN = "CN=device-1";
    private static final String CHALLENGE = "cmp-registration-challenge";

    @Autowired
    private CmpExternalService cmpService;
    @Autowired
    private CmpProfileRepository cmpProfileRepository;
    @Autowired
    private RaProfileRepository raProfileRepository;
    @Autowired
    private CertificateRepository certificateRepository;
    @Autowired
    private CertificateRequestRepository certificateRequestRepository;
    @Autowired
    private CertificateContentRepository certificateContentRepository;
    @Autowired
    private ConnectorRepository connectorRepository;
    @Autowired
    private AuthorityInstanceReferenceRepository authorityInstanceReferenceRepository;
    @Autowired
    private FunctionGroupRepository functionGroupRepository;
    @Autowired
    private Connector2FunctionGroupRepository connector2FunctionGroupRepository;
    @Autowired
    private CertificateRegistrationAuthorizationRepository authorizationRepository;
    @Autowired
    private CertificateRelationRepository certificateRelationRepository;
    @Autowired
    private CmpTransactionRepository cmpTransactionRepository;
    @Autowired
    private CertificateEventHistoryRepository eventHistoryRepository;
    @Autowired
    private RegistrationChallengeStore registrationChallengeStore;
    @Autowired
    private PollFeature pollFeature;
    @Autowired
    private CertificateInternalService certificateService;
    @Autowired
    private PlatformTransactionManager transactionManager;
    @Autowired
    private TokenInstanceReferenceRepository tokenInstanceReferenceRepository;
    @Autowired
    private CryptographicKeySeeder cryptographicKeySeeder;
    @Autowired
    private CryptographicKeyItemRepository cryptographicKeyItemRepository;
    @Autowired
    private ConnectorMockFactory connectorMockFactory;
    @PersistenceContext
    private EntityManager entityManager;
    @Autowired
    private EntityManagerFactory entityManagerFactory;

    private WireMockServer mockServer;
    private CryptographyProviderConnectorMock cryptographyProvider;
    @Autowired
    private CertificateRequestPolicySeeder requestPolicies;

    private RaProfile raProfile;
    private CmpProfile cmpProfile;

    @BeforeEach
    void setUp() {
        mockServer = CmpTestUtil.createIssuingPlatform();

        Connector connector = new Connector();
        connector.setName("cmpRegistrationConnector");
        connector.setUrl(LoopbackWireMock.url(mockServer));
        connector.setVersion(ConnectorVersion.V1);
        connector.setStatus(ConnectorStatus.CONNECTED);
        connector = connectorRepository.save(connector);

        FunctionGroup functionGroup = new FunctionGroup();
        functionGroup.setCode(FunctionGroupCode.AUTHORITY_PROVIDER);
        functionGroup.setName(FunctionGroupCode.AUTHORITY_PROVIDER.getCode());
        functionGroupRepository.save(functionGroup);

        Connector2FunctionGroup c2fg = new Connector2FunctionGroup();
        c2fg.setConnector(connector);
        c2fg.setConnectorUuid(connector.getUuid());
        c2fg.setFunctionGroup(functionGroup);
        c2fg.setFunctionGroupUuid(functionGroup.getUuid());
        c2fg.setKinds(MetaDefinitions.serializeArrayString(List.of("ApiKey")));
        connector2FunctionGroupRepository.save(c2fg);
        connector.getFunctionGroups().add(c2fg);
        connector.setVersion(ConnectorVersion.V2);
        connectorRepository.save(connector);

        AuthorityInstanceReference authorityInstance = new AuthorityInstanceReference();
        authorityInstance.setUuid(UUID.randomUUID());
        authorityInstance.setName("cmpRegistrationAuthority");
        authorityInstance.setConnector(connector);
        authorityInstance.setConnectorUuid(connector.getUuid());
        authorityInstance.setKind("sample");
        authorityInstance.setAuthorityInstanceUuid("1l");
        authorityInstance = authorityInstanceReferenceRepository.save(authorityInstance);

        raProfile = raProfileRepository.saveAndFlush(CmpEntityUtil.createRaProfile(authorityInstance));

        cmpProfile = new CmpProfile();
        cmpProfile.setName(PROFILE_NAME);
        cmpProfile.setEnabled(true);
        cmpProfile.setVariant(CmpProfileVariant.V2);
        cmpProfile.setRequestProtectionMethod(ProtectionMethod.SHARED_SECRET);
        cmpProfile.setResponseProtectionMethod(ProtectionMethod.SHARED_SECRET);
        cmpProfile.setChallengeSource(ProtocolChallengeSource.CERTIFICATE_REGISTRATION);
        cmpProfile.setRaProfile(raProfile);
        cmpProfile = cmpProfileRepository.saveAndFlush(cmpProfile);
    }

    @AfterEach
    void tearDown() {
        mockServer.stop();
        if (cryptographyProvider != null) {
            cryptographyProvider.stop();
        }
        // Committed rows are cleaned by BaseSpringBootTest's per-test truncation; a manual certificate
        // deleteAll here would violate the cmp_transaction -> certificate foreign key.
    }

    private Certificate seedRegistration(String subjectDn, Map<String, List<String>> sans, CertificateState state) {
        X509CertificateEntity certificate = aCertificate().withUuid(UUID.randomUUID()).withSubjectDn(subjectDn).build();
        if (sans != null) {
            certificate.setSubjectAlternativeNames(CertificateUtil.serializeSans(sans));
        }
        certificate.setState(state);
        certificate.setRaProfile(raProfile);
        certificate.setRaProfileUuid(raProfile.getUuid());
        certificate = certificateRepository.saveAndFlush(certificate);

        CertificateRegistrationAuthorization authorization = new CertificateRegistrationAuthorization();
        authorization.setCertificateUuid(certificate.getUuid());
        authorization.setState(RegistrationState.ACTIVE);
        authorization.setFailedAttempts(0);
        authorization.setExpiresAt(OffsetDateTime.now().plusDays(7));
        registrationChallengeStore.store(authorization, CHALLENGE);
        authorizationRepository.saveAndFlush(authorization);
        return certificate;
    }

    private PKIMessage irMessage(String subjectDn, List<String> dnsSans, String challenge, UUID senderKid)
            throws Exception {
        KeyPair keyPair = CmpTestUtil.generateKeyPairEC();
        PKIBody body = CmpTestUtil
                .createRegistrationCrmfBody(keyPair, 0L, PKIBody.TYPE_INIT_REQ, subjectDn, dnsSans, null);
        return CmpTestUtil
                .createMacBasedMessageWithSenderKid("0102030405060708", challenge, body,
                        senderKid.toString().getBytes(StandardCharsets.UTF_8))
                .toASN1Structure();
    }

    /** Distinct from the enrolment tid so a follow-up test's transaction cannot collide with an ir's. */
    private static final String FOLLOWUP_TID = "1112131415161718";

    private CmpTransaction storeTransaction(Certificate certificate, Integer originalRequestBodyType) {
        CmpTransaction transaction = CmpEntityUtil
                .createTransaction(FOLLOWUP_TID, certificate, cmpProfile, CmpTransactionState.CERT_ISSUED);
        transaction.setOriginalRequestBodyType(originalRequestBodyType);
        return cmpTransactionRepository.saveAndFlush(transaction);
    }

    private PKIMessage pollMessage(UUID senderKid) throws Exception {
        PKIBody body = new PKIBody(PKIBody.TYPE_POLL_REQ, new PollReqContent(new ASN1Integer(0L)));
        return CmpTestUtil
                .createMacBasedMessageWithSenderKid(FOLLOWUP_TID, CHALLENGE, body,
                        senderKid.toString().getBytes(StandardCharsets.UTF_8))
                .toASN1Structure();
    }

    private PKIMessage certConfMessage(UUID senderKid) throws Exception {
        KeyPair keyPair = CmpTestUtil.generateKeyPairEC();
        PKIBody body = CmpTestUtil
                .createCertConfBody(
                        CmpTestUtil.makeV3Certificate(BigInteger.ONE, keyPair, "CN=confirmed", keyPair, "CN=confirmed"),
                        BigInteger.ZERO);
        return CmpTestUtil
                .createMacBasedMessageWithSenderKid(FOLLOWUP_TID, CHALLENGE, body,
                        senderKid.toString().getBytes(StandardCharsets.UTF_8))
                .toASN1Structure();
    }

    private void recordSuccessorRelation(Certificate successor, Certificate predecessor) {
        CertificateRelation relation = new CertificateRelation();
        relation.setSuccessorCertificate(successor);
        relation.setPredecessorCertificate(predecessor);
        relation.setRelationType(CertificateRelationType.REKEY);
        certificateRelationRepository.saveAndFlush(relation);
    }

    @Test
    void pollOfAnotherRegistrationsTransactionIsRejectedGenerically() throws Exception {
        Certificate victim = seedRegistration(SUBJECT_DN, null, CertificateState.REGISTERED);
        Certificate attacker = seedRegistration("CN=device-2", null, CertificateState.REGISTERED);
        CmpTransaction transaction = storeTransaction(victim, PKIBody.TYPE_INIT_REQ);

        ResponseEntity<byte[]> response = post(pollMessage(attacker.getUuid()));

        assertEquals(PKIFailureInfo.badMessageCheck, failInfo(response.getBody()));
        assertEquals(CmpRegistrationResolver.REGISTRATION_REJECTION, failText(response.getBody()));
        assertEquals(CmpTransactionState.CERT_ISSUED,
                cmpTransactionRepository.findByTransactionId(transaction.getTransactionId()).getFirst().getState(),
                "a cross-registration poll must not fail the transaction it was never bound to");
    }

    @Test
    void pollOfTheAuthenticatedRegistrationsOwnTransactionAnswersWithPollRep() throws Exception {
        Certificate registration = seedRegistration(SUBJECT_DN, null, CertificateState.REGISTERED);
        storeTransaction(registration, PKIBody.TYPE_INIT_REQ);

        ResponseEntity<byte[]> response = post(pollMessage(registration.getUuid()));

        assertEquals(PKIBody.TYPE_POLL_REP, PKIMessage.getInstance(response.getBody()).getBody().getType());
    }

    @Test
    void certConfOfAnotherRegistrationsTransactionIsRejectedAndNotConfirmed() throws Exception {
        Certificate victim = seedRegistration(SUBJECT_DN, null, CertificateState.REGISTERED);
        Certificate attacker = seedRegistration("CN=device-2", null, CertificateState.REGISTERED);
        CmpTransaction transaction = storeTransaction(victim, PKIBody.TYPE_INIT_REQ);

        ResponseEntity<byte[]> response = post(certConfMessage(attacker.getUuid()));

        assertEquals(PKIFailureInfo.badMessageCheck, failInfo(response.getBody()));
        assertEquals(CmpRegistrationResolver.REGISTRATION_REJECTION, failText(response.getBody()));
        assertEquals(CmpTransactionState.CERT_ISSUED,
                cmpTransactionRepository.findByTransactionId(transaction.getTransactionId()).getFirst().getState(),
                "a cross-registration certConf must not confirm the transaction");
    }

    @Test
    void pollOfTheRegistrationsRekeySuccessorTransactionIsAccepted() throws Exception {
        Certificate registration = seedRegistration(SUBJECT_DN, null, CertificateState.REGISTERED);
        Certificate successor = certificateRepository.findByUuid(seedIssuedCertificate().getUuid()).orElseThrow();
        recordSuccessorRelation(successor, registration);
        storeTransaction(successor, PKIBody.TYPE_KEY_UPDATE_REQ);

        ResponseEntity<byte[]> response = post(pollMessage(registration.getUuid()));

        assertEquals(PKIBody.TYPE_KEY_UPDATE_REP, PKIMessage.getInstance(response.getBody()).getBody().getType(),
                "a kur follow-up authenticates with the original registration but its transaction holds the successor");
    }

    private String failText(byte[] responseBytes) {
        PKIMessage response = PKIMessage.getInstance(responseBytes);
        return ((org.bouncycastle.asn1.cmp.ErrorMsgContent) response.getBody().getContent())
                .getPKIStatusInfo()
                .getStatusString()
                .getStringAtUTF8(0)
                .getString();
    }

    private int failInfo(byte[] responseBytes) {
        PKIMessage response = PKIMessage.getInstance(responseBytes);
        return ((ErrorMsgContent) response.getBody().getContent()).getPKIStatusInfo().getFailInfo().intValue();
    }

    /**
     * The issued certificate the poll returns once issuance finishes. Persists a backing row so the dispatcher's
     * by-UUID chain lookup resolves, but returns a detached twin carrying a plain (non-proxy) CertificateContent, so
     * response-building can read the content without the seeding session (the test is not transactional).
     */
    private Certificate seedIssuedCertificate() throws Exception {
        KeyPair keyPair = CmpTestUtil.generateKeyPairEC();
        var holder = CmpTestUtil
                .makeV3Certificate(BigInteger.valueOf(System.nanoTime()), keyPair, "CN=issued", keyPair, "CN=issued");
        String content = Base64.getEncoder().encodeToString(holder.getEncoded());
        CertificateContent certificateContent = certificateContentRepository
                .saveAndFlush(
                        CmpEntityUtil.createCertContent(CertificateUtil.getThumbprint(content.getBytes()), content));
        Certificate persisted = CmpEntityUtil
                .createCertificate(holder.getSerialNumber(), CertificateState.ISSUED, certificateContent);
        persisted.setRaProfile(raProfile);
        persisted.setRaProfileUuid(raProfile.getUuid());
        persisted = certificateRepository.saveAndFlush(persisted);

        CertificateContent plainContent = new CertificateContent();
        plainContent.setContent(content);
        plainContent.setFingerprint(certificateContent.getFingerprint());
        return aCertificate()
                .withUuid(persisted.getUuid())
                .withSerialNumber(persisted.getSerialNumber())
                .withState(CertificateState.ISSUED)
                .withCertificateContent(plainContent)
                .build();
    }

    @Test
    void rejectsTheTemplate_whenTheRegistrationRequestFailsCompliance() throws Exception {
        // given
        Certificate registration = seedRegistration(SUBJECT_DN, null, CertificateState.REGISTERED);
        requestPolicies.requireRsaRequests(raProfile);
        PKIMessage ecRequest = irMessage(SUBJECT_DN, null, CHALLENGE, registration.getUuid());

        // when
        ResponseEntity<byte[]> response = post(ecRequest);

        // then
        assertThat(failInfo(response.getBody())).isEqualTo(PKIFailureInfo.badCertTemplate);
        assertThat(failText(response.getBody())).contains("Certificate request is not compliant");
        assertThat(certificateRepository.findByUuid(registration.getUuid()).orElseThrow().getCertificateRequestUuid())
                .isNull();
    }

    @Test
    void matchingEnrolmentCompletesTheRegistration() throws Exception {
        Certificate registration = seedRegistration(SUBJECT_DN, Map.of("dNSName", List.of("device-1.example")),
                CertificateState.REGISTERED);
        given(pollFeature.pollCertificate(any(), any(), any(), any()))
                .willReturn(new PollResult.Reached(seedIssuedCertificate()));

        ResponseEntity<byte[]> response = post(
                irMessage(SUBJECT_DN, List.of("device-1.example"), CHALLENGE, registration.getUuid()));

        assertNotNull(response.getBody());
        // A read transaction so the lazy protocolAssociation can load (the test is not transactional).
        new TransactionTemplate(transactionManager).executeWithoutResult(status -> {
            Certificate completed = certificateRepository.findByUuid(registration.getUuid()).orElseThrow();
            assertNotNull(completed.getCertificateRequestUuid(), "the CRMF is attached to the registration");
            assertNotNull(completed.getProtocolAssociation(), "the completion is attributed to CMP");
            assertEquals(CertificateProtocol.CMP, completed.getProtocolAssociation().getProtocol());
        });
    }

    @Test
    void rejectsTheEnrolment_whenALaterAttemptAttachedItsRequestBeforeTheIssue() throws Exception {
        // given — while this enrolment waits, another attempt attaches its request and its certificate is issued
        Certificate registration = seedRegistration(SUBJECT_DN, Map.of("dNSName", List.of("device-1.example")),
                CertificateState.REGISTERED);
        CertificateRequestEntity laterRequest = certificateRequestRepository
                .saveAndFlush(aCertificateRequest().withContent("bGF0ZXIgcmVxdWVzdA==").build());
        given(pollFeature.pollCertificate(any(), any(), any(), any())).willAnswer(invocation -> {
            attachRequest(registration.getUuid(), laterRequest.getUuid());
            return new PollResult.Reached(seedIssuedCertificate());
        });

        // when
        ResponseEntity<byte[]> response = post(
                irMessage(SUBJECT_DN, List.of("device-1.example"), CHALLENGE, registration.getUuid()));

        // then
        PKIMessage ip = PKIMessage.getInstance(response.getBody());
        CertResponse certResponse = ((CertRepMessage) ip.getBody().getContent()).getResponse()[0];
        assertThat(certResponse.getStatus().getStatus().intValue()).isEqualTo(PKIStatus.REJECTION);
        assertThat(certResponse.getStatus().getStatusString().getStringAtUTF8(0).getString())
                .contains("no longer pending");
        assertThat(certResponse.getCertifiedKeyPair()).isNull();
    }

    @Test
    void answersWaiting_whenARealPollFindsTheEnrolmentNotYetIssued() throws Exception {
        // given — a real poll that nothing issues within its budget
        Certificate registration = seedRegistration(SUBJECT_DN, Map.of("dNSName", List.of("device-1.example")),
                CertificateState.REGISTERED);
        PollFeature realPoll = new PollFeature();
        realPoll.setCertificateService(certificateService);
        realPoll.setCertificateRepository(certificateRepository);
        realPoll.setTransactionManager(transactionManager);
        realPoll.setEntityManager(entityManager);
        realPoll.setPollFeatureTimeout(1);
        given(pollFeature.pollCertificate(any(), any(), any(), any()))
                .willAnswer(invocation -> realPoll
                        .pollCertificate(invocation.getArgument(0), invocation.getArgument(1),
                                invocation.getArgument(2), invocation.getArgument(3)));

        // when
        ResponseEntity<byte[]> response = post(
                irMessage(SUBJECT_DN, List.of("device-1.example"), CHALLENGE, registration.getUuid()));

        // then
        PKIMessage ip = PKIMessage.getInstance(response.getBody());
        assertThat(ip.getBody().getType()).isEqualTo(PKIBody.TYPE_INIT_REP);
        PKIStatusInfo certStatus = ((CertRepMessage) ip.getBody().getContent()).getResponse()[0].getStatus();
        assertThat(certStatus.getStatus().intValue())
                .as("accepted as pending, not rejected")
                .isEqualTo(PKIStatus.WAITING);
        new TransactionTemplate(transactionManager).executeWithoutResult(status -> {
            Certificate completed = certificateRepository.findByUuid(registration.getUuid()).orElseThrow();
            assertThat(completed.getProtocolAssociation()).as("the completion is attributed to CMP").isNotNull();
        });
    }

    @Test
    void answersTheGenericCmpError_whenTheHandlerFailsUnexpectedly() throws Exception {
        // given — an unexpected runtime failure from the handler
        Certificate registration = seedRegistration(SUBJECT_DN, null, CertificateState.REGISTERED);
        given(pollFeature.pollCertificate(any(), any(), any(), any()))
                .willThrow(new IllegalStateException("poll broke"));

        // when
        ResponseEntity<byte[]> response = post(irMessage(SUBJECT_DN, null, CHALLENGE, registration.getUuid()));

        // then
        assertThat(failInfo(response.getBody())).isEqualTo(PKIFailureInfo.systemFailure);
        assertThat(failText(response.getBody())).isEqualTo("CMP request handling failed");
    }

    @Test
    void anUnexpectedHandlerFailureAfterTheChallengeMatchedIsAnsweredProtected() throws Exception {
        Certificate registration = seedRegistration(SUBJECT_DN, null, CertificateState.REGISTERED);
        given(pollFeature.pollCertificate(any(), any(), any(), any()))
                .willThrow(new IllegalStateException("poll broke"));

        ResponseEntity<byte[]> response = post(irMessage(SUBJECT_DN, null, CHALLENGE, registration.getUuid()));

        ProtectedPKIMessage error = new ProtectedPKIMessage(
                new GeneralPKIMessage(PKIMessage.getInstance(response.getBody())));
        assertTrue(error.verify(new PKMACBuilder(new JcePKMACValuesCalculator()), CHALLENGE.toCharArray()),
                "the matched challenge keys the error's MAC");
    }

    @Test
    void answersARejection_whenACollaboratorRolledBackBeforeTheDomainFailure() throws Exception {
        // given — a collaborator under rollbackFor = Exception rolls its transaction back on the request's
        // EntityManager, which Spring then clears, and the handler turns the failure into a domain rejection
        Certificate registration = seedRegistration(SUBJECT_DN, null, CertificateState.REGISTERED);
        String collaboratorFailure = "collaborator failed";
        given(pollFeature.pollCertificate(any(), any(), any(), any())).willAnswer(invocation -> {
            new TransactionTemplate(transactionManager).executeWithoutResult(TransactionStatus::setRollbackOnly);
            throw new CmpProcessingException(invocation.getArgument(0), PKIFailureInfo.systemFailure,
                    collaboratorFailure);
        });

        // when
        ResponseEntity<byte[]> response = post(irMessage(SUBJECT_DN, null, CHALLENGE, registration.getUuid()));

        // then
        PKIMessage rejection = PKIMessage.getInstance(response.getBody());
        assertThat(rejection.getBody().getType()).isEqualTo(PKIBody.TYPE_INIT_REP);
        PKIStatusInfo status = ((CertRepMessage) rejection.getBody().getContent()).getResponse()[0].getStatus();
        assertThat(status.getStatus().intValue()).isEqualTo(PKIStatus.REJECTION);
        assertThat(status.getFailInfo().intValue()).isEqualTo(PKIFailureInfo.systemFailure);
        assertThat(status.getStatusString().getStringAtUTF8(0).getString()).contains(collaboratorFailure);
    }

    @Test
    void answersTheGenericCmpError_whenAStatementTheHandlerRunsFails() throws Exception {
        // given — a statement the database rejects fails the handler
        Certificate registration = seedRegistration(SUBJECT_DN, null, CertificateState.REGISTERED);
        given(pollFeature.pollCertificate(any(), any(), any(), any()))
                .willAnswer(invocation -> entityManager.createNativeQuery("select 1/0").getSingleResult());

        // when
        ResponseEntity<byte[]> response = post(irMessage(SUBJECT_DN, null, CHALLENGE, registration.getUuid()));

        // then
        assertThat(failInfo(response.getBody())).isEqualTo(PKIFailureInfo.systemFailure);
        assertThat(failText(response.getBody())).isEqualTo("CMP request handling failed");
    }

    @Test
    void macRevocationIsRejectedNotAuthenticatedByAnEmptySecret() throws Exception {
        // Registration mode stores no shared secret; a MAC-protected revocation must not authenticate against
        // an empty key. It is rejected at protection validation, never reaching the revocation handler.
        seedRegistration(SUBJECT_DN, null, CertificateState.REGISTERED);
        PKIBody revocation = CmpTestUtil.createRevocationBody(BigInteger.valueOf(0xC0FFEEL));
        PKIMessage message = CmpTestUtil
                .createMacBasedMessageWithSenderKid("0102030405060708", "anything", revocation,
                        UUID.randomUUID().toString().getBytes(StandardCharsets.UTF_8))
                .toASN1Structure();

        ResponseEntity<byte[]> response = post(message);

        assertEquals(PKIFailureInfo.badMessageCheck, failInfo(response.getBody()));
    }

    @Test
    void wrongMacIsRejectedGenericallyAndCounted() throws Exception {
        Certificate registration = seedRegistration(SUBJECT_DN, null, CertificateState.REGISTERED);

        ResponseEntity<byte[]> response = post(irMessage(SUBJECT_DN, null, "wrong-challenge", registration.getUuid()));

        assertEquals(PKIFailureInfo.badMessageCheck, failInfo(response.getBody()));
        assertEquals(CmpRegistrationResolver.REGISTRATION_REJECTION, failText(response.getBody()));
        CertificateRegistrationAuthorization authorization = authorizationRepository
                .findByCertificateUuid(registration.getUuid())
                .orElseThrow();
        assertEquals(1, authorization.getFailedAttempts(), "the failed attempt survives the rejection");
    }

    @Test
    void aPreMatchRegistrationRejectionIsReturnedUnprotected() throws Exception {
        Certificate registration = seedRegistration(SUBJECT_DN, null, CertificateState.REGISTERED);

        // Wrong MAC: rejected before any challenge matches, so registration mode has no key. Protecting the
        // error with the empty shared secret would yield a MAC anyone could reproduce, so it must be unprotected.
        ResponseEntity<byte[]> response = post(irMessage(SUBJECT_DN, null, "wrong-challenge", registration.getUuid()));

        PKIMessage error = PKIMessage.getInstance(response.getBody());
        assertNull(error.getProtection(), "a pre-match registration rejection must not carry an empty-key MAC");
        assertEquals(CmpRegistrationResolver.REGISTRATION_REJECTION, failText(response.getBody()));
    }

    @Test
    void unknownSenderKidIsIndistinguishableFromWrongMac() throws Exception {
        Certificate registration = seedRegistration(SUBJECT_DN, null, CertificateState.REGISTERED);

        byte[] wrongMac = post(irMessage(SUBJECT_DN, null, "wrong-challenge", registration.getUuid())).getBody();
        byte[] unknownKid = post(irMessage(SUBJECT_DN, null, CHALLENGE, UUID.randomUUID())).getBody();

        assertEquals(failText(wrongMac), failText(unknownKid),
                "a prober must not distinguish a wrong MAC from an unknown registration");
        assertEquals(failInfo(wrongMac), failInfo(unknownKid));
    }

    @Test
    void sanMismatchIsRejectedAndRecordedOnTheRegistration() throws Exception {
        Certificate registration = seedRegistration(SUBJECT_DN, Map.of("dNSName", List.of("registered.example")),
                CertificateState.REGISTERED);

        ResponseEntity<byte[]> response = post(
                irMessage(SUBJECT_DN, List.of("other.example"), CHALLENGE, registration.getUuid()));

        assertEquals(CmpRegistrationResolver.REGISTRATION_REJECTION, failText(response.getBody()));
        List<CertificateEventHistory> history = eventHistoryRepository
                .findByCertificateOrderByCreatedDesc(
                        certificateRepository.findByUuid(registration.getUuid()).orElseThrow());
        assertTrue(
                history
                        .stream()
                        .anyMatch(e -> e.getStatus() == CertificateEventStatus.FAILED
                                && e.getMessage().contains("subject alternative names")),
                "the SAN mismatch is recorded on the matched registration");
    }

    @Test
    void subjectMismatchIsRejectedAndRecordedOnTheRegistration() throws Exception {
        Certificate registration = seedRegistration(SUBJECT_DN, null, CertificateState.REGISTERED);

        ResponseEntity<byte[]> response = post(irMessage("CN=someone-else", null, CHALLENGE, registration.getUuid()));

        assertEquals(CmpRegistrationResolver.REGISTRATION_REJECTION, failText(response.getBody()));
        List<CertificateEventHistory> history = eventHistoryRepository
                .findByCertificateOrderByCreatedDesc(
                        certificateRepository.findByUuid(registration.getUuid()).orElseThrow());
        assertTrue(
                history
                        .stream()
                        .anyMatch(e -> e.getStatus() == CertificateEventStatus.FAILED
                                && e.getMessage().contains("subject does not match")),
                "the subject mismatch is recorded on the matched registration");
    }

    /**
     * Profile validation loads the signing key's items, and an item with provider metadata must not be written back:
     * the write would lock the row until the request commits, so every signed request would wait for the one before.
     */
    @Test
    void writesNoKeyItemRow_whenSigningTheResponseToAnEnrolment() throws Exception {
        // given
        signResponsesWithAPlatformKey();
        Certificate registration = seedRegistration(SUBJECT_DN, null, CertificateState.REGISTERED);
        given(pollFeature.pollCertificate(any(), any(), any(), any()))
                .willReturn(new PollResult.Reached(seedIssuedCertificate()));
        PKIMessage enrolment = irMessage(SUBJECT_DN, null, CHALLENGE, registration.getUuid());

        // when
        SqlCapture.Captured<ResponseEntity<byte[]>> answered = SqlCapture.during(() -> post(enrolment));

        // then
        assertThat(PKIMessage.getInstance(answered.result().getBody()).getBody().getType())
                .isEqualTo(PKIBody.TYPE_INIT_REP);
        assertThat(answered.statements()).noneMatch(sql -> sql.startsWith("update core.cryptographic_key_item"));
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    /** Posts as one HTTP request does: an EntityManager stays bound to the thread throughout, as open-in-view binds. */
    private ResponseEntity<byte[]> post(PKIMessage message) throws Exception {
        MockHttpServletRequest servletRequest = new MockHttpServletRequest("POST", "/v1/protocols/cmp/" + PROFILE_NAME);
        RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(servletRequest));
        EntityManager requestEntityManager = entityManagerFactory.createEntityManager();
        TransactionSynchronizationManager
                .bindResource(entityManagerFactory, new EntityManagerHolder(requestEntityManager));
        try {
            return cmpService.handlePost(PROFILE_NAME, message.getEncoded());
        } finally {
            TransactionSynchronizationManager.unbindResource(entityManagerFactory);
            requestEntityManager.close();
            RequestContextHolder.resetRequestAttributes();
        }
    }

    /**
     * Switches the profile to signed responses, by a certificate whose EC key a cryptography provider holds and signs
     * with for real, so the response passes the outgoing protection check. The key's public item carries the metadata a
     * v2 key provider stores; the private item keeps the v1 reference the connector mock signs with.
     */
    private void signResponsesWithAPlatformKey() throws Exception {
        cryptographyProvider = connectorMockFactory.startCryptographyProvider().stubRealSigning();
        Connector connector = connectorRepository
                .save(aConnector()
                        .withGeneratedUuid()
                        .withName("cmpSigningConnector")
                        .withUrl(cryptographyProvider.getUrl())
                        .withVersion(ConnectorVersion.V1)
                        .build());

        TokenInstanceReference token = new TokenInstanceReference();
        token.setStatus(TokenInstanceStatus.CONNECTED);
        token.setName("cmpSigningToken");
        token.setConnector(connector);
        token.setConnectorUuid(connector.getUuid());
        token.setKind("sample");
        token.setTokenInstanceUuid(UUID.randomUUID().toString());
        token = tokenInstanceReferenceRepository.save(token);

        KeyPair signingKeyPair = CmpTestUtil.generateKeyPairEC();
        CryptographicKey key = cryptographicKeySeeder
                .seedKey("cmpSigningKey", null, token, signingPrivateKey(KeyAlgorithm.ECDSA),
                        verifyingPublicKey(KeyAlgorithm.ECDSA));
        CryptographicKeyItem privateKey = findItem(key, KeyType.PRIVATE_KEY);
        CryptographicKeyItem publicKey = findItem(key, KeyType.PUBLIC_KEY);
        publicKey.setKeyMeta(keyIdMeta("cmp-signer-public-key-id"));
        cryptographicKeyItemRepository.save(publicKey);
        cryptographyProvider
                .registerSigningKey(privateKey.getKeyReferenceUuid(), signingKeyPair.getPrivate(),
                        SignatureAlgorithm.SHA256_WITH_ECDSA);

        var holder = CmpTestUtil
                .makeV3Certificate(BigInteger.valueOf(System.nanoTime()), signingKeyPair, "CN=cmp-signer",
                        signingKeyPair, "CN=cmp-signer");
        String content = Base64.getEncoder().encodeToString(holder.getEncoded());
        CertificateContent certificateContent = certificateContentRepository
                .saveAndFlush(
                        CmpEntityUtil.createCertContent(CertificateUtil.getThumbprint(holder.getEncoded()), content));
        Certificate signingCertificate = certificateRepository
                .saveAndFlush(aCertificate()
                        .withCertificateContent(certificateContent)
                        .withFingerprint(certificateContent.getFingerprint())
                        .withSerialNumber(holder.getSerialNumber().toString(16))
                        .withSubjectDn("CN=cmp-signer")
                        .withIssuerDn("CN=cmp-signer")
                        .withState(CertificateState.ISSUED)
                        .withValidationStatus(CertificateValidationStatus.VALID)
                        .withNotBefore(holder.getNotBefore())
                        .withNotAfter(holder.getNotAfter())
                        .withKey(key)
                        .withKeyUuid(key.getUuid())
                        .build());

        cmpProfile.setResponseProtectionMethod(ProtectionMethod.SIGNATURE);
        cmpProfile.setSigningCertificate(signingCertificate);
        cmpProfile = cmpProfileRepository.saveAndFlush(cmpProfile);
    }

    private void attachRequest(UUID certificateUuid, UUID requestUuid) {
        new TransactionTemplate(transactionManager).executeWithoutResult(status -> {
            Certificate certificate = certificateRepository.findByUuid(certificateUuid).orElseThrow();
            certificate.setCertificateRequestUuid(requestUuid);
            certificateRepository.save(certificate);
        });
    }

    private static CryptographicKeyItem findItem(CryptographicKey key, KeyType type) {
        return key.getItems().stream().filter(item -> item.getType() == type).findFirst().orElseThrow();
    }
}
