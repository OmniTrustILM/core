package com.otilm.core.integration.service.scep;

import com.github.tomakehurst.wiremock.WireMockServer;
import com.github.tomakehurst.wiremock.client.WireMock;
import com.otilm.api.exception.ScepException;
import com.otilm.api.model.client.connector.v2.ConnectorVersion;
import com.otilm.api.model.common.enums.cryptography.KeyAlgorithm;
import com.otilm.api.model.common.enums.cryptography.KeyFormat;
import com.otilm.api.model.common.enums.cryptography.KeyType;
import com.otilm.api.model.connector.cryptography.enums.TokenInstanceStatus;
import com.otilm.api.model.core.certificate.CertificateEvent;
import com.otilm.api.model.core.certificate.CertificateEventStatus;
import com.otilm.api.model.core.certificate.CertificateOperation;
import com.otilm.api.model.core.certificate.CertificateState;
import com.otilm.api.model.core.certificate.CertificateValidationStatus;
import com.otilm.api.model.core.connector.ConnectorStatus;
import com.otilm.api.model.core.cryptography.key.KeyUsage;
import com.otilm.api.model.core.enums.CertificateProtocol;
import com.otilm.api.model.core.protocol.ProtocolChallengeSource;
import com.otilm.api.model.core.scep.FailInfo;
import com.otilm.api.model.core.scep.MessageType;
import com.otilm.api.model.core.scep.PkiStatus;
import com.otilm.core.certificate.type.CertificateTypeHandlerRegistry;
import com.otilm.core.certificate.type.X509CertificateTypeHandler;
import com.otilm.core.dao.entity.AuthorityInstanceReference;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.entity.CertificateContent;
import com.otilm.core.dao.entity.CertificateEventHistory;
import com.otilm.core.dao.entity.CertificateProtocolAssociation;
import com.otilm.core.dao.entity.CertificateRegistrationAuthorization;
import com.otilm.core.dao.entity.Connector;
import com.otilm.core.dao.entity.CryptographicKey;
import com.otilm.core.dao.entity.RaProfile;
import com.otilm.core.dao.entity.RegistrationState;
import com.otilm.core.dao.entity.TokenInstanceReference;
import com.otilm.core.dao.entity.X509CertificateEntity;
import com.otilm.core.dao.entity.scep.ScepProfile;
import com.otilm.core.dao.entity.scep.ScepTransaction;
import com.otilm.core.dao.repository.AuthorityInstanceReferenceRepository;
import com.otilm.core.dao.repository.CertificateContentRepository;
import com.otilm.core.dao.repository.CertificateEventHistoryRepository;
import com.otilm.core.dao.repository.CertificateProtocolAssociationRepository;
import com.otilm.core.dao.repository.CertificateRegistrationAuthorizationRepository;
import com.otilm.core.dao.repository.CertificateRepository;
import com.otilm.core.dao.repository.CertificateRequestRepository;
import com.otilm.core.dao.repository.ConnectorRepository;
import com.otilm.core.dao.repository.RaProfileRepository;
import com.otilm.core.dao.repository.TokenInstanceReferenceRepository;
import com.otilm.core.dao.repository.scep.ScepProfileRepository;
import com.otilm.core.dao.repository.scep.ScepTransactionRepository;
import com.otilm.core.intune.scepvalidation.IntuneScepServiceClient;
import com.otilm.core.messaging.jms.producers.ActionProducer;
import com.otilm.core.model.auth.ResourceAction;
import com.otilm.core.service.CertificateEventHistoryInternalService;
import com.otilm.core.service.CertificateInternalService;
import com.otilm.core.service.registration.CertificateRegistrationDefaults;
import com.otilm.core.service.registration.RegistrationChallengeStore;
import com.otilm.core.service.scep.ScepExternalService;
import com.otilm.core.service.scep.ScepMessageTestData;
import com.otilm.core.service.scep.impl.ScepServiceImpl;
import com.otilm.core.service.scep.message.ScepConstants;
import com.otilm.core.service.v2.impl.ClientOperationServiceImpl;
import com.otilm.core.util.BaseSpringBootTest;
import com.otilm.core.util.CertificateRequestUtils;
import com.otilm.core.util.CertificateUtil;
import com.otilm.core.util.LoopbackWireMock;
import com.otilm.core.util.PkiFixtures;
import com.otilm.core.util.SecretEncodingVersion;
import com.otilm.core.util.SecretsUtil;
import com.otilm.core.util.builders.V3ConnectorStubs;
import com.otilm.core.util.mockbeans.ProducerMocks;
import com.otilm.core.util.seeders.ApprovalProfileSeeder;
import com.otilm.core.util.seeders.CryptographicKeySeeder;
import com.otilm.core.util.seeders.EstRouteSeeder;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Security;
import java.security.Signature;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import javax.crypto.Cipher;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.ASN1String;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.cms.ContentInfo;
import org.bouncycastle.asn1.cms.EnvelopedData;
import org.bouncycastle.asn1.cms.KeyTransRecipientInfo;
import org.bouncycastle.asn1.cms.RecipientInfo;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.cms.CMSEnvelopedData;
import org.bouncycastle.cms.CMSException;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.cms.KeyTransRecipientInformation;
import org.bouncycastle.cms.RecipientInformation;
import org.bouncycastle.cms.SignerInformation;
import org.bouncycastle.cms.jcajce.JceKeyTransEnvelopedRecipient;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.Mockito;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.filter.annotation.TypeExcludeFilters;
import org.springframework.context.annotation.Import;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import static com.otilm.core.util.RestrictedTypeHandlerFixtures.registryWithX509Lacking;
import static com.otilm.core.util.builders.CertificateBuilder.aCertificate;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.awaitility.Awaitility.await;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

/**
 * End-to-end SCEP enrolment against pre-registrations: a real signed CMS PKCSReq goes into a CERTIFICATE_REGISTRATION
 * profile and the assertions cover both what the client receives and what the platform recorded. The CA key is RSA, so
 * requests are enveloped via key transport and the connector decrypt is stubbed per message: the test extracts the
 * encrypted content-encryption key from the message it just built, decrypts it locally with the test-held CA private
 * key, and stubs the decrypt endpoint to return exactly that key. Response signing is stubbed as in
 * {@link ScepPkiOperationITest}; issuance stays unstubbed — completion is asynchronous and the client sees PENDING.
 */
@Import(ProducerMocks.class)
@TypeExcludeFilters(ProducerMocks.MockedProducersTypeExcludeFilter.class)
class ScepRegistrationEnrolmentITest extends BaseSpringBootTest {

    private static final String SCEP_PROFILE_NAME = "registrationEnrolmentProfile";
    private static final String CA_DN = "CN=Test SCEP Registration CA";
    private static final String CHALLENGE = "registration-challenge-1";
    private static final String DECRYPT_PATH = "/v1/cryptographyProvider/tokens/[^/]+/keys/[^/]+/decrypt";
    private static final String SUBJECT_DN = "CN=device-1";
    private static final String UNREGISTERED_SUBJECT_DN = "CN=unregistered-device";
    /** Pinned copy of the wire contract: changing the production message must consciously change this test. */
    private static final String REGISTRATION_REJECTION = "The request does not match an active certificate registration.";

    static {
        Security.addProvider(new BouncyCastleProvider());
    }

    @Autowired
    private ScepExternalService scepService;
    @Autowired
    private ScepProfileRepository scepProfileRepository;
    @Autowired
    private EstRouteSeeder estRouteSeeder;
    @Autowired
    private ApprovalProfileSeeder approvals;
    @Autowired
    private RaProfileRepository raProfileRepository;
    @Autowired
    private CertificateRepository certificateRepository;
    @Autowired
    private CertificateRequestRepository certificateRequestRepository;
    @Autowired
    private CertificateInternalService certificateService;
    @Autowired
    private CertificateContentRepository certificateContentRepository;
    @Autowired
    private ConnectorRepository connectorRepository;
    @Autowired
    private AuthorityInstanceReferenceRepository authorityInstanceReferenceRepository;
    @Autowired
    private TokenInstanceReferenceRepository tokenInstanceReferenceRepository;
    @Autowired
    private ScepTransactionRepository scepTransactionRepository;
    @Autowired
    private CertificateRegistrationAuthorizationRepository authorizationRepository;
    @Autowired
    private CertificateEventHistoryRepository eventHistoryRepository;
    @Autowired
    private CertificateEventHistoryInternalService certificateHistory;
    @Autowired
    private CertificateProtocolAssociationRepository certificateProtocolAssociationRepository;
    @Autowired
    private RegistrationChallengeStore registrationChallengeStore;
    @Autowired
    private CryptographicKeySeeder cryptographicKeySeeder;
    @Autowired
    private ActionProducer actionProducer;
    @Autowired
    private ClientOperationServiceImpl clientOperationServiceImpl;
    @Autowired
    private X509CertificateTypeHandler x509Handler;
    @Autowired
    private CertificateTypeHandlerRegistry typeHandlerRegistry;

    private WireMockServer mockServer;
    private RaProfile raProfile;
    private ScepProfile scepProfile;
    private KeyPair caKeyPair;

    @BeforeEach
    void setUp() throws Exception {
        mockServer = new WireMockServer(LoopbackWireMock.options());
        mockServer.start();
        WireMock.configureFor(LoopbackWireMock.HOST, mockServer.port());

        Connector connector = new Connector();
        connector.setName("scepRegistrationTestConnector");
        connector.setUrl(LoopbackWireMock.url(mockServer));
        connector.setVersion(ConnectorVersion.V1);
        connector.setStatus(ConnectorStatus.CONNECTED);
        connector = connectorRepository.save(connector);

        AuthorityInstanceReference authorityInstance = new AuthorityInstanceReference();
        authorityInstance.setName("scepRegistrationTestAuthority");
        authorityInstance.setConnector(connector);
        authorityInstance.setConnectorUuid(connector.getUuid());
        authorityInstance.setKind("sample");
        authorityInstance.setAuthorityInstanceUuid("1l");
        authorityInstance = authorityInstanceReferenceRepository.save(authorityInstance);

        raProfile = new RaProfile();
        raProfile.setName("scepRegistrationTestRaProfile");
        raProfile.setEnabled(true);
        raProfile.setAuthorityInstanceReference(authorityInstance);
        raProfile = raProfileRepository.save(raProfile);

        TokenInstanceReference tokenInstance = new TokenInstanceReference();
        tokenInstance.setStatus(TokenInstanceStatus.CONNECTED);
        tokenInstance.setName("scepRegistrationTestTokenInstance");
        tokenInstance.setConnector(connector);
        tokenInstance.setConnectorUuid(connector.getUuid());
        tokenInstance.setKind("sample");
        tokenInstance.setTokenInstanceUuid("33333333-3333-3333-3333-333333333333");
        tokenInstance = tokenInstanceReferenceRepository.save(tokenInstance);

        caKeyPair = KeyPairGenerator.getInstance("RSA").generateKeyPair();
        // An RSA SCEP CA key must carry the full usage sets (DECRYPT+SIGN / ENCRYPT+VERIFY) —
        // isCertificateScepCaCertAcceptable rejects the profile otherwise.
        CryptographicKey caKey = cryptographicKeySeeder
                .seedKey("scepRegistrationCaKey", null, tokenInstance,
                        new CryptographicKeySeeder.KeyItemSpec(KeyType.PRIVATE_KEY, KeyAlgorithm.RSA,
                                List.of(KeyUsage.DECRYPT, KeyUsage.SIGN), KeyFormat.PRKI, "placeholder"),
                        new CryptographicKeySeeder.KeyItemSpec(KeyType.PUBLIC_KEY, KeyAlgorithm.RSA,
                                List.of(KeyUsage.ENCRYPT, KeyUsage.VERIFY), KeyFormat.SPKI,
                                Base64.getEncoder().encodeToString(caKeyPair.getPublic().getEncoded())));

        Certificate caCertificate = storeCertificate(selfSignedRsaCertificate(caKeyPair), caKey, null);

        scepProfile = new ScepProfile();
        scepProfile.setName(SCEP_PROFILE_NAME);
        scepProfile.setDescription("registration enrolment end-to-end profile");
        scepProfile.setEnabled(true);
        scepProfile.setRequireManualApproval(false);
        scepProfile.setIncludeCaCertificate(true);
        scepProfile.setChallengeSource(ProtocolChallengeSource.CERTIFICATE_REGISTRATION);
        scepProfile.setCaCertificate(caCertificate);
        scepProfile.setRaProfile(raProfile);
        scepProfile = scepProfileRepository.save(scepProfile);

        stubTokenSigning();
        stubIssueAttributeValidation();
    }

    @AfterEach
    void tearDown() {
        mockServer.stop();
    }

    @Test
    void queuesRegistrationCompletion_whenTheEnrolmentMatches() throws Exception {
        // given
        Certificate placeholder = registeredPlaceholder(SUBJECT_DN, Map.of("dNSName", List.of("device-1.example")),
                CHALLENGE);
        byte[] request = enrolment(SUBJECT_DN, List.of("device-1.example"), CHALLENGE);

        // when
        ResponseEntity<Object> response = postPkiOperation(request);

        // then
        assertScepFormatted(response);
        assertThat(attribute(response, ScepConstants.id_pkiStatus))
                .isEqualTo(String.valueOf(PkiStatus.PENDING.getValue()));
        Certificate completed = certificateRepository.findWithAssociationsByUuid(placeholder.getUuid()).orElseThrow();
        assertThat(completed.getState()).isEqualTo(CertificateState.REGISTERED);
        assertThat(completed.getCertificateRequestUuid()).isNotNull();
        List<CertificateProtocolAssociation> certificateProtocolAssociation = certificateProtocolAssociationRepository
                .findAll();
        Optional<CertificateProtocolAssociation> association = certificateProtocolAssociation
                .stream()
                .filter(pa -> pa.getCertificateUuid().equals(completed.getUuid())
                        && pa.getProtocol() == CertificateProtocol.SCEP)
                .findFirst();
        assertThat(association).isPresent();
        assertThat(scepTransactionRepository
                .existsByTransactionIdAndScepProfileAndRenewalIsNull(ScepMessageTestData.TRANSACTION_ID, scepProfile))
                .isTrue();
        verify(actionProducer).produceMessage(Mockito.argThat(m -> m.getResourceAction() == ResourceAction.ISSUE));
    }

    @ParameterizedTest
    @CsvSource({"false, replacement-profile-password", "false,", "true, replacement-profile-password"})
    void deliversEcRegistration_whenTheProfileSwitchesToProtocolDefault(boolean historical, String replacementPassword)
            throws Exception {
        // given
        String transactionId = ScepMessageTestData.TRANSACTION_ID;
        String subject = ScepMessageTestData.SUBJECT_DN;
        Certificate placeholder = registeredPlaceholder(subject, null, CHALLENGE);
        var issuer = PkiFixtures.rootCa("SCEP registration issuer");
        KeyPair keys = KeyPairGenerator.getInstance("EC").generateKeyPair();
        X509Certificate signer = PkiFixtures
                .clientCertificateFor(issuer, keys, Instant.now().minus(1, ChronoUnit.DAYS),
                        Instant.now().plus(10, ChronoUnit.DAYS), subject);
        X509Certificate recipient = caCertificateX509();
        byte[] request = ScepMessageTestData
                .keyTransportEnvelopedMessageSignedBy(MessageType.PKCS_REQ, recipient,
                        ScepMessageTestData.renewalCsr(keys, CHALLENGE), signer, keys.getPrivate());

        ScepMessageTestData
                .assertCertRep((byte[]) postPkiOperation(request).getBody(), transactionId, PkiStatus.PENDING);
        ScepTransaction transaction = loadLegacyTransaction();
        if (historical) {
            transaction.setDeliveryChallengeSource(null);
            transaction.setLegacySignerKeyFingerprint(null);
            scepTransactionRepository.save(transaction);
        }

        scepProfile.setChallengeSource(ProtocolChallengeSource.PROTOCOL_DEFAULT);
        scepProfile.setChallengePassword(replacementPassword);
        scepProfile.setIncludeCaCertificate(false);
        scepProfile = scepProfileRepository.save(scepProfile);
        byte[] poll = ScepMessageTestData
                .keyTransportEnvelopedMessageSignedBy(MessageType.CERT_POLL, recipient,
                        ScepMessageTestData.certPollPayload(signer), signer, keys.getPrivate());
        ScepMessageTestData.assertCertRep((byte[]) postPkiOperation(poll).getBody(), transactionId, PkiStatus.PENDING);
        X509Certificate issued = completeRenewal(placeholder.getUuid(), issuer, keys);

        // when
        byte[] response = assertEcPollDelivers(poll, issued, CHALLENGE);
        ThrowingCallable openWithReplacementPassword = () -> ScepMessageTestData
                .passwordEnvelopedReplyCertificates(response, replacementPassword);

        // then
        assertEcPollDelivers(poll, issued, CHALLENGE);
        if (replacementPassword != null) {
            assertThatThrownBy(openWithReplacementPassword).isInstanceOf(CMSException.class);
        }
        if (!historical) {
            KeyPair otherKeys = KeyPairGenerator.getInstance("RSA").generateKeyPair();
            X509Certificate otherSigner = PkiFixtures
                    .clientCertificateFor(issuer, otherKeys, Instant.now().minus(1, ChronoUnit.DAYS),
                            Instant.now().plus(10, ChronoUnit.DAYS), subject);
            byte[] otherPoll = ScepMessageTestData
                    .keyTransportEnvelopedMessageSignedBy(MessageType.CERT_POLL, recipient,
                            ScepMessageTestData.certPollPayload(otherSigner), otherSigner, otherKeys.getPrivate());
            ScepMessageTestData
                    .assertCertRep((byte[]) postPkiOperation(otherPoll).getBody(), transactionId, PkiStatus.FAILURE);
        }
        ScepTransaction stored = loadLegacyTransaction();
        if (!historical) {
            assertThat(stored.getDeliveryChallengeSource()).isEqualTo(ProtocolChallengeSource.CERTIFICATE_REGISTRATION);
            assertThat(stored.getLegacySignerKeyFingerprint())
                    .isEqualTo(CertificateUtil.getThumbprint(keys.getPublic().getEncoded()));
        }
        assertThat(stored.getCertificateUuid()).isEqualTo(placeholder.getUuid());
        assertThat(stored.getDeliveryChallengeCiphertext()).isNull();
        verify(actionProducer)
                .produceMessage(Mockito
                        .argThat(action -> action.getResourceAction() == ResourceAction.ISSUE
                                && action.getResourceUuid().equals(placeholder.getUuid())));
    }

    @Test
    void refusesEcRegistrationPoll_whenTheSignatureDoesNotMatchTheBoundSigner() throws Exception {
        // given
        String transactionId = ScepMessageTestData.TRANSACTION_ID;
        String subject = ScepMessageTestData.SUBJECT_DN;
        Certificate placeholder = registeredPlaceholder(subject, null, CHALLENGE);
        var issuer = PkiFixtures.rootCa("SCEP registration issuer");
        KeyPair keys = KeyPairGenerator.getInstance("EC").generateKeyPair();
        X509Certificate signer = PkiFixtures
                .clientCertificateFor(issuer, keys, Instant.now().minus(1, ChronoUnit.DAYS),
                        Instant.now().plus(10, ChronoUnit.DAYS), subject);
        X509Certificate recipient = caCertificateX509();
        byte[] request = ScepMessageTestData
                .keyTransportEnvelopedMessageSignedBy(MessageType.PKCS_REQ, recipient,
                        ScepMessageTestData.renewalCsr(keys, CHALLENGE), signer, keys.getPrivate());
        ScepMessageTestData
                .assertCertRep((byte[]) postPkiOperation(request).getBody(), transactionId, PkiStatus.PENDING);
        ScepTransaction originalMapping = loadLegacyTransaction();
        scepProfile.setIncludeCaCertificate(false);
        scepProfile = scepProfileRepository.save(scepProfile);
        X509Certificate issued = completeRenewal(placeholder.getUuid(), issuer, keys);
        byte[] pollPayload = ScepMessageTestData.certPollPayload(signer);
        var unrelatedKey = KeyPairGenerator.getInstance("EC").generateKeyPair().getPrivate();
        byte[] forgedPoll = ScepMessageTestData
                .keyTransportEnvelopedMessageSignedBy(MessageType.CERT_POLL, recipient, pollPayload, signer,
                        unrelatedKey);
        byte[] originalPoll = ScepMessageTestData
                .keyTransportEnvelopedMessageSignedBy(MessageType.CERT_POLL, recipient, pollPayload, signer,
                        keys.getPrivate());

        // when
        ResponseEntity<Object> response = postPkiOperation(forgedPoll);

        // then
        assertScepFormatted(response);
        ScepMessageTestData.assertCertRep((byte[]) response.getBody(), transactionId, PkiStatus.FAILURE);
        assertThat(attribute(response, ScepConstants.id_failInfo))
                .isEqualTo(String.valueOf(FailInfo.BAD_MESSAGE_CHECK.getValue()));
        assertThat(attribute(response, ScepConstants.id_scep_failInfoText)).containsIgnoringCase("signature");
        ScepTransaction stored = loadLegacyTransaction();
        assertThat(stored.getUuid()).isEqualTo(originalMapping.getUuid());
        assertThat(stored.getCertificateUuid()).isEqualTo(placeholder.getUuid());
        assertThat(stored.getLegacySignerKeyFingerprint())
                .isEqualTo(CertificateUtil.getThumbprint(keys.getPublic().getEncoded()));
        assertThat(stored.getDeliveryChallengeSource()).isEqualTo(ProtocolChallengeSource.CERTIFICATE_REGISTRATION);
        assertThat(stored.getDeliveryChallengeCiphertext()).isNull();
        assertEcPollDelivers(originalPoll, issued, CHALLENGE);
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void deliversEcTransaction_whenTheProfileSwitchesToCertificateRegistration(boolean renewal) throws Exception {
        // given
        X509Certificate recipient = caCertificateX509();
        WireMockServer authority = LoopbackWireMock.start();
        try {
            configureRegistrationRenewalProfile(authority, false);
            scepProfile.setChallengeSource(ProtocolChallengeSource.PROTOCOL_DEFAULT);
            scepProfile.setChallengePassword(ScepMessageTestData.CHALLENGE_PASSWORD);
            scepProfile = scepProfileRepository.save(scepProfile);
            var issuer = PkiFixtures.rootCa("SCEP shared-password issuer");
            KeyPair keys = KeyPairGenerator.getInstance("EC").generateKeyPair();
            X509Certificate signer = renewal
                    ? issueRenewalSigner(issuer, keys)
                    : PkiFixtures
                            .clientCertificateFor(issuer, keys, Instant.now().minus(1, ChronoUnit.DAYS),
                                    Instant.now().plus(10, ChronoUnit.DAYS), ScepMessageTestData.SUBJECT_DN);
            MessageType requestType = renewal ? MessageType.RENEWAL_REQ : MessageType.PKCS_REQ;
            byte[] csr = ScepMessageTestData.renewalCsr(keys, renewal ? null : ScepMessageTestData.CHALLENGE_PASSWORD);
            byte[] request = ScepMessageTestData
                    .keyTransportEnvelopedMessageSignedBy(requestType, recipient, csr, signer, keys.getPrivate());
            ScepMessageTestData
                    .assertCertRep((byte[]) postPkiOperation(request).getBody(), ScepMessageTestData.TRANSACTION_ID,
                            PkiStatus.PENDING);
            ScepTransaction transaction = renewal
                    ? loadRenewalTransaction(CertificateUtil.getThumbprint(signer))
                    : loadLegacyTransaction();

            scepProfile.setChallengeSource(ProtocolChallengeSource.CERTIFICATE_REGISTRATION);
            scepProfile.setChallengePassword(null);
            scepProfile = scepProfileRepository.save(scepProfile);
            X509Certificate issued = completeRenewal(transaction.getCertificateUuid(), issuer, keys);
            byte[] poll = ScepMessageTestData
                    .keyTransportEnvelopedMessageSignedBy(MessageType.CERT_POLL, recipient,
                            ScepMessageTestData.certPollPayload(signer), signer, keys.getPrivate());

            // when
            assertEcPollDelivers(poll, issued, ScepMessageTestData.CHALLENGE_PASSWORD);

            // then
            assertThat(transaction.getDeliveryChallengeSource()).isEqualTo(ProtocolChallengeSource.PROTOCOL_DEFAULT);
            String ciphertext = transaction.getDeliveryChallengeCiphertext();
            assertThat(ciphertext).isNotBlank().doesNotContain(ScepMessageTestData.CHALLENGE_PASSWORD);
            assertThat(SecretsUtil.decodeAndDecryptSecretString(ciphertext, SecretEncodingVersion.V1))
                    .isEqualTo(ScepMessageTestData.CHALLENGE_PASSWORD);
            verify(actionProducer).produceMessage(Mockito.any());
        } finally {
            authority.stop();
        }
    }

    @Test
    void enrolmentSubjectDifferingOnlyInRdnOrderStillMatches() throws Exception {
        // The SQL prefilter compares the stored normalized subject, so a CSR presenting the same identity
        // with reordered RDNs must still reach the identity match and complete.
        registeredPlaceholder("O=Acme, CN=device-rdn", Map.of("dNSName", List.of("device-rdn.example")), CHALLENGE);

        ResponseEntity<Object> response = postPkiOperation(
                enrolment("CN=device-rdn, O=Acme", List.of("device-rdn.example"), CHALLENGE));

        assertScepFormatted(response);
        assertEquals(String.valueOf(PkiStatus.PENDING.getValue()), attribute(response, ScepConstants.id_pkiStatus));
    }

    @Test
    void preservesTheAttachedCsr_whenEnrollmentIsReplayedWithADifferentKey() throws Exception {
        // given
        // A fresh-key second completion must not overwrite the first CSR. The certificate row lock serializes
        // concurrent completions into this same second attach, so a sequential replay deterministically covers
        // the race, and a fresh transaction id stops the SCEP dedup from folding the replay into a poll.
        Certificate placeholder = registeredPlaceholder(SUBJECT_DN, Map.of("dNSName", List.of("device-1.example")),
                CHALLENGE);

        ResponseEntity<Object> first = postPkiOperation(enrolment(SUBJECT_DN, List.of("device-1.example"), CHALLENGE));
        assertThat(attribute(first, ScepConstants.id_pkiStatus))
                .isEqualTo(String.valueOf(PkiStatus.PENDING.getValue()));
        UUID boundRequest = certificateRepository
                .findByUuid(placeholder.getUuid())
                .orElseThrow()
                .getCertificateRequestUuid();
        assertThat(boundRequest).isNotNull();

        String replayTransactionId = "aa1ba25258bfc72fe6cf8aa70f75e21facd8fc3d";
        byte[] replay = ScepMessageTestData
                .keyTransportEnvelopedPkcsReq(caCertificateX509(), SUBJECT_DN, List.of("device-1.example"), CHALLENGE,
                        replayTransactionId);

        // when
        ResponseEntity<Object> second = postPkiOperation(replay);

        // then
        assertRegistrationRejection(second);
        assertThat(certificateRepository.findByUuid(placeholder.getUuid()))
                .get()
                .extracting(Certificate::getCertificateRequestUuid)
                .isEqualTo(boundRequest);
        assertThat(scepTransactionRepository.findAllByTransactionIdAndScepProfile(replayTransactionId, scepProfile))
                .isEmpty();
    }

    @Test
    void discardsTheStagedPollMapping_whenIssuanceCannotBeEnqueued() throws Exception {
        // given
        // The poll mapping is staged before the ISSUE is published. A failure before the enqueue (here a failed
        // publish, standing in for a row-lock timeout or infrastructure error) must not leave the mapping behind,
        // or a retry with the same key-derived transaction id would be short-circuited to a poll that never completes.
        registeredPlaceholder(SUBJECT_DN, Map.of("dNSName", List.of("device-1.example")), CHALLENGE);
        doThrow(new IllegalStateException("action broker unavailable"))
                .when(actionProducer)
                .produceMessage(Mockito.any());
        byte[] request = enrolment(SUBJECT_DN, List.of("device-1.example"), CHALLENGE);

        // when
        postPkiOperation(request);

        // then
        assertThat(scepTransactionRepository
                .findAllByTransactionIdAndScepProfile(ScepMessageTestData.TRANSACTION_ID, scepProfile)).isEmpty();
    }

    @Test
    void subjectlessRegistrationCompletesBySanOnly() throws Exception {
        // A SAN-only pre-registration carries no subject; a subjectless enrolment must still match it on SANs.
        Certificate placeholder = registeredPlaceholder(null, Map.of("dNSName", List.of("device-1.example")),
                CHALLENGE);

        ResponseEntity<Object> response = postPkiOperation(enrolment("", List.of("device-1.example"), CHALLENGE));

        assertScepFormatted(response);
        assertEquals(String.valueOf(PkiStatus.PENDING.getValue()), attribute(response, ScepConstants.id_pkiStatus));
        Certificate completed = certificateRepository.findByUuid(placeholder.getUuid()).orElseThrow();
        assertEquals(CertificateState.REGISTERED, completed.getState());
        assertNotNull(completed.getCertificateRequestUuid(), "the subjectless enrolment CSR is attached");
    }

    @Test
    void returnsTheProfileSpecificTransaction_whenTransactionIdsCollide() {
        // given
        // Transaction ids are client-chosen and can collide across profiles, so a poll's fetch must resolve only
        // the polling profile's transaction — never another profile's registration behind the same id (which in
        // registration mode would recover the wrong challenge for the response envelope).
        ScepProfile otherProfile = new ScepProfile();
        otherProfile.setName("otherRegistrationProfile");
        otherProfile.setEnabled(true);
        otherProfile.setRequireManualApproval(false);
        otherProfile.setIncludeCaCertificate(true);
        otherProfile.setChallengeSource(ProtocolChallengeSource.CERTIFICATE_REGISTRATION);
        otherProfile.setCaCertificate(scepProfile.getCaCertificate());
        otherProfile.setRaProfile(scepProfile.getRaProfile());
        otherProfile = scepProfileRepository.save(otherProfile);

        UUID certUnderThisProfile = savedCertificate();
        UUID certUnderOtherProfile = savedCertificate();
        String sharedTransactionId = "shared-across-profiles";
        storeTransaction(sharedTransactionId, certUnderThisProfile, scepProfile);
        storeTransaction(sharedTransactionId, certUnderOtherProfile, otherProfile);

        // when
        Optional<ScepTransaction> thisTransaction = scepTransactionRepository
                .findByTransactionIdAndScepProfileAndRenewalIsNull(sharedTransactionId, scepProfile);
        Optional<ScepTransaction> otherTransaction = scepTransactionRepository
                .findByTransactionIdAndScepProfileAndRenewalIsNull(sharedTransactionId, otherProfile);

        // then
        assertThat(thisTransaction)
                .get()
                .extracting(ScepTransaction::getCertificateUuid)
                .isEqualTo(certUnderThisProfile);
        assertThat(otherTransaction)
                .get()
                .extracting(ScepTransaction::getCertificateUuid)
                .isEqualTo(certUnderOtherProfile);
    }

    private UUID savedCertificate() {
        X509CertificateEntity certificate = aCertificate()
                .withState(CertificateState.REGISTERED)
                .withRaProfile(raProfile)
                .build();
        return certificateRepository.save(certificate).getUuid();
    }

    private void storeTransaction(String transactionId, UUID certificateUuid, ScepProfile profile) {
        ScepTransaction transaction = new ScepTransaction();
        transaction.setTransactionId(transactionId);
        transaction.setCertificateUuid(certificateUuid);
        transaction.setScepProfile(profile);
        scepTransactionRepository.save(transaction);
    }

    @Test
    void answersBadRequestAndLeavesTheRegistrationOpen_whenTheTypeCannotBeEnrolledThroughScep() throws Exception {
        // given
        Certificate placeholder = registeredPlaceholder(SUBJECT_DN, null, CHALLENGE);
        byte[] enrolment = enrolment(SUBJECT_DN, null, CHALLENGE);
        clientOperationServiceImpl
                .setTypeHandlerRegistry(registryWithX509Lacking(x509Handler, CertificateOperation.ENROLL_SCEP));

        // when
        ResponseEntity<Object> response;
        try {
            response = postPkiOperation(enrolment);
        } finally {
            clientOperationServiceImpl.setTypeHandlerRegistry(typeHandlerRegistry);
        }

        // then
        assertScepFormatted(response);
        assertThat(attribute(response, ScepConstants.id_pkiStatus))
                .isEqualTo(String.valueOf(PkiStatus.FAILURE.getValue()));
        assertThat(attribute(response, ScepConstants.id_failInfo))
                .isEqualTo(String.valueOf(FailInfo.BAD_REQUEST.getValue()));
        Certificate untouched = certificateRepository.findByUuid(placeholder.getUuid()).orElseThrow();
        assertThat(untouched.getState()).isEqualTo(CertificateState.REGISTERED);
        assertThat(untouched.getCertificateRequestUuid()).isNull();
        assertThat(scepTransactionRepository
                .findAllByTransactionIdAndScepProfile(ScepMessageTestData.TRANSACTION_ID, scepProfile)).isEmpty();
    }

    @Test
    void wrongChallengeIsRejectedGenericallyAndCounted() throws Exception {
        Certificate placeholder = registeredPlaceholder(SUBJECT_DN, null, CHALLENGE);

        ResponseEntity<Object> response = postPkiOperation(enrolment(SUBJECT_DN, null, "wrong-challenge"));

        assertRegistrationRejection(response);
        CertificateRegistrationAuthorization authorization = authorizationRepository
                .findByCertificateUuid(placeholder.getUuid())
                .orElseThrow();
        assertEquals(1, authorization.getFailedAttempts(), "the failed attempt survives the rejection");
        Certificate untouched = certificateRepository.findByUuid(placeholder.getUuid()).orElseThrow();
        assertEquals(CertificateState.REGISTERED, untouched.getState());
        assertNull(untouched.getCertificateRequestUuid(), "no CSR is attached on a rejected challenge");
    }

    @Test
    void lockoutBlocksEvenTheCorrectChallenge() throws Exception {
        Certificate placeholder = registeredPlaceholder(SUBJECT_DN, null, CHALLENGE);

        for (int attempt = 0; attempt < CertificateRegistrationDefaults.MAX_FAILED_ATTEMPTS; attempt++) {
            assertRegistrationRejection(postPkiOperation(enrolment(SUBJECT_DN, null, "wrong-challenge")));
        }
        CertificateRegistrationAuthorization authorization = authorizationRepository
                .findByCertificateUuid(placeholder.getUuid())
                .orElseThrow();
        assertEquals(RegistrationState.LOCKED, authorization.getState(), "lockout after the configured attempts");

        ResponseEntity<Object> lockedResponse = postPkiOperation(enrolment(SUBJECT_DN, null, CHALLENGE));

        // A LOCKED authorization drops out of the ACTIVE-scoped finder, so even the correct challenge is
        // indistinguishable from any other miss.
        assertRegistrationRejection(lockedResponse);
        assertNull(certificateRepository.findByUuid(placeholder.getUuid()).orElseThrow().getCertificateRequestUuid());
    }

    @Test
    void expiredIssuanceWindowRejectsAndExpiresTheAuthorization() throws Exception {
        Certificate placeholder = registeredPlaceholder(SUBJECT_DN, null, CHALLENGE);
        CertificateRegistrationAuthorization authorization = authorizationRepository
                .findByCertificateUuid(placeholder.getUuid())
                .orElseThrow();
        authorization.setExpiresAt(OffsetDateTime.now().minusMinutes(1));
        authorizationRepository.save(authorization);

        ResponseEntity<Object> response = postPkiOperation(enrolment(SUBJECT_DN, null, CHALLENGE));

        assertRegistrationRejection(response);
        assertEquals(RegistrationState.EXPIRED,
                authorizationRepository.findByCertificateUuid(placeholder.getUuid()).orElseThrow().getState());
    }

    @Test
    void unknownSubjectIsIndistinguishableFromWrongChallenge() throws Exception {
        registeredPlaceholder(SUBJECT_DN, null, CHALLENGE);

        ResponseEntity<Object> wrongChallenge = postPkiOperation(enrolment(SUBJECT_DN, null, "wrong-challenge"));
        ResponseEntity<Object> unknownSubject = postPkiOperation(enrolment("CN=unregistered-device", null, CHALLENGE));

        assertRegistrationRejection(wrongChallenge);
        assertRegistrationRejection(unknownSubject);
        assertEquals(attribute(wrongChallenge, ScepConstants.id_scep_failInfoText),
                attribute(unknownSubject, ScepConstants.id_scep_failInfoText),
                "a prober must not distinguish a wrong challenge from an unknown registration");
    }

    @Test
    void refusesRenewalReqLikeAnUnknownIdentity_whenItsIdentityIsRegistered() throws Exception {
        // given
        registeredPlaceholder(SUBJECT_DN, null, CHALLENGE);
        var registeredIdentityRenewal = ScepMessageTestData
                .keyTransportEnvelopedMessage(MessageType.RENEWAL_REQ, caCertificateX509(), SUBJECT_DN,
                        "wrong-challenge");
        var unknownIdentityRenewal = ScepMessageTestData
                .keyTransportEnvelopedMessage(MessageType.RENEWAL_REQ, caCertificateX509(), UNREGISTERED_SUBJECT_DN,
                        "wrong-challenge");

        // when
        ResponseEntity<Object> registeredIdentityAnswer = postPkiOperation(registeredIdentityRenewal);
        ResponseEntity<Object> unknownIdentityAnswer = postPkiOperation(unknownIdentityRenewal);

        // then
        assertRegistrationRejection(registeredIdentityAnswer);
        assertRegistrationRejection(unknownIdentityAnswer);
    }

    @Test
    void refusesForgedCsrLikeAnUnknownIdentity_whenItsIdentityIsRegistered() throws Exception {
        // given
        registeredPlaceholder(SUBJECT_DN, null, CHALLENGE);
        var registeredIdentityRequest = ScepMessageTestData
                .keyTransportEnvelopedMessageWithForgedCsr(MessageType.PKCS_REQ, caCertificateX509(), SUBJECT_DN,
                        "wrong-challenge");
        var unknownIdentityRequest = ScepMessageTestData
                .keyTransportEnvelopedMessageWithForgedCsr(MessageType.PKCS_REQ, caCertificateX509(),
                        UNREGISTERED_SUBJECT_DN, "wrong-challenge");
        var forgedCsrRefusal = new Refusal(String.valueOf(PkiStatus.FAILURE.getValue()),
                String.valueOf(FailInfo.BAD_REQUEST.getValue()),
                "Failed to verify PKCS#10 request POP, invalid signature");

        // when
        ResponseEntity<Object> registeredIdentityAnswer = postPkiOperation(registeredIdentityRequest);
        ResponseEntity<Object> unknownIdentityAnswer = postPkiOperation(unknownIdentityRequest);

        // then
        assertThat(readRefusal(registeredIdentityAnswer)).isEqualTo(forgedCsrRefusal);
        assertThat(readRefusal(unknownIdentityAnswer)).isEqualTo(forgedCsrRefusal);
    }

    @Test
    void requiresTheActiveRegistrationChallenge_whenTheRenewalSignerIsVerified() throws Exception {
        // given
        X509Certificate recipient = caCertificateX509();
        WireMockServer authority = LoopbackWireMock.start();
        try {
            V3ConnectorStubs.stubAttributesAndValidate(authority);
            raProfile = estRouteSeeder.seedRaProfileOnV3Authority(authority, "scep-registration-renew");
            scepProfile.setRaProfile(raProfile);
            scepProfile = scepProfileRepository.save(scepProfile);

            KeyPair keys = KeyPairGenerator.getInstance("RSA").generateKeyPair();
            var issuer = PkiFixtures.rootCa("SCEP registration renewal issuer");
            X509Certificate signer = issueRenewalSigner(issuer, keys);
            Certificate source = certificateRepository
                    .findByFingerprint(CertificateUtil.getThumbprint(signer))
                    .orElseThrow();
            storeActiveAuthorization(source, CHALLENGE);
            long before = certificateRepository.count();
            byte[] wrongChallengeRequest = ScepMessageTestData
                    .keyTransportEnvelopedRenewal(recipient, ScepMessageTestData.renewalCsr(keys, "wrong-challenge"),
                            signer, keys.getPrivate());

            // when
            ResponseEntity<Object> refused = postPkiOperation(wrongChallengeRequest);

            // then
            assertThat(readRefusal(refused))
                    .isEqualTo(new Refusal(String.valueOf(PkiStatus.FAILURE.getValue()),
                            String.valueOf(FailInfo.BAD_MESSAGE_CHECK.getValue()),
                            "Unable to submit certificate renewal"));
            assertThat(certificateRepository.count()).isEqualTo(before);
            assertThat(authorizationRepository.findByCertificateUuid(source.getUuid()))
                    .get()
                    .extracting(CertificateRegistrationAuthorization::getFailedAttempts)
                    .isEqualTo(1);
            verify(actionProducer, never()).produceMessage(Mockito.any());

            // given
            byte[] correctChallengeRequest = ScepMessageTestData
                    .keyTransportEnvelopedRenewal(recipient, ScepMessageTestData.renewalCsr(keys, CHALLENGE), signer,
                            keys.getPrivate());

            // when
            ResponseEntity<Object> accepted = postPkiOperation(correctChallengeRequest);

            // then
            assertScepFormatted(accepted);
            assertThat(attribute(accepted, ScepConstants.id_pkiStatus))
                    .isEqualTo(String.valueOf(PkiStatus.PENDING.getValue()));
            var tracked = scepTransactionRepository
                    .findByTransactionIdAndScepProfileAndRenewalSignerFingerprintAndRenewalIsTrue(
                            ScepMessageTestData.TRANSACTION_ID, scepProfile, CertificateUtil.getThumbprint(signer))
                    .orElseThrow();
            assertThat(authorizationRepository.findByCertificateUuid(tracked.getCertificateUuid()))
                    .get()
                    .extracting(CertificateRegistrationAuthorization::getState)
                    .isEqualTo(RegistrationState.ACTIVE);
            verify(actionProducer)
                    .produceMessage(Mockito
                            .argThat(action -> action.getResourceAction() == ResourceAction.RENEW
                                    && tracked.getCertificateUuid().equals(action.getResourceUuid())));
        } finally {
            authority.stop();
        }
    }

    @ParameterizedTest
    @EnumSource(value = ResourceAction.class, names = {"RENEW", "REKEY"})
    void retainsRegistrationChallengeProtection_whenTheProfileChangesToProtocolDefault(ResourceAction operation)
            throws Exception {
        // given
        X509Certificate recipient = caCertificateX509();
        WireMockServer authority = LoopbackWireMock.start();
        try {
            configureRegistrationRenewalProfile(authority, false);
            var issuer = PkiFixtures.rootCa("SCEP renewal issuer");
            KeyPair signerKeys = KeyPairGenerator.getInstance("RSA").generateKeyPair();
            X509Certificate signer = issueRenewalSigner(issuer, signerKeys);
            String fingerprint = CertificateUtil.getThumbprint(signer);
            Certificate predecessor = certificateRepository.findByFingerprint(fingerprint).orElseThrow();
            storeActiveAuthorization(predecessor, CHALLENGE);
            KeyPair requestKeys = operation == ResourceAction.RENEW
                    ? signerKeys
                    : KeyPairGenerator.getInstance("RSA").generateKeyPair();
            scepProfile.setChallengeSource(ProtocolChallengeSource.PROTOCOL_DEFAULT);
            scepProfile.setChallengePassword(null);
            scepProfile = scepProfileRepository.save(scepProfile);
            long certificateCount = certificateRepository.count();
            var challengeRefusal = new Refusal(String.valueOf(PkiStatus.FAILURE.getValue()),
                    String.valueOf(FailInfo.BAD_MESSAGE_CHECK.getValue()), "Unable to submit certificate renewal");
            byte[] wrongChallenge = ScepMessageTestData
                    .keyTransportEnvelopedRenewal(recipient,
                            ScepMessageTestData.renewalCsr(requestKeys, "wrong-challenge"), signer,
                            signerKeys.getPrivate());

            // when
            ResponseEntity<Object> wrongAnswer = postPkiOperation(wrongChallenge);

            // then
            assertThat(readRefusal(wrongAnswer)).isEqualTo(challengeRefusal);
            assertThat(authorizationRepository.findByCertificateUuid(predecessor.getUuid()))
                    .get()
                    .extracting(CertificateRegistrationAuthorization::getFailedAttempts)
                    .isEqualTo(1);

            // given
            byte[] missingChallenge = ScepMessageTestData
                    .keyTransportEnvelopedRenewal(recipient, ScepMessageTestData.renewalCsr(requestKeys, null), signer,
                            signerKeys.getPrivate());

            // when
            ResponseEntity<Object> missingAnswer = postPkiOperation(missingChallenge);

            // then
            assertThat(readRefusal(missingAnswer)).isEqualTo(challengeRefusal);
            assertThat(authorizationRepository.findByCertificateUuid(predecessor.getUuid()))
                    .get()
                    .extracting(CertificateRegistrationAuthorization::getFailedAttempts)
                    .isEqualTo(1);
            assertThat(certificateRepository.count()).isEqualTo(certificateCount);
            assertThat(scepTransactionRepository.count()).isZero();
            verify(actionProducer, never()).produceMessage(Mockito.any());

            // given
            byte[] correctChallenge = ScepMessageTestData
                    .keyTransportEnvelopedRenewal(recipient, ScepMessageTestData.renewalCsr(requestKeys, CHALLENGE),
                            signer, signerKeys.getPrivate());

            // when
            ResponseEntity<Object> accepted = postPkiOperation(correctChallenge);

            // then
            assertScepFormatted(accepted);
            assertThat(attribute(accepted, ScepConstants.id_pkiStatus))
                    .isEqualTo(String.valueOf(PkiStatus.PENDING.getValue()));
            assertThat(authorizationRepository.findByCertificateUuid(predecessor.getUuid()))
                    .get()
                    .extracting(CertificateRegistrationAuthorization::getFailedAttempts)
                    .isEqualTo(0);
            UUID successor = scepTransactionRepository
                    .findByTransactionIdAndScepProfileAndRenewalSignerFingerprintAndRenewalIsTrue(
                            ScepMessageTestData.TRANSACTION_ID, scepProfile, fingerprint)
                    .orElseThrow()
                    .getCertificateUuid();
            assertThat(authorizationRepository.findByCertificateUuid(successor))
                    .get()
                    .extracting(CertificateRegistrationAuthorization::getState)
                    .isEqualTo(RegistrationState.ACTIVE);
            verify(actionProducer)
                    .produceMessage(Mockito
                            .argThat(action -> action.getResourceAction() == operation
                                    && successor.equals(action.getResourceUuid())));

            // given
            X509Certificate issued = completeRenewal(successor, issuer, requestKeys);
            byte[] poll = new DERSequence(new X500Name[]{
                    X500Name.getInstance(signer.getIssuerX500Principal().getEncoded()),
                    new X500Name(ScepMessageTestData.SUBJECT_DN)}).getEncoded();
            byte[] signedPoll = ScepMessageTestData
                    .keyTransportEnvelopedMessageSignedBy(MessageType.CERT_POLL, recipient, poll, signer,
                            signerKeys.getPrivate());

            // when
            ResponseEntity<Object> success = postPkiOperation(signedPoll);

            // then
            assertScepFormatted(success);
            assertThat(attribute(success, ScepConstants.id_pkiStatus))
                    .isEqualTo(String.valueOf(PkiStatus.SUCCESS.getValue()));
            CMSSignedData signed = new CMSSignedData((byte[]) success.getBody());
            CMSEnvelopedData envelope = new CMSEnvelopedData((byte[]) signed.getSignedContent().getContent());
            RecipientInformation keyRecipient = envelope.getRecipientInfos().getRecipients().iterator().next();
            assertThat(keyRecipient).isInstanceOf(KeyTransRecipientInformation.class);
            ScepTransaction transaction = loadRenewalTransaction(fingerprint);
            assertThat(transaction.getDeliveryChallengeSource()).isNull();
            assertThat(transaction.getDeliveryChallengeCiphertext()).isNull();
            byte[] decrypted = keyRecipient
                    .getContent(new JceKeyTransEnvelopedRecipient(signerKeys.getPrivate())
                            .setProvider(BouncyCastleProvider.PROVIDER_NAME));
            assertThat(new CMSSignedData(decrypted).getCertificates().getMatches(null))
                    .containsExactly(new JcaX509CertificateHolder(issued));
        } finally {
            authority.stop();
        }
    }

    @Test
    void completesIntuneRenewal_whenTheIssuedSuccessorIsPolled() throws Exception {
        // given
        X509Certificate recipient = caCertificateX509();
        WireMockServer authority = LoopbackWireMock.start();
        try (var intune = Mockito.mockConstruction(IntuneScepServiceClient.class)) {
            V3ConnectorStubs.stubAttributesAndValidate(authority);
            raProfile = estRouteSeeder.seedRaProfileOnV3Authority(authority, "scep-intune-renew");
            scepProfile.setRaProfile(raProfile);
            scepProfile.setChallengeSource(ProtocolChallengeSource.PROTOCOL_DEFAULT);
            scepProfile.setIncludeCaCertificate(false);
            scepProfile.setIntuneEnabled(true);
            scepProfile.setIntuneTenant("fixture-tenant");
            scepProfile.setIntuneApplicationId("fixture-application");
            scepProfile.setIntuneApplicationKey("fixture-key");
            scepProfile = scepProfileRepository.save(scepProfile);

            KeyPair keys = KeyPairGenerator.getInstance("RSA").generateKeyPair();
            var issuer = PkiFixtures.rootCa("SCEP Intune renewal issuer");
            X509Certificate signer = issueRenewalSigner(issuer, keys);
            byte[] csr = ScepMessageTestData.renewalCsr(keys, null);
            byte[] renewal = ScepMessageTestData
                    .keyTransportEnvelopedRenewal(recipient, csr, signer, keys.getPrivate());

            // when
            ResponseEntity<Object> pending = postPkiOperation(renewal);

            // then
            assertScepFormatted(pending);
            assertThat(attribute(pending, ScepConstants.id_pkiStatus))
                    .isEqualTo(String.valueOf(PkiStatus.PENDING.getValue()));
            String transactionId = ScepMessageTestData.TRANSACTION_ID;
            var bound = scepTransactionRepository
                    .findByTransactionIdAndScepProfileAndRenewalSignerFingerprintAndRenewalIsTrue(transactionId,
                            scepProfile, CertificateUtil.getThumbprint(signer))
                    .orElseThrow();
            var initialIntune = intune.constructed().getFirst();
            var events = Mockito.inOrder(initialIntune, actionProducer);
            events
                    .verify(initialIntune)
                    .ValidateRequest(transactionId, CertificateRequestUtils.byteArrayCsrToString(csr));
            events
                    .verify(actionProducer)
                    .produceMessage(Mockito
                            .argThat(action -> action.getResourceAction() == ResourceAction.RENEW
                                    && bound.getCertificateUuid().equals(action.getResourceUuid())));

            // given
            Certificate successor = certificateRepository.findByUuid(bound.getCertificateUuid()).orElseThrow();
            String storedCsr = certificateRequestRepository
                    .findById(successor.getCertificateRequestUuid())
                    .orElseThrow()
                    .getContent();
            successor.setState(CertificateState.PENDING_ISSUE);
            certificateRepository.save(successor);
            Instant now = Instant.now();
            X509Certificate issued = PkiFixtures
                    .clientCertificateFor(issuer, keys, now.minus(1, ChronoUnit.DAYS), now.plus(30, ChronoUnit.DAYS),
                            ScepMessageTestData.SUBJECT_DN);
            certificateService
                    .issueRequestedCertificate(successor.getUuid(),
                            Base64.getEncoder().encodeToString(issued.getEncoded()), List.of());
            successor = certificateRepository.findByUuid(successor.getUuid()).orElseThrow();
            successor.setValidationStatus(CertificateValidationStatus.VALID);
            certificateRepository.save(successor);

            byte[] poll = new DERSequence(new X500Name[]{
                    X500Name.getInstance(issued.getIssuerX500Principal().getEncoded()),
                    new X500Name(ScepMessageTestData.SUBJECT_DN)}).getEncoded();
            byte[] signedPoll = ScepMessageTestData
                    .keyTransportEnvelopedMessageSignedBy(MessageType.CERT_POLL, recipient, poll, signer,
                            keys.getPrivate());

            // when
            ResponseEntity<Object> success = postPkiOperation(signedPoll);

            // then
            assertScepFormatted(success);
            assertThat(attribute(success, ScepConstants.id_pkiStatus))
                    .isEqualTo(String.valueOf(PkiStatus.SUCCESS.getValue()));
            assertThat(intune.constructed()).hasSize(2);
            verify(intune.constructed().get(1))
                    .SendSuccessNotification(Mockito.eq(transactionId), Mockito.eq(storedCsr),
                            Mockito.eq(CertificateUtil.getSha1Thumbprint(issued.getEncoded())),
                            Mockito.eq(issued.getSerialNumber().toString(16)), Mockito.anyString(),
                            Mockito.eq(issued.getIssuerX500Principal().getName()), Mockito.eq(""), Mockito.eq(""));
        } finally {
            authority.stop();
        }
    }

    @Test
    void refusesRenewalBeforeDispatch_whenClientCannotReceiveAnEnvelopedResponse() throws Exception {
        // given
        registerSignerCertificate();
        var authenticatedRenewal = ScepMessageTestData
                .keyTransportEnvelopedMessage(MessageType.RENEWAL_REQ, caCertificateX509(),
                        ScepMessageTestData.SUBJECT_DN, null);

        // when
        ResponseEntity<Object> response = postPkiOperation(authenticatedRenewal);

        // then
        assertThat(readRefusal(response))
                .isEqualTo(new Refusal(String.valueOf(PkiStatus.FAILURE.getValue()),
                        String.valueOf(FailInfo.BAD_ALG.getValue()),
                        "A challenge password must be configured on the SCEP profile, or the enrolment must complete a certificate registration, to issue certificates to non-RSA client keys"));
        verify(actionProducer, never()).produceMessage(Mockito.any());
    }

    @ParameterizedTest
    @EnumSource(value = MessageType.class, names = {"RENEWAL_REQ", "PKCS_REQ"})
    void refusesEcRenewal_whenOnlyTheCsrSuppliesAChallenge(MessageType wireType) throws Exception {
        // given
        X509Certificate recipient = caCertificateX509();
        WireMockServer authority = LoopbackWireMock.start();
        try {
            configureRegistrationRenewalProfile(authority, false);
            KeyPair keys = KeyPairGenerator.getInstance("EC").generateKeyPair();
            X509Certificate signer = issueRenewalSigner(PkiFixtures.rootCa("SCEP renewal issuer"), keys);
            Certificate oldEnrollment = storeOlderEnrollmentWithAnotherChallenge();
            long certificateCount = certificateRepository.count();
            KeyPair requestKeys = wireType == MessageType.RENEWAL_REQ
                    ? keys
                    : KeyPairGenerator.getInstance("RSA").generateKeyPair();
            byte[] csr = ScepMessageTestData.renewalCsr(requestKeys, CHALLENGE);
            byte[] request = ScepMessageTestData
                    .keyTransportEnvelopedMessageSignedBy(wireType, recipient, csr, signer, keys.getPrivate());

            // when
            ResponseEntity<Object> response = postPkiOperation(request);

            // then
            assertThat(readRefusal(response))
                    .isEqualTo(new Refusal(String.valueOf(PkiStatus.FAILURE.getValue()),
                            String.valueOf(FailInfo.BAD_MESSAGE_CHECK.getValue()),
                            "Unable to submit certificate renewal"));
            assertThat(certificateRepository.count()).isEqualTo(certificateCount);
            assertThat(scepTransactionRepository
                    .findAllByTransactionIdAndScepProfile(ScepMessageTestData.TRANSACTION_ID, scepProfile))
                    .singleElement()
                    .extracting(ScepTransaction::getCertificateUuid)
                    .isEqualTo(oldEnrollment.getUuid());
            verify(actionProducer, never()).produceMessage(Mockito.any());
        } finally {
            authority.stop();
        }
    }

    @ParameterizedTest
    @CsvSource({"false, false,", "true, false,", "false, true,", "true, true, replacement-profile-password"})
    void deliversEcRenewalThroughCertPoll_whenThePredecessorChallengeIsInherited(boolean manualApproval,
            boolean changeSource, String replacementPassword) throws Exception {
        // given
        X509Certificate recipient = caCertificateX509();
        WireMockServer authority = LoopbackWireMock.start();
        try {
            configureRegistrationRenewalProfile(authority, manualApproval);
            var issuer = PkiFixtures.rootCa("SCEP EC renewal issuer");
            KeyPair keys = KeyPairGenerator.getInstance("EC").generateKeyPair();
            X509Certificate signer = issueRenewalSigner(issuer, keys);
            String signerFingerprint = CertificateUtil.getThumbprint(signer);
            Certificate predecessor = certificateRepository.findByFingerprint(signerFingerprint).orElseThrow();
            storeActiveAuthorization(predecessor, CHALLENGE);
            storeOlderEnrollmentWithAnotherChallenge();
            byte[] request = ScepMessageTestData
                    .keyTransportEnvelopedRenewal(recipient, ScepMessageTestData.renewalCsr(keys, CHALLENGE), signer,
                            keys.getPrivate());

            // when
            ResponseEntity<Object> submission = postPkiOperation(request);

            // then
            assertScepFormatted(submission);
            assertThat(attribute(submission, ScepConstants.id_pkiStatus))
                    .isEqualTo(String.valueOf(PkiStatus.PENDING.getValue()));
            UUID successor = loadRenewalTransaction(signerFingerprint).getCertificateUuid();
            assertThat(authorizationRepository.findByCertificateUuid(successor))
                    .get()
                    .extracting(CertificateRegistrationAuthorization::getState)
                    .isEqualTo(RegistrationState.ACTIVE);
            verify(actionProducer)
                    .produceMessage(Mockito
                            .argThat(action -> action.getResourceAction() == ResourceAction.RENEW
                                    && action.getResourceUuid().equals(successor)
                                    && action.isManualApprovalRequired() == manualApproval));

            // given
            if (changeSource) {
                scepProfile.setChallengeSource(ProtocolChallengeSource.PROTOCOL_DEFAULT);
                scepProfile.setChallengePassword(replacementPassword);
                scepProfile = scepProfileRepository.save(scepProfile);
            }
            X509Certificate issued = completeRenewal(successor, issuer, keys);
            byte[] poll = ScepMessageTestData
                    .keyTransportEnvelopedMessageSignedBy(MessageType.CERT_POLL, recipient,
                            ScepMessageTestData.certPollPayload(signer), signer, keys.getPrivate());

            // when
            byte[] response = assertEcPollDelivers(poll, issued, CHALLENGE);
            ThrowingCallable openWithReplacementPassword = () -> ScepMessageTestData
                    .passwordEnvelopedReplyCertificates(response, replacementPassword);

            // then
            if (replacementPassword != null) {
                assertThatThrownBy(openWithReplacementPassword).isInstanceOf(CMSException.class);
            }
            ScepTransaction stored = loadRenewalTransaction(signerFingerprint);
            assertThat(stored.getDeliveryChallengeSource()).isEqualTo(ProtocolChallengeSource.CERTIFICATE_REGISTRATION);
            assertThat(stored.getDeliveryChallengeCiphertext()).isNull();
            assertThat(stored.getCertificateUuid()).isEqualTo(successor);
        } finally {
            authority.stop();
        }
    }

    @Test
    void refusesKnownTransactionIdLikeAnUnknownIdentity_whenItsIdentityIsRegistered() throws Exception {
        // given
        registeredPlaceholder(SUBJECT_DN, null, CHALLENGE);
        var anotherCertificatesTransactionId = "another-certificates-transaction";
        storeTransaction(anotherCertificatesTransactionId, savedCertificate(), scepProfile);
        var registeredIdentityRequest = ScepMessageTestData
                .keyTransportEnvelopedPkcsReq(caCertificateX509(), SUBJECT_DN, null, "wrong-challenge",
                        anotherCertificatesTransactionId);
        var unknownIdentityRequest = ScepMessageTestData
                .keyTransportEnvelopedPkcsReq(caCertificateX509(), UNREGISTERED_SUBJECT_DN, null, "wrong-challenge",
                        anotherCertificatesTransactionId);

        // when
        ResponseEntity<Object> registeredIdentityAnswer = postPkiOperation(registeredIdentityRequest);
        ResponseEntity<Object> unknownIdentityAnswer = postPkiOperation(unknownIdentityRequest);

        // then
        assertRegistrationRejection(registeredIdentityAnswer);
        assertRegistrationRejection(unknownIdentityAnswer);
    }

    @Test
    void answersRetryFromItsTransaction_whenTheRegistrationWasCompletedWithIt() throws Exception {
        // given
        registeredPlaceholder(SUBJECT_DN, null, CHALLENGE);
        postPkiOperation(enrolment(SUBJECT_DN, null, CHALLENGE));
        var retryWithTheSameTransactionId = enrolment(SUBJECT_DN, null, CHALLENGE);

        // when
        ResponseEntity<Object> response = postPkiOperation(retryWithTheSameTransactionId);

        // then
        assertThat(attribute(response, ScepConstants.id_pkiStatus))
                .isEqualTo(String.valueOf(PkiStatus.PENDING.getValue()));
    }

    @Test
    void refusesRetryAsAFailedAttempt_whenItsChallengeIsWrong() throws Exception {
        // given
        Certificate placeholder = registeredPlaceholder(SUBJECT_DN, null, CHALLENGE);
        postPkiOperation(enrolment(SUBJECT_DN, null, CHALLENGE));
        var retryWithAWrongChallenge = enrolment(SUBJECT_DN, null, "wrong-challenge");

        // when
        ResponseEntity<Object> response = postPkiOperation(retryWithAWrongChallenge);

        // then
        assertRegistrationRejection(response);
        assertThat(
                authorizationRepository.findByCertificateUuid(placeholder.getUuid()).orElseThrow().getFailedAttempts())
                .isEqualTo(1);
    }

    @Test
    void ambiguousRegistrationsAreRejected() throws Exception {
        registeredPlaceholder("CN=fleet", Map.of("dNSName", List.of("a.example")), CHALLENGE);
        registeredPlaceholder("CN=fleet", Map.of("dNSName", List.of("a.example")), CHALLENGE);

        ResponseEntity<Object> response = postPkiOperation(enrolment("CN=fleet", List.of("a.example"), CHALLENGE));

        assertRegistrationRejection(response);
    }

    @Test
    void sanMismatchRejectsAndRecordsEventHistory() throws Exception {
        Certificate placeholder = registeredPlaceholder(SUBJECT_DN, Map.of("dNSName", List.of("registered.example")),
                CHALLENGE);

        ResponseEntity<Object> response = postPkiOperation(enrolment(SUBJECT_DN, List.of("other.example"), CHALLENGE));

        assertRegistrationRejection(response);
        List<CertificateEventHistory> history = eventHistoryRepository.findByCertificateOrderByCreatedDesc(placeholder);
        assertTrue(
                history
                        .stream()
                        .anyMatch(event -> event.getStatus() == CertificateEventStatus.FAILED
                                && event.getMessage().contains("subject alternative names")),
                "the SAN mismatch is recorded on the matched registration");
    }

    @Test
    void passwordRecipientRequestCannotBeDecrypted() throws Exception {
        Certificate placeholder = registeredPlaceholder(ScepMessageTestData.SUBJECT_DN, null, CHALLENGE);

        // No decrypt stub: the profile has no shared password, so a password-recipient request is
        // undecryptable by construction and must be answered as a SCEP failure.
        ResponseEntity<Object> response = scepService
                .handlePost(SCEP_PROFILE_NAME, ScepServiceImpl.SCEP_OPERATION_PKI_OPERATION,
                        ScepMessageTestData.passwordEnvelopedPkcsReq(CHALLENGE));

        assertScepFormatted(response);
        assertEquals(String.valueOf(PkiStatus.FAILURE.getValue()), attribute(response, ScepConstants.id_pkiStatus));
        assertEquals(String.valueOf(FailInfo.BAD_REQUEST.getValue()), attribute(response, ScepConstants.id_failInfo));
        // Rejected before any completion: the placeholder is untouched and no issuance is enqueued, so the test
        // cannot pass on an unrelated setup, connector, or response-building failure that also ends in FAILURE.
        Certificate untouched = certificateRepository.findByUuid(placeholder.getUuid()).orElseThrow();
        assertEquals(CertificateState.REGISTERED, untouched.getState());
        assertNull(untouched.getCertificateRequestUuid());
        verify(actionProducer, never()).produceMessage(Mockito.any());
    }

    @Test
    void authenticatedRenewalBypassesTheGateButAnEcClientCannotBeAnswered() throws Exception {
        registerSignerCertificate();

        ResponseEntity<Object> response = postPkiOperation(ScepMessageTestData
                .keyTransportEnvelopedPkcsReq(caCertificateX509(), ScepMessageTestData.SUBJECT_DN, null, null));

        assertScepFormatted(response);
        // The renewal gets past the registration gate (which rejects with badMessageCheck) and is then
        // rejected by the envelope preflight: the EC signer cannot take a key-transport envelope and a
        // renewal presents no challenge to envelope with — the documented registration-mode limitation
        // for non-RSA client keys.
        assertEquals(String.valueOf(FailInfo.BAD_ALG.getValue()), attribute(response, ScepConstants.id_failInfo),
                "an authenticated renewal must get past the registration gate to the envelope preflight");
    }

    @Test
    void refusesWithBadRequest_whenTheDefaultRaProfileHasNoAuthority() {
        // given
        ScepProfile profileOnLostAuthority = storeAnotherProfile("profileOnLostAuthority");
        profileOnLostAuthority.setRaProfile(estRouteSeeder.seedRaProfileWithoutAuthority("raProfileWithoutAuthority"));
        scepProfileRepository.save(profileOnLostAuthority);

        // when
        ThrowingCallable getCaCert = () -> scepService
                .handleGet(profileOnLostAuthority.getName(), ScepServiceImpl.SCEP_OPERATION_GET_CA_CERT, null);

        // then
        assertThatThrownBy(getCaCert)
                .isInstanceOf(ScepException.class)
                .hasMessageContaining("RA Profile does not have an authority with a connector");
    }

    @Test
    void completesTheRegistration_whenAnotherProfileIsServedDuringTheEnrolment() throws Exception {
        // given
        Certificate placeholder = registeredPlaceholder(SUBJECT_DN, Map.of("dNSName", List.of("device-1.example")),
                CHALLENGE);
        ScepProfile anotherProfile = storeAnotherProfile("anotherProfile");
        byte[] enrolment = enrolment(SUBJECT_DN, List.of("device-1.example"), CHALLENGE);
        var decryptDelay = Duration.ofSeconds(3);
        stubConnectorDecrypt(enrolment, decryptDelay);

        // when
        ResponseEntity<Object> response;
        try (ExecutorService enrolmentThread = Executors.newSingleThreadExecutor()) {
            Future<ResponseEntity<Object>> enrolling = enrolmentThread
                    .submit(wrapInARequestOfItsOwn(() -> scepService
                            .handlePost(SCEP_PROFILE_NAME, ScepServiceImpl.SCEP_OPERATION_PKI_OPERATION, enrolment)));
            awaitTheDecryptRequest(enrolling);
            scepService.handleGet(anotherProfile.getName(), ScepServiceImpl.SCEP_OPERATION_GET_CA_CERT, null);
            response = enrolling.get(30, TimeUnit.SECONDS);
        }

        // then
        assertScepFormatted(response);
        assertThat(attribute(response, ScepConstants.id_pkiStatus))
                .isEqualTo(String.valueOf(PkiStatus.PENDING.getValue()));
        assertThat(certificateRepository.findByUuid(placeholder.getUuid()).orElseThrow().getCertificateRequestUuid())
                .isNotNull();
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private void configureRegistrationRenewalProfile(WireMockServer authority, boolean manualApproval)
            throws Exception {
        V3ConnectorStubs.stubAttributesAndValidate(authority);
        raProfile = estRouteSeeder.seedRaProfileOnV3Authority(authority, "scep-ec-renew");
        if (manualApproval) {
            approvals.requireApproval(raProfile, UUID.randomUUID());
        }
        scepProfile.setRaProfile(raProfile);
        scepProfile.setIncludeCaCertificate(false);
        scepProfile.setRequireManualApproval(manualApproval);
        scepProfile = scepProfileRepository.save(scepProfile);
    }

    private Certificate storeOlderEnrollmentWithAnotherChallenge() {
        Certificate oldEnrollment = registeredPlaceholder(UNREGISTERED_SUBJECT_DN, null,
                "older-registration-challenge");
        storeTransaction(ScepMessageTestData.TRANSACTION_ID, oldEnrollment.getUuid(), scepProfile);
        return oldEnrollment;
    }

    private ScepTransaction loadLegacyTransaction() {
        return scepTransactionRepository
                .findByTransactionIdAndScepProfileAndRenewalIsNull(ScepMessageTestData.TRANSACTION_ID, scepProfile)
                .orElseThrow();
    }

    private ScepTransaction loadRenewalTransaction(String signerFingerprint) {
        return scepTransactionRepository
                .findByTransactionIdAndScepProfileAndRenewalSignerFingerprintAndRenewalIsTrue(
                        ScepMessageTestData.TRANSACTION_ID, scepProfile, signerFingerprint)
                .orElseThrow();
    }

    private byte[] assertEcPollDelivers(byte[] poll, X509Certificate issued, String password) throws Exception {
        ResponseEntity<Object> response = postPkiOperation(poll);
        assertScepFormatted(response);
        byte[] reply = (byte[]) response.getBody();
        ScepMessageTestData.assertCertRep(reply, ScepMessageTestData.TRANSACTION_ID, PkiStatus.SUCCESS);
        assertThat(ScepMessageTestData.passwordEnvelopedReplyCertificates(reply, password))
                .containsExactly(new JcaX509CertificateHolder(issued));
        return reply;
    }

    private X509Certificate completeRenewal(UUID successor, PkiFixtures.Ca issuer, KeyPair keys) throws Exception {
        Certificate requested = certificateRepository.findByUuid(successor).orElseThrow();
        requested.setState(CertificateState.PENDING_ISSUE);
        certificateRepository.save(requested);
        Instant now = Instant.now();
        X509Certificate issued = PkiFixtures
                .clientCertificateFor(issuer, keys, now.minus(1, ChronoUnit.DAYS), now.plus(30, ChronoUnit.DAYS),
                        ScepMessageTestData.SUBJECT_DN);
        certificateService
                .issueRequestedCertificate(successor, Base64.getEncoder().encodeToString(issued.getEncoded()),
                        List.of());
        Certificate updated = certificateRepository.findByUuid(successor).orElseThrow();
        updated.setValidationStatus(CertificateValidationStatus.VALID);
        certificateRepository.save(updated);
        return issued;
    }

    private X509Certificate issueRenewalSigner(PkiFixtures.Ca issuer, KeyPair keys) throws Exception {
        Instant now = Instant.now();
        X509Certificate signer = PkiFixtures
                .clientCertificateFor(issuer, keys, now.minus(30, ChronoUnit.DAYS), now.plus(10, ChronoUnit.DAYS),
                        ScepMessageTestData.SUBJECT_DN);
        Certificate source = storeCertificate(signer, null, raProfile);
        certificateHistory
                .addEventHistory(source.getUuid(), CertificateEvent.ISSUE, CertificateEventStatus.SUCCESS,
                        CertificateEventHistoryInternalService.ISSUED_USING_RA_PROFILE + raProfile.getName(), "");
        return signer;
    }

    private byte[] enrolment(String subjectDn, List<String> dnsSans, String challengePassword) throws Exception {
        return ScepMessageTestData
                .keyTransportEnvelopedPkcsReq(caCertificateX509(), subjectDn, dnsSans, challengePassword);
    }

    private X509Certificate caCertificateX509() throws Exception {
        return CertificateUtil.parseCertificate(scepProfile.getCaCertificate().getCertificateContent().getContent());
    }

    private ResponseEntity<Object> postPkiOperation(byte[] message) throws Exception {
        stubConnectorDecrypt(message);
        return scepService.handlePost(SCEP_PROFILE_NAME, ScepServiceImpl.SCEP_OPERATION_PKI_OPERATION, message);
    }

    private void stubConnectorDecrypt(byte[] scepMessage) throws Exception {
        stubConnectorDecrypt(scepMessage, Duration.ZERO);
    }

    /**
     * The connector decrypt must return the real content-encryption key or the CSR can never be read: the key is
     * extracted from the message's KeyTransRecipientInfo and decrypted locally with the test-held CA private key, and
     * the stub returns exactly that value. Later stubs override earlier ones, so each message gets its own. The stub
     * answers after {@code delay}.
     */
    private void stubConnectorDecrypt(byte[] scepMessage, Duration delay) throws Exception {
        byte[] encryptedKey = extractEncryptedContentEncryptionKey(scepMessage);
        Cipher cipher = Cipher.getInstance("RSA/ECB/PKCS1Padding");
        cipher.init(Cipher.DECRYPT_MODE, caKeyPair.getPrivate());
        byte[] contentEncryptionKey = cipher.doFinal(encryptedKey);

        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching(DECRYPT_PATH))
                        .willReturn(WireMock
                                .okJson("""
                                        {"decryptedData": [{"data": "%s"}]}
                                        """.formatted(Base64.getEncoder().encodeToString(contentEncryptionKey)))
                                .withFixedDelay((int) delay.toMillis())));
    }

    /** A second profile on the same CA certificate and RA profile. */
    private ScepProfile storeAnotherProfile(String name) {
        ScepProfile profile = new ScepProfile();
        profile.setName(name);
        profile.setEnabled(true);
        profile.setRequireManualApproval(false);
        profile.setIncludeCaCertificate(true);
        profile.setChallengeSource(ProtocolChallengeSource.PROTOCOL_DEFAULT);
        profile.setChallengePassword("another-profile-password");
        profile.setCaCertificate(scepProfile.getCaCertificate());
        profile.setRaProfile(raProfile);
        return scepProfileRepository.save(profile);
    }

    /** Wraps the call to run as a separate HTTP request would: on its own thread, with its own request bound. */
    private static <T> Callable<T> wrapInARequestOfItsOwn(Callable<T> call) {
        SecurityContext caller = SecurityContextHolder.getContext();
        return () -> {
            ServletRequestAttributes request = new ServletRequestAttributes(new MockHttpServletRequest("POST",
                    ScepServiceImpl.SCEP_URL_PREFIX + "/" + SCEP_PROFILE_NAME + "/pkiclient.exe"));
            SecurityContextHolder.setContext(caller);
            RequestContextHolder.setRequestAttributes(request);
            try {
                return call.call();
            } finally {
                request.requestCompleted();
                RequestContextHolder.resetRequestAttributes();
                SecurityContextHolder.clearContext();
            }
        };
    }

    private void awaitTheDecryptRequest(Future<?> enrolling) {
        await()
                .atMost(Duration.ofSeconds(10))
                .failFast("the enrolment ended before its decrypt call", enrolling::isDone)
                .until(() -> !mockServer
                        .findAll(WireMock.postRequestedFor(WireMock.urlPathMatching(DECRYPT_PATH)))
                        .isEmpty());
    }

    private static byte[] extractEncryptedContentEncryptionKey(byte[] scepMessage) throws Exception {
        CMSSignedData signedData = new CMSSignedData(scepMessage);
        ContentInfo envelopedContentInfo = ContentInfo.getInstance((byte[]) signedData.getSignedContent().getContent());
        EnvelopedData envelopedData = EnvelopedData.getInstance(envelopedContentInfo.getContent());
        RecipientInfo recipientInfo = RecipientInfo.getInstance(envelopedData.getRecipientInfos().getObjectAt(0));
        KeyTransRecipientInfo keyTransRecipientInfo = KeyTransRecipientInfo.getInstance(recipientInfo.getInfo());
        return keyTransRecipientInfo.getEncryptedKey().getOctets();
    }

    private Certificate registeredPlaceholder(String subjectDn, Map<String, List<String>> sans, String challenge) {
        X509CertificateEntity placeholder = aCertificate()
                .withSubjectDn(subjectDn)
                .withSubjectDnNormalized(CertificateUtil.normalizeStoredSubjectDn(subjectDn))
                .build();
        if (sans != null) {
            placeholder.setSubjectAlternativeNames(CertificateUtil.serializeSans(sans));
        }
        placeholder.setState(CertificateState.REGISTERED);
        placeholder.setRaProfile(raProfile);
        placeholder = certificateRepository.save(placeholder);
        storeActiveAuthorization(placeholder, challenge);
        return placeholder;
    }

    private void storeActiveAuthorization(Certificate certificate, String challenge) {
        CertificateRegistrationAuthorization authorization = new CertificateRegistrationAuthorization();
        authorization.setCertificateUuid(certificate.getUuid());
        authorization.setState(RegistrationState.ACTIVE);
        authorization.setFailedAttempts(0);
        authorization.setExpiresAt(OffsetDateTime.now().plusDays(7));
        registrationChallengeStore.store(authorization, challenge);
        authorizationRepository.save(authorization);
    }

    private void assertRegistrationRejection(ResponseEntity<Object> response) throws Exception {
        assertScepFormatted(response);
        assertEquals(String.valueOf(PkiStatus.FAILURE.getValue()), attribute(response, ScepConstants.id_pkiStatus));
        assertEquals(String.valueOf(FailInfo.BAD_MESSAGE_CHECK.getValue()),
                attribute(response, ScepConstants.id_failInfo));
        assertEquals(REGISTRATION_REJECTION, attribute(response, ScepConstants.id_scep_failInfoText));
    }

    private void assertScepFormatted(ResponseEntity<Object> response) throws Exception {
        assertEquals("application/x-pki-message", response.getHeaders().getFirst("Content-Type"),
                "a SCEP client can only parse application/x-pki-message");
        assertNotNull(response.getBody());
        assertNotNull(new CMSSignedData((byte[]) response.getBody()).getSignerInfos().getSigners());
    }

    private static String attribute(ResponseEntity<Object> response, String oid) throws Exception {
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

    /** What a SCEP client can tell about a refusal from the response: its status, failInfo and failInfoText. */
    private static Refusal readRefusal(ResponseEntity<Object> response) throws Exception {
        return new Refusal(attribute(response, ScepConstants.id_pkiStatus),
                attribute(response, ScepConstants.id_failInfo),
                attribute(response, ScepConstants.id_scep_failInfoText));
    }

    private record Refusal(String pkiStatus, String failInfo, String failInfoText) {
    }

    /**
     * Registers the request's signer certificate as an issued certificate of this RA profile, with the subject the
     * request asks for and a validity inside the default half-life renewal window.
     */
    private void registerSignerCertificate() throws Exception {
        X509Certificate signerCertificate = ScepMessageTestData.signerCertificate();
        X509CertificateEntity certificate = X509CertificateEntity
                .from(storeCertificate(signerCertificate, null, raProfile));
        certificate.setSubjectDn(new X500Name(ScepMessageTestData.SUBJECT_DN).toString());
        certificate.setNotBefore(new Date(System.currentTimeMillis() - 30L * 24 * 3600 * 1000));
        certificate.setNotAfter(new Date(System.currentTimeMillis() + 10L * 24 * 3600 * 1000));
        certificateRepository.save(certificate);
        certificateHistory
                .addEventHistory(certificate.getUuid(), CertificateEvent.ISSUE, CertificateEventStatus.SUCCESS,
                        CertificateEventHistoryInternalService.ISSUED_USING_RA_PROFILE + raProfile.getName(), "");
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

    private static X509Certificate selfSignedRsaCertificate(KeyPair keyPair) throws Exception {
        X500Name dn = new X500Name(CA_DN);
        Date notBefore = new Date(System.currentTimeMillis() - 3_600_000L);
        Date notAfter = new Date(System.currentTimeMillis() + 365L * 24 * 3600 * 1000);
        JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(dn,
                BigInteger.valueOf(System.currentTimeMillis()), notBefore, notAfter, dn, keyPair.getPublic());
        ContentSigner signer = new JcaContentSignerBuilder("SHA256withRSA")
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
        Signature signature = Signature.getInstance("SHA256withECDSA");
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

    /** A completion has the authority validate its issue attributes; this authority defines none. */
    private void stubIssueAttributeValidation() {
        mockServer
                .stubFor(WireMock
                        .get(WireMock
                                .urlPathMatching(
                                        "/v2/authorityProvider/authorities/[^/]+/certificates/issue/attributes"))
                        .willReturn(WireMock.okJson("[]")));
        mockServer
                .stubFor(WireMock
                        .post(WireMock
                                .urlPathMatching(
                                        "/v2/authorityProvider/authorities/[^/]+/certificates/issue/attributes/validate"))
                        .willReturn(WireMock.okJson("true")));
    }
}
