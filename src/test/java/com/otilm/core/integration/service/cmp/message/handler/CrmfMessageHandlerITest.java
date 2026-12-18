package com.otilm.core.integration.service.cmp.message.handler;

import com.github.tomakehurst.wiremock.WireMockServer;
import com.otilm.api.interfaces.core.cmp.error.CmpCrmfValidationException;
import com.otilm.api.model.client.connector.v2.ConnectorVersion;
import com.otilm.api.model.common.enums.cryptography.KeyAlgorithm;
import com.otilm.api.model.common.enums.cryptography.KeyType;
import com.otilm.api.model.connector.cryptography.enums.TokenInstanceStatus;
import com.otilm.api.model.core.certificate.CertificateState;
import com.otilm.api.model.core.certificate.CertificateValidationStatus;
import com.otilm.api.model.core.cmp.CmpTransactionState;
import com.otilm.api.model.core.connector.ConnectorStatus;
import com.otilm.api.model.core.connector.FunctionGroupCode;
import com.otilm.api.model.core.cryptography.key.KeyState;
import com.otilm.api.model.core.cryptography.key.KeyUsage;
import com.otilm.core.dao.entity.AuthorityInstanceReference;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.entity.CertificateContent;
import com.otilm.core.dao.entity.Connector;
import com.otilm.core.dao.entity.Connector2FunctionGroup;
import com.otilm.core.dao.entity.CryptographicKey;
import com.otilm.core.dao.entity.CryptographicKeyItem;
import com.otilm.core.dao.entity.FunctionGroup;
import com.otilm.core.dao.entity.RaProfile;
import com.otilm.core.dao.entity.TokenInstanceReference;
import com.otilm.core.dao.entity.X509CertificateEntity;
import com.otilm.core.dao.entity.cmp.CmpProfile;
import com.otilm.core.dao.entity.cmp.CmpTransaction;
import com.otilm.core.dao.repository.AuthorityInstanceReferenceRepository;
import com.otilm.core.dao.repository.CertificateContentRepository;
import com.otilm.core.dao.repository.CertificateRepository;
import com.otilm.core.dao.repository.Connector2FunctionGroupRepository;
import com.otilm.core.dao.repository.ConnectorRepository;
import com.otilm.core.dao.repository.CryptographicKeyItemRepository;
import com.otilm.core.dao.repository.CryptographicKeyRepository;
import com.otilm.core.dao.repository.FunctionGroupRepository;
import com.otilm.core.dao.repository.RaProfileRepository;
import com.otilm.core.dao.repository.TokenInstanceReferenceRepository;
import com.otilm.core.dao.repository.cmp.CmpProfileRepository;
import com.otilm.core.service.CertificateInternalService;
import com.otilm.core.service.cmp.CmpEntityUtil;
import com.otilm.core.service.cmp.CmpTestUtil;
import com.otilm.core.service.cmp.configurations.variants.Mobile3gppProfileContext;
import com.otilm.core.service.cmp.message.CertificateKeyServiceImpl;
import com.otilm.core.service.cmp.message.CmpTransactionService;
import com.otilm.core.service.cmp.message.handler.CaPubsBuilder;
import com.otilm.core.service.cmp.message.handler.CrmfIrCrMessageHandler;
import com.otilm.core.service.cmp.message.handler.CrmfKurMessageHandler;
import com.otilm.core.service.cmp.message.handler.CrmfMessageHandler;
import com.otilm.core.service.cmp.message.handler.PollFeature;
import com.otilm.core.service.cmp.message.handler.PollResult;
import com.otilm.core.util.BaseSpringBootTest;
import com.otilm.core.util.CertificateUtil;
import com.otilm.core.util.LoopbackWireMock;
import com.otilm.core.util.MetaDefinitions;
import com.otilm.core.util.PkiFixtures;
import com.otilm.core.util.PkiFixtures.Ca;
import com.otilm.core.util.PkiFixtures.RevocationSources;
import com.otilm.core.util.mockbeans.PollMocks;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.cmp.CMPCertificate;
import org.bouncycastle.asn1.cmp.CertRepMessage;
import org.bouncycastle.asn1.cmp.CertResponse;
import org.bouncycastle.asn1.cmp.PKIBody;
import org.bouncycastle.asn1.cmp.PKIMessage;
import org.bouncycastle.asn1.cmp.PKIStatus;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Import;
import org.springframework.test.context.transaction.TestTransaction;
import org.springframework.transaction.annotation.Transactional;

import static com.otilm.core.util.builders.CertificateBuilder.aCertificate;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.BDDMockito.given;

/**
 * Exercises CMP initial requests with persisted signing credentials and mocked issuance polling.
 */
@Transactional
@Import(PollMocks.class)
class CrmfMessageHandlerITest extends BaseSpringBootTest {

    @Autowired
    private CaPubsBuilder caPubsBuilder;

    @Autowired
    private CertificateContentRepository certificateContentRepository;
    @Autowired
    private CertificateRepository certificateRepository;
    @Autowired
    private CmpTransactionService cmpTransactionService;
    @Autowired
    private CmpProfileRepository cmpProfileRepository;
    @Autowired
    private RaProfileRepository raProfileRepository;
    @Autowired
    private CertificateKeyServiceImpl certificateKeyService;
    @Autowired
    private CertificateInternalService certificateService;
    @Autowired
    private CryptographicKeyRepository cryptographicKeyRepository;
    @Autowired
    private CryptographicKeyItemRepository cryptographicKeyItemRepository;
    @Autowired
    private TokenInstanceReferenceRepository tokenInstanceReferenceRepository;
    @Autowired
    private ConnectorRepository connectorRepository;
    @Autowired
    private CrmfIrCrMessageHandler crmfIrCrMessageHandler;
    @Autowired
    private CrmfKurMessageHandler crmfKurMessageHandler;
    @Autowired
    private AuthorityInstanceReferenceRepository authorityInstanceReferenceRepository;
    @Autowired
    private FunctionGroupRepository functionGroupRepository;
    @Autowired
    private Connector2FunctionGroupRepository connector2FunctionGroupRepository;

    @Autowired
    private PollFeature pollFeature;

    private CrmfMessageHandler testedHandler;
    private CmpProfile cmpProfileSigPrt;
    private CmpProfile cmpProfileMacPrt;// mac-protection
    private RaProfile raProfile;

    private final String transactionId = "999";
    private final String sharedSecret = "sh@r3dS3cr3t";
    private WireMockServer mockServer;
    private Certificate issuedCertificate;
    private X509Certificate x509Certificate;

    @BeforeEach
    void createCmpFixture() throws Exception {
        // -- GIVEN --
        mockServer = CmpTestUtil.createIssuingPlatform();

        // -- IoC setting up
        testedHandler = new CrmfMessageHandler();
        testedHandler.setCmpTransactionService(cmpTransactionService);
        testedHandler.setCaPubsBuilder(caPubsBuilder);
        testedHandler.setCmpTransactionService(cmpTransactionService);
        testedHandler.setPollFeature(pollFeature);
        testedHandler.setCrmfIrCrMessageHandler(crmfIrCrMessageHandler);
        testedHandler.setKurMessageHandler(crmfKurMessageHandler);
        testedHandler.setCertificateRepository(certificateRepository);

        // -- create customer/client profile (signature-based)
        Connector connector = new Connector();
        connector.setName("authorityInstanceConnector");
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
        authorityInstance.setName("testAuthorityInstance1");
        authorityInstance.setConnector(connector);
        authorityInstance.setConnectorUuid(connector.getUuid());
        authorityInstance.setKind("sample");
        authorityInstance.setAuthorityInstanceUuid("1l");
        authorityInstance = authorityInstanceReferenceRepository.save(authorityInstance);

        raProfile = raProfileRepository.saveAndFlush(CmpEntityUtil.createRaProfile(authorityInstance));

        // Commit the connector + RA profile so subsequent v2 ClientOperationService calls
        // (which run with Propagation.NOT_SUPPORTED) can see them. Subsequent entities go
        // into a fresh transaction that rolls back at test end.
        TestTransaction.flagForCommit();
        TestTransaction.end();
        TestTransaction.start();

        // create chain of cert(s)
        Certificate rootCA = certificateRepository
                .save(CmpEntityUtil
                        .createCertificate(new BigInteger(12, new SecureRandom()), CertificateState.ISSUED,
                                certificateContentRepository
                                        .save(CmpEntityUtil
                                                .createCertContent(
                                                        "832665fed63318ebee52bd890b242951d2f37c4af509f72fd5dc59ef932cafa8",
                                                        "MIIFyzCCA7OgAwIBAgIUOymQEJz0e6+2cDE/1Z76gPbY0cAwDQYJKoZIhvcNAQELBQAwOzEbMBkGA1UEAwwSRGVtb1Jvb3RDQV8yMzA3UlNBMRwwGgYDVQQKDBMzS2V5IENvbXBhbnkgcy5yLm8uMCAXDTIzMDcxOTExMTIwOFoYDzIwNTMwNzExMTExMjA3WjA7MRswGQYDVQQDDBJEZW1vUm9vdENBXzIzMDdSU0ExHDAaBgNVBAoMEzNLZXkgQ29tcGFueSBzLnIuby4wggIiMA0GCSqGSIb3DQEBAQUAA4ICDwAwggIKAoICAQCsbi+SUia7Hlp4DmR6MzJrBwIKh1Bq5vP64RcmsYch44Xa2bCRv5oDW57Hx9uy8cZpWI/7x4U5m7B/P1/FQG7SQ5u7ATvn6cbrZthaM9NYRZLY3z6wRl2SQY0SUDWQyu2vkc2PxYy7qzz8r8s7T7vgDn9ozq/ODAZxYnfDGzdSLKay1ZVzNs7GNhk1Y2RDA1JQXehi6avD+xaKH61YeO96sPpIGBOsbyvoQ3qZjCVPGRgXuXwJuqaxGV1QKIDPGCpKVT7wy+edSh3XlEixW9GnLIQkTS/WiFYEO4B6DbZJ+WFU+djIAHzQwFHx1WYqfm9ok9QEzi2jyUEafKtjDv++O8giHpRaMDvOiRRZPrHRBmCjbFmktB83VDTDyhiL+tuAUDBPDdEifWgXaikEsC2tA9sbrfUyByQCGhNXj8u8acNt0UPRGXC18uAmoCM4qkq4x0DaplnOwG8Cqi0IgAyLOZSNb/pXmfnvQxM3yyQ/kQAV3u69FX6ExkcoMnDi8ntfqMPAEK6tJGShgB27rEVhWJc9+IhW0f/mFbSJicUpeUeao02lTkSUn0r15hAz9rUVnjz6a+aSUS4yTW9nigJuy7Fi5N5fqwzDdIWkWIg3dvzjcObsC5zHSf1a8qyi9E/RHfh1LneLA116IpMmTQpr2CNnWtQuwCKqJM30bDP/DQIDAQABo4HEMIHBMA8GA1UdEwEB/wQFMAMBAf8wHwYDVR0jBBgwFoAUJMpCDu+qxpE+0ar6E1h4KhZQRokwSwYIKwYBBQUHAQEEPzA9MDsGCCsGAQUFBzAChi9odHRwOi8vcGtpLjNrZXkuY29tcGFueS9jYXMvZGVtby9kZW1vcm9vdGNhLmNydDARBgNVHSAECjAIMAYGBFUdIAAwHQYDVR0OBBYEFCTKQg7vqsaRPtGq+hNYeCoWUEaJMA4GA1UdDwEB/wQEAwIBhjANBgkqhkiG9w0BAQsFAAOCAgEAI0yAtaw0o8952LGD4gxZWskfun1bl92JvpJ5ydd9kQngE2zsWlLk470O3qM4hwa+umEqUo6YkVK5tH1xDyggwHYS/LW92uBoPbvW+cMVZvpwBWR12lXQzAvmN5w5EcDS6s1WOjNAfR5ILtOWSd79cCOEUsOVl+JNKeFDdBFT4I1xir3F4C3bN1DmwgVVWKzpRmetS2Ds1zJsIfWlFoywQynEHQzxth5EPQCc/KF4tjcEeNnYeHjBLm7iY70HCiOATzvT8bj/rJkVeUJLPGEikAY0YMQOEGHtF8UstDm+EGH44ON50FRFd++9nrZtnziDwrC0m6fMsjfBkk0G7coJqNSHvEr41AmCeWUX3cfT9TIm1qLecZpnW383Y0Z67+YqOf8p8vx5dYZy+uqe+CrJMvvXk6O1ZVDMNuib3y0UY3PRpZ7FW5SCNKfyiSv2edp+OSmmDAkIw55i6G/QVQyxq18LNgzFmZIXDysIV7hLlt5W54h86iTEHGNhm7Qsy+LFN3dq31oO11sVQBaUKjONUIKgKuGrbAVmeDteGpBdQCv3fu3SY4BG74ryNkvotnAeMUaL/XhrvC9XOKeQbJ/tRLeE8rf4It8Par1RuuubC5IL0ajdJ2e7X99Tt1Mqh48cQ2pFA3sVEif7h81+Y/i4UWraB/7pGxa/CehwrF8eIOI=")),
                                null, null));

        Certificate intrCA = certificateRepository
                .save(CmpEntityUtil
                        .createCertificate(new BigInteger(15, new SecureRandom()), CertificateState.ISSUED,
                                certificateContentRepository
                                        .save(CmpEntityUtil
                                                .createCertContent(
                                                        "6c738a62d57a8e75f6ee3de14764344f7ba7cda02053bb13c2d594146906b9ed",
                                                        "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")),
                                rootCA.getUuid(), null));

        // -- create issued certificate because of polling is mocked
        // -- create certificate - x509
        String contentOfIssuedCert = "MIIFITCCAwmgAwIBAgIUWOYu4x4SR3+uoFbQXDgFk4tIm7MwDQYJKoZIhvcNAQELBQAwQDEgMB4GA1UEAwwXRGVtb0NsaWVudFN1YkNBXzIzMDdSU0ExHDAaBgNVBAoMEzNLZXkgQ29tcGFueSBzLnIuby4wHhcNMjQwNTE1MTYzNTA1WhcNMjYwNTE1MTYzNTA0WjAdMRswGQYDVQQDDBJjbXAtdGVzdC1kZXYuaXIuY3owggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDIrii/N6zI35rtw6sYmApohhNqOXRa8ktsqDPROdzdNc55aBVyTQFvf0z1XRi26l4GhsUv3KpLVTLV3vrCXtOTAeZccQgNqfKqDIVByjzWxGxFMuiTwpToB+a/CqXblaavTlyrv9varnxBEDjXK7H5iA4U+HxhM+WWidcSstnqGG8CnTmWS9cnj163zF01JzQANuIXKQ1CvJkHaMidbj5n5+w/nU/73BZEhnKivbOw3WWgVlV7fnR325FCF25J4AzJ2YyXo0Xu95cH0psjX0DM/ZroV+geiPZgGUp8cszkNYJMg5vHXSIQnYDDhDyiACy0QUqpxmK2iZdAqpTeI2W7AgMBAAGjggE0MIIBMDAMBgNVHRMBAf8EAjAAMB8GA1UdIwQYMBaAFJVvVok/qW/9wNcwwbeXX+YsSq8dMFgGCCsGAQUFBwEBBEwwSjBIBggrBgEFBQcwAoY8aHR0cDovL3BraS4za2V5LmNvbXBhbnkvY2FzL2RlbW8vZGVtb2NsaWVudHN1YmNhXzIzMDdyc2EuY3J0MBEGA1UdIAQKMAgwBgYEVR0gADATBgNVHSUEDDAKBggrBgEFBQcDAjBOBgNVHR8ERzBFMEOgQaA/hj1odHRwOi8vcGtpLjNrZXkuY29tcGFueS9jcmxzL2RlbW8vZGVtb2NsaWVudHN1YmNhXzIzMDdyc2EuY3JsMB0GA1UdDgQWBBSzr9nhVund/xU3Zg5Pfc0taDDc/DAOBgNVHQ8BAf8EBAMCBaAwDQYJKoZIhvcNAQELBQADggIBAMh4GZJmz3lGiLT89RaTBRVrkOY3+g6Wz/wCi/TcAqnEmz72g+rP2aMOMWL87KhlU7A18liDh5F0EK+yW8zyJx8ZYCLqzvw1fO3ijzFZ/HcNr9eymu/1csP8mCk+CFWgezGsg+jhBJICFM8tgAUm4HOZgsjy3oFLNXhIUBfATrSMMnAtYWoC7zXrseSNvVYPBvwCMzUyC0liMVLedxHgMYiIO1LuP1C9HjMk82QtI9rJjf67YoArpdJMue+QjwwYfgCQap5ZHa7fWdnrNxSneT1F4hxka5zI6BL2JNl0AWqvrgfKITzpNHg7t0QR36zBOleGUeGTflxQpkB1ibtHhaqlb6aN/Qw9K+m/bLVJO5rbCCImyXXTzTY06vzBwoygAYQP6CpRaD7Oq15VTJwAsrxFintOaX+ZXjeLSc0BtprJPU12+48yX27846R13u8y0kD5cvDsb/ukqTg2pNrdl7jAYBnG0BK0CLnRNluY/AV55PVsEOo9ymqOqHjznbhKu8bUtQWWu6lr2Vick7ACvyeRc50aBBTCMarty4t3mAc/g/odiP8Qb0Y8G2fCbMJiau5VQA53tJb61o+ph4zJAmCaW0Drnbws/OIVF1ZTnjb4m0zdWtvfM6hKpxJ/8jckOXU35m5woLgAbzEbOz2xLfYrmWQmLiWGuQ5ttUW8vYY5";
        x509Certificate = CertificateUtil.parseCertificate(contentOfIssuedCert);

        issuedCertificate = certificateRepository
                .save(CmpEntityUtil
                        .createCertificate(CertificateState.ISSUED,
                                certificateContentRepository
                                        .save(CmpEntityUtil
                                                .createCertContent(CertificateUtil.getThumbprint(x509Certificate),
                                                        contentOfIssuedCert)),
                                x509Certificate.getSerialNumber())

                );
        issuedCertificate.setIssuerCertificateUuid(intrCA.getUuid());
        issuedCertificate.setRaProfile(raProfile);
        issuedCertificate = certificateRepository.save(issuedCertificate);

        cmpProfileSigPrt = cmpProfileRepository
                .saveAndFlush(CmpEntityUtil.createCmpProfile(raProfile, createSigningCertificateEntity(mockServer)));

        // -- create customer/client profile (macpwd-based)
        cmpProfileMacPrt = cmpProfileRepository.save(CmpEntityUtil.createCmpProfile(raProfile, sharedSecret));

        // Signing-key snapshots are loaded outside the test transaction.
        TestTransaction.flagForCommit();
        TestTransaction.end();
        TestTransaction.start();
    }

    @AfterEach
    void tearDown() {
        mockServer.stop();

        if (certificateRepository != null) {
            certificateRepository.deleteAll();
        }
    }

    @Test
    void deliversIssuedLeaf_whenOnlyItsCrlIsUnavailable() throws Exception {
        // given
        Ca issuer = PkiFixtures.rootCa("CMP issuer");
        X509CertificateEntity root = X509CertificateEntity
                .from(certificateService.createCertificateEntity(issuer.certificate()));
        root.setTrustedCa(true);
        certificateRepository.save(root);
        String unavailableCrl = LoopbackWireMock.url(mockServer) + "/unavailable.crl";
        X509Certificate certificate = PkiFixtures.clientCertificate(issuer, RevocationSources.crl(unavailableCrl));
        Certificate leaf = certificateRepository.save(certificateService.createCertificateEntity(certificate));
        PKIBody body = CmpTestUtil.createCrmfBody(CmpTestUtil.generateKeyPairEC(), 123456789L);
        PKIMessage request = CmpTestUtil.createMacBasedMessage("782", sharedSecret, body).toASN1Structure();
        given(pollFeature.pollCertificate(any(), any(), any(), any())).willReturn(new PollResult.Reached(leaf));
        TestTransaction.flagForCommit();
        TestTransaction.end();
        certificateService.validate(leaf);
        TestTransaction.start();

        // when
        PKIMessage response = testedHandler
                .handle(request, new Mobile3gppProfileContext(cmpProfileMacPrt, raProfile, request,
                        certificateKeyService, null, null));

        // then
        assertThat(leaf.getValidationStatus()).isEqualTo(CertificateValidationStatus.FAILED);
        CertRepMessage reply = (CertRepMessage) response.getBody().getContent();
        assertThat(reply.getResponse()[0]
                .getCertifiedKeyPair()
                .getCertOrEncCert()
                .getCertificate()
                .getX509v3PKCert()
                .getSerialNumber()
                .getValue()).isEqualTo(certificate.getSerialNumber());
        assertThat(reply.getCaPubs())
                .extracting(ca -> ca.getX509v3PKCert().getSerialNumber().getValue())
                .containsExactly(issuer.certificate().getSerialNumber());
        assertThat(cmpTransactionService.findByTransactionId(request.getHeader().getTransactionID().toString()))
                .singleElement()
                .satisfies(trx -> assertThat(trx.getCertificateUuid()).isEqualTo(leaf.getUuid()));
    }

    @Test
    void retainsTransaction_whenIssuedLeafValidationFailedWithoutChecks() throws Exception {
        // given
        issuedCertificate.setValidationStatus(CertificateValidationStatus.FAILED);
        issuedCertificate.setCertificateValidationResult(null);
        certificateRepository.saveAndFlush(issuedCertificate);
        PKIBody body = CmpTestUtil.createCrmfBody(CmpTestUtil.generateKeyPairEC(), 123456789L);
        PKIMessage request = CmpTestUtil.createMacBasedMessage("783", sharedSecret, body).toASN1Structure();
        given(pollFeature.pollCertificate(any(), any(), any(), any()))
                .willReturn(new PollResult.Reached(issuedCertificate));

        // when
        ThrowingCallable deliver = () -> testedHandler
                .handle(request, new Mobile3gppProfileContext(cmpProfileMacPrt, raProfile, request,
                        certificateKeyService, null, null));

        // then
        assertThatThrownBy(deliver)
                .isInstanceOf(CmpCrmfValidationException.class)
                .hasMessageContaining("Status: Failed");
        assertThat(cmpTransactionService.findByTransactionId(request.getHeader().getTransactionID().toString()))
                .singleElement()
                .satisfies(trx -> assertThat(trx.getCertificateUuid()).isEqualTo(issuedCertificate.getUuid()));
    }

    @Test
    void test_handle_ir_3gpp_signature_protection() throws Exception {
        String trxId = "777";
        KeyPair keyPair = CmpTestUtil.generateKeyPairEC();

        PKIBody body = CmpTestUtil.createCrmfBody(keyPair, 123456789L);
        PKIMessage request = CmpTestUtil
                .createSignatureBasedMessage(trxId, keyPair.getPrivate(), body)
                .toASN1Structure();

        // -- issue of certificate is mocked
        given(pollFeature.pollCertificate(any(), any(), any(), any()))
                .willReturn(new PollResult.Reached(issuedCertificate));

        PKIMessage response = testedHandler
                .handle(request, new Mobile3gppProfileContext(cmpProfileSigPrt, raProfile, request,
                        certificateKeyService, null, null));

        assertNotNull(response);
        assertEquals(PKIBody.TYPE_INIT_REP, response.getBody().getType());
        assertEquals(new DEROctetString(trxId.getBytes()).toString(),
                response.getHeader().getTransactionID().toString());
        assertInstanceOf(CertRepMessage.class, response.getBody().getContent());
        assertTrue(response.getExtraCerts().length > 0);

        // (2) check certificate (found by serial number) and its state
        CertRepMessage responseBody = (CertRepMessage) response.getBody().getContent();
        CMPCertificate responseCert = responseBody.getResponse()[0]
                .getCertifiedKeyPair()
                .getCertOrEncCert()
                .getCertificate();
        String serialNumber = responseCert.getX509v3PKCert().getSerialNumber().getValue().toString(16);

        assertEquals(issuedCertificate.getSerialNumber(), serialNumber, "serial number of certificate are not equals");
        Optional<Certificate> certificate = certificateRepository.findBySerialNumberIgnoreCase(serialNumber);
        assertFalse(certificate.isEmpty(), "certificate has not been stored in ILM database");
        assertEquals(CertificateState.ISSUED, certificate.get().getState(),
                "certificate is not expected(=ISSUED) state");// CertificateState.ISSUED

        // (3) check transaction (found by serial number - same as related with cert) and its state
        cmpTransactionService
                .findByTransactionIdAndCertificateSerialNumber(transactionId, serialNumber)
                .ifPresent(cmpTransaction -> assertEquals(CmpTransactionState.CERT_ISSUED, cmpTransaction.getState()));
    }

    @Test
    void test_handle_ir_3gpp_mac_protection() throws Exception {
        // -- WHEN --
        String trxId = "779";
        KeyPair keyPair = CmpTestUtil.generateKeyPairEC();

        PKIBody body = CmpTestUtil.createCrmfBody(keyPair, 123456789L);
        PKIMessage request = CmpTestUtil.createMacBasedMessage(trxId, sharedSecret, body).toASN1Structure();

        // -- issue of certificate is mocked
        given(pollFeature.pollCertificate(any(), any(), any(), any()))
                .willReturn(new PollResult.Reached(issuedCertificate));

        // -- test handling of message
        PKIMessage response = testedHandler
                .handle(request, new Mobile3gppProfileContext(cmpProfileMacPrt, raProfile, request,
                        certificateKeyService, null, null));
        // -- THEN --
        // (1) check structure: type, transactionId(trxId) and content (type)
        assertEquals(PKIBody.TYPE_INIT_REP, response.getBody().getType());
        assertEquals(new DEROctetString(trxId.getBytes()).toString(),
                response.getHeader().getTransactionID().toString());
        assertInstanceOf(CertRepMessage.class, response.getBody().getContent());

        // (2) check certificate (found by serial number) and its state
        CertRepMessage responseBody = (CertRepMessage) response.getBody().getContent();
        CMPCertificate responseCert = responseBody.getResponse()[0]
                .getCertifiedKeyPair()
                .getCertOrEncCert()
                .getCertificate();
        String serialNumber = responseCert.getX509v3PKCert().getSerialNumber().getValue().toString(16);

        Optional<Certificate> certificate = certificateRepository.findBySerialNumberIgnoreCase(serialNumber);
        assertFalse(certificate.isEmpty());
        assertEquals(CertificateState.ISSUED, certificate.get().getState());

        // (3) check transaction (found by serial number - same as related with cert) and its state
        cmpTransactionService
                .findByTransactionIdAndCertificateSerialNumber(transactionId, serialNumber)
                .ifPresent(
                        cmpTransaction -> assertEquals(CmpTransactionState.CERT_CONFIRMED, cmpTransaction.getState()));
    }

    @Test
    void test_handle_ir_returnsWaitingIp_whenPollFeatureSignalsAsynchronousAcceptance() throws Exception {
        // When issuance is still pending after the poll budget, PollFeature returns
        // StillPending — the handler must initiate the polling exchange per RFC 4210
        // §5.3.22 with an ip carrying PKIStatus 'waiting' (not a bare pollRep, which
        // conformant clients reject as out-of-state), and persist a CmpTransaction so the
        // subsequent pollReq can be correlated back to the cert.
        String trxId = "780";
        KeyPair keyPair = CmpTestUtil.generateKeyPairEC();

        PKIBody body = CmpTestUtil.createCrmfBody(keyPair, 987654321L);
        PKIMessage request = CmpTestUtil
                .createSignatureBasedMessage(trxId, keyPair.getPrivate(), body)
                .toASN1Structure();

        // Asynchronous-acceptance signal: PollFeature returns StillPending when the cert
        // is still in PENDING_ISSUE / PENDING_REVOKE once the poll budget is exhausted.
        given(pollFeature.pollCertificate(any(), any(), any(), any()))
                .willReturn(new PollResult.StillPending(CertificateState.PENDING_ISSUE));

        PKIMessage response = testedHandler
                .handle(request, new Mobile3gppProfileContext(cmpProfileSigPrt, raProfile, request,
                        certificateKeyService, null, null));

        assertNotNull(response);
        assertEquals(PKIBody.TYPE_INIT_REP, response.getBody().getType(),
                "expected ip (waiting) response when PollFeature signals asynchronous acceptance");
        assertEquals(new DEROctetString(trxId.getBytes()).toString(),
                response.getHeader().getTransactionID().toString());
        CertRepMessage repMessage = assertInstanceOf(CertRepMessage.class, response.getBody().getContent());
        CertResponse certResponse = repMessage.getResponse()[0];
        assertEquals(PKIStatus.WAITING, certResponse.getStatus().getStatus().intValue(),
                "pending response must carry PKIStatus 'waiting'");
        assertNull(certResponse.getCertifiedKeyPair(), "pending response must not carry a certificate yet");
    }

    @Test
    void recordsTheSubmittedRequest_whenTheClientIsToldToWait() throws Exception {
        // given
        KeyPair keyPair = CmpTestUtil.generateKeyPairEC();
        PKIMessage request = CmpTestUtil
                .createSignatureBasedMessage("781", keyPair.getPrivate(),
                        CmpTestUtil.createCrmfBody(keyPair, 987654322L))
                .toASN1Structure();
        given(pollFeature.pollCertificate(any(), any(), any(), any()))
                .willReturn(new PollResult.StillPending(CertificateState.PENDING_APPROVAL));

        // when
        PKIMessage response = testedHandler
                .handle(request, new Mobile3gppProfileContext(cmpProfileSigPrt, raProfile, request,
                        certificateKeyService, null, null));

        // then
        CmpTransaction transaction = cmpTransactionService
                .findByTransactionId(response.getHeader().getTransactionID().toString())
                .getFirst();
        UUID submittedRequest = certificateRepository
                .findById(transaction.getCertificateUuid())
                .orElseThrow()
                .getCertificateRequestUuid();
        assertThat(submittedRequest).isNotNull();
        assertThat(transaction.getCertificateRequestUuid()).isEqualTo(submittedRequest);
    }

    /**
     * Asynchronous-cancel race: while the handler waits for ISSUED, a concurrent cancelPendingCertificateOperation
     * transitions the cert to FAILED. PollFeature reports Diverted; the handler must surface a clean
     * CmpCrmfValidationException naming the diverted state, not time out with a generic systemFailure.
     */
    @Test
    void test_handle_ir_throwsValidation_whenPollFeatureReportsDiverted() throws Exception {
        String trxId = "781";
        KeyPair keyPair = CmpTestUtil.generateKeyPairEC();
        PKIBody body = CmpTestUtil.createCrmfBody(keyPair, 11223344L);
        PKIMessage request = CmpTestUtil
                .createSignatureBasedMessage(trxId, keyPair.getPrivate(), body)
                .toASN1Structure();

        given(pollFeature.pollCertificate(any(), any(), any(), any()))
                .willReturn(new PollResult.Diverted(CertificateState.FAILED));

        CmpCrmfValidationException ex = assertThrows(CmpCrmfValidationException.class,
                () -> testedHandler
                        .handle(request, new Mobile3gppProfileContext(cmpProfileSigPrt, raProfile, request,
                                certificateKeyService, null, null)));
        assertTrue(ex.getMessage().contains("diverted") && ex.getMessage().contains("FAILED"),
                "expected CmpCrmfValidationException naming the diverted state, got: " + ex.getMessage());
    }

    // ----------------------------------------------------------------------------------------------------------
    // HELPER METHODS
    // ----------------------------------------------------------------------------------------------------------

    // -- entities
    private Certificate createSigningCertificateEntity(WireMockServer mockServer) {
        Connector connector = new Connector();
        connector.setName("signingCertConnector");
        connector.setUrl(LoopbackWireMock.url(mockServer));
        connector.setVersion(ConnectorVersion.V1);
        connector.setStatus(ConnectorStatus.CONNECTED);
        connector = connectorRepository.save(connector);

        TokenInstanceReference tokenInstanceReference = new TokenInstanceReference();
        tokenInstanceReference.setStatus(TokenInstanceStatus.CONNECTED);
        tokenInstanceReference.setTokenInstanceUuid(UUID.randomUUID().toString());
        tokenInstanceReference.setConnector(connector);
        tokenInstanceReferenceRepository.save(tokenInstanceReference);

        CryptographicKey key = new CryptographicKey();
        key.setUuid(UUID.randomUUID());
        key.setName("testKey");
        key.setDescription("initial description");
        key.setTokenInstanceReference(tokenInstanceReference);
        key = cryptographicKeyRepository.save(key);

        CryptographicKeyItem ckPrivateKey = new CryptographicKeyItem();
        ckPrivateKey.setKeyReferenceUuid(UUID.fromString("bb016fae-79b7-4284-9e77-950648dd9d26"));
        ckPrivateKey.setState(KeyState.ACTIVE);
        ckPrivateKey.setType(KeyType.PRIVATE_KEY);
        ckPrivateKey.setFingerprint("7d903217b49fcf947f9b45ba239d4236b99fb75baf7ede08ce53a55c06678f1e");
        ckPrivateKey.setEnabled(true);
        ckPrivateKey.setUsage(List.of(KeyUsage.SIGN));
        ckPrivateKey.setKey(key);
        ckPrivateKey.setKeyAlgorithm(KeyAlgorithm.ECDSA);
        cryptographicKeyItemRepository.save(ckPrivateKey);
        Set<CryptographicKeyItem> items = new HashSet<>();
        items.add((ckPrivateKey));
        key.setItems(items);
        key = cryptographicKeyRepository.save(key);
        cryptographicKeyRepository.flush();

        CertificateContent certificateContentSig = new CertificateContent();
        certificateContentSig.setFingerprint("20bfa83ea6a554a92313e62e7f897e71d8fd7406f0a80872defcce755245a63b");
        certificateContentSig
                .setContent(
                        "MIIEcjCCAlqgAwIBAgIUSRfTNEXeaZ+rtyTnaGLwRvzKv40wDQYJKoZIhvcNAQELBQAwQDEgMB4GA1UEAwwXRGVtb0NsaWVudFN1YkNBXzIzMDdSU0ExHDAaBgNVBAoMEzNLZXkgQ29tcGFueSBzLnIuby4wHhcNMjQwNDI5MTMwMTM2WhcNMjYwNDI5MTMwMTM1WjAcMRowGAYDVQQDDBF0ZXN0Y21wY2xpZW50Y2VydDB2MBAGByqGSM49AgEGBSuBBAAiA2IABAuHVkX5et+TLQ5yoHrU2j22IpoDPUFo7c+t01iXFjPXPGf3q5MDwAOp7y79QyXvDgzSo56NTrVzDg9EDSWwjAdVl2fj06QoMLXq7APSc3B15Gvw+pn0ME5Vkfw5T4DcL6OCATQwggEwMAwGA1UdEwEB/wQCMAAwHwYDVR0jBBgwFoAUlW9WiT+pb/3A1zDBt5df5ixKrx0wWAYIKwYBBQUHAQEETDBKMEgGCCsGAQUFBzAChjxodHRwOi8vcGtpLjNrZXkuY29tcGFueS9jYXMvZGVtby9kZW1vY2xpZW50c3ViY2FfMjMwN3JzYS5jcnQwEQYDVR0gBAowCDAGBgRVHSAAMBMGA1UdJQQMMAoGCCsGAQUFBwMCME4GA1UdHwRHMEUwQ6BBoD+GPWh0dHA6Ly9wa2kuM2tleS5jb21wYW55L2NybHMvZGVtby9kZW1vY2xpZW50c3ViY2FfMjMwN3JzYS5jcmwwHQYDVR0OBBYEFGHmdF5qP/gtNmU/iIT4N22jQbiJMA4GA1UdDwEB/wQEAwIFoDANBgkqhkiG9w0BAQsFAAOCAgEA03P8vQpq8wUB6bKpBtS43U+/T/wYUG1tq+2N0G16lZpXgFRAiBOe9ZrUov4iW+gIb8rRNmVcqgaeQtYn57AkC5oQp6tT1FdrEtx71B9EaMaSrGJwLfXypzEYyco4PBmHTadNJimFcIDA25Gp5hAHWDj6GeBUffUOb4PTR+ACBnHi/ApUxRPYCuqeeZZguOIlfy796SWSruCQN+zBQGjKpuCy795eSmaSfjl2h63uOzb+ulLhulHilWi9pk7nGTIbWd1m0LlLrhJQZcesMSlEx7yIkrrz5xCI1/rGu9BnpH5LH1b7TVExtsN3sZmeI10XTlVSLVt0WJTWB71O03QHSi+Fgb28msts2sZ6HSH2zyCxbtvqCZ4aXIfAKh9Cmg5xy6vG9isMtAHCK9m7fKDSnZ57qp6O2Et+zjEbQvOHdu8RHIbQIwHEdAEEUsMDKG7C+DrcZ+2AhK9fm2ToZX3Nt9t3H9BSnFKLfbpsXZsICftrlIFXoVSP+K3/DfLIF8gQQKLxdAiKnUJnGrnMQmy7moBo8LfMkA0MHLlKWwVvUHvNyv5cnhU4J2GSyC8T5aYVD1x/udv+B5xrjSbfbwLsWE2qC6XqThWcypJaSQBM2nzNi78Qnu/HLGsHPfiRBA4wqpG9gZ3qw3BT9nvNI452REqA6WNy4mzEbgpOp0WQkhE=");
        certificateContentSig = certificateContentRepository.save(certificateContentSig);

        X509CertificateEntity certificateSig = aCertificate()
                .withCertificateContent(certificateContentSig)
                .withSerialNumber(new BigInteger(10, new SecureRandom()).toString(16))
                .withUuid(UUID.randomUUID())
                .withKey(key)
                .withKeyUuid(key.getUuid())
                .build();
        certificateSig = certificateRepository.save(certificateSig);
        certificateContentSig.setCertificate(certificateSig);
        certificateContentRepository.save(certificateContentSig);
        return certificateSig;
    }

}
