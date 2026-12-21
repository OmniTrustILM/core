package com.otilm.core.integration.service;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.github.tomakehurst.wiremock.WireMockServer;
import com.github.tomakehurst.wiremock.client.WireMock;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSObjectJSON;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.Payload;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.AsymmetricJWK;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jose.util.Base64URL;
import com.otilm.api.exception.AcmeProblemDocumentException;
import com.otilm.api.exception.AlreadyExistException;
import com.otilm.api.exception.ConnectorException;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.model.client.connector.v2.ConnectorVersion;
import com.otilm.api.model.core.acme.Account;
import com.otilm.api.model.core.acme.AccountStatus;
import com.otilm.api.model.core.acme.Authorization;
import com.otilm.api.model.core.acme.AuthorizationStatus;
import com.otilm.api.model.core.acme.Challenge;
import com.otilm.api.model.core.acme.ChallengeStatus;
import com.otilm.api.model.core.acme.ChallengeType;
import com.otilm.api.model.core.acme.Directory;
import com.otilm.api.model.core.acme.Order;
import com.otilm.api.model.core.acme.OrderList;
import com.otilm.api.model.core.acme.OrderStatus;
import com.otilm.api.model.core.acme.Problem;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.certificate.CertificateOperation;
import com.otilm.api.model.core.certificate.CertificateState;
import com.otilm.api.model.core.certificate.CertificateValidationStatus;
import com.otilm.api.model.core.connector.ConnectorStatus;
import com.otilm.api.model.core.enums.CertificateProtocol;
import com.otilm.core.certificate.type.CertificateTypeHandlerRegistry;
import com.otilm.core.certificate.type.X509CertificateTypeHandler;
import com.otilm.core.dao.entity.AuthorityInstanceReference;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.entity.CertificateContent;
import com.otilm.core.dao.entity.CertificateProtocolAssociation;
import com.otilm.core.dao.entity.Connector;
import com.otilm.core.dao.entity.RaProfile;
import com.otilm.core.dao.entity.X509CertificateEntity;
import com.otilm.core.dao.entity.acme.AcmeAccount;
import com.otilm.core.dao.entity.acme.AcmeAuthorization;
import com.otilm.core.dao.entity.acme.AcmeChallenge;
import com.otilm.core.dao.entity.acme.AcmeOrder;
import com.otilm.core.dao.entity.acme.AcmeProfile;
import com.otilm.core.dao.repository.AcmeProfileRepository;
import com.otilm.core.dao.repository.AuthorityInstanceReferenceRepository;
import com.otilm.core.dao.repository.CertificateContentRepository;
import com.otilm.core.dao.repository.CertificateProtocolAssociationRepository;
import com.otilm.core.dao.repository.CertificateRepository;
import com.otilm.core.dao.repository.ConnectorRepository;
import com.otilm.core.dao.repository.RaProfileRepository;
import com.otilm.core.dao.repository.acme.AcmeAccountRepository;
import com.otilm.core.dao.repository.acme.AcmeAuthorizationRepository;
import com.otilm.core.dao.repository.acme.AcmeChallengeRepository;
import com.otilm.core.dao.repository.acme.AcmeNonceRepository;
import com.otilm.core.dao.repository.acme.AcmeOrderRepository;
import com.otilm.core.model.auth.ResourceAction;
import com.otilm.core.security.authz.SecuredParentUUID;
import com.otilm.core.security.authz.SecuredUUID;
import com.otilm.core.security.authz.opa.dto.OpaRequestedResource;
import com.otilm.core.security.authz.opa.dto.OpaResourceAccessResult;
import com.otilm.core.service.AcmeAccountExternalService;
import com.otilm.core.service.acme.AcmeConstants;
import com.otilm.core.service.acme.AcmeExternalService;
import com.otilm.core.service.acme.AcmeTestUtil;
import com.otilm.core.service.acme.ChallengeValidationResult;
import com.otilm.core.service.acme.impl.AcmeServiceImpl;
import com.otilm.core.service.v2.ClientOperationInternalService;
import com.otilm.core.service.v2.impl.ClientOperationServiceImpl;
import com.otilm.core.service.writer.AcmeChallengeWriter;
import com.otilm.core.service.writer.AcmeOrderWriter;
import com.otilm.core.util.AcmeCommonHelper;
import com.otilm.core.util.AcmePublicKeyProcessor;
import com.otilm.core.util.BaseSpringBootTest;
import com.otilm.core.util.CertificateTestUtil;
import com.otilm.core.util.CertificateUtil;
import com.otilm.core.util.LoopbackWireMock;
import com.otilm.core.util.seeders.EstRouteSeeder;
import jakarta.persistence.EntityManager;
import jakarta.persistence.EntityManagerFactory;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.KeyPair;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;
import java.security.SignatureException;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.security.spec.InvalidKeySpecException;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.Objects;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.function.Consumer;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import javax.naming.directory.Attributes;
import javax.naming.directory.BasicAttribute;
import javax.naming.directory.BasicAttributes;
import javax.naming.directory.InitialDirContext;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.bouncycastle.operator.OperatorCreationException;
import org.hibernate.engine.spi.SessionImplementor;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Named;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.ArgumentCaptor;
import org.mockito.MockedConstruction;
import org.mockito.MockedStatic;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.OptimisticLockingFailureException;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.orm.jpa.EntityManagerHolder;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import static com.otilm.core.util.RestrictedTypeHandlerFixtures.registryWithX509Lacking;
import static com.otilm.core.util.builders.CertificateBuilder.aCertificate;
import static com.otilm.core.util.builders.CertificateContentBuilder.aCertificateContent;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Named.named;
import static org.mockito.Mockito.CALLS_REAL_METHODS;
import static org.mockito.Mockito.any;
import static org.mockito.Mockito.anyString;
import static org.mockito.Mockito.argThat;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockConstruction;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

class AcmeServiceITest extends BaseSpringBootTest {

    private static final String BASE_URI = "https://localhost:8443/api/acme/";
    private static final String RA_BASE_URI = BASE_URI + "raProfiles/";
    private static final String ACME_PROFILE_NAME = "testAcmeProfile1";
    private static final String RA_PROFILE_NAME = "testRaProfile1";
    private static final String ACME_PROFILE_NAME_2 = "testAcmeProfile2";
    private static final String RA_PROFILE_NAME_2 = "testRaProfile2";
    private static final String STALE_DNS_VALIDATION_TOKEN = "f5R9M-KeH3NR4Yqq8J2EUN2ZjkjLWAUxC9gnZgR9B_4";
    private static final String NONCE_HEADER_CUSTOM_PARAM = "nonce";
    private static final String URL_HEADER_CUSTOM_PARAM = "url";
    private static final String ACME_ACCOUNT_ID_VALID = "RMAl70zrRrs";
    private static final String ACME_ACCOUNT_ID_INVALID = "invalidAccountId";
    private static final String OTHER_ACCOUNT_ID = "otherAccount";
    private static final String RA_REGISTERED_ACCOUNT_ID = "raRegisteredAccount";
    private static final String RA_REGISTERED_RA_PROFILE_NAME = "testRaProfile3";
    private static final String CERTIFICATE_ID_VALID = "certificateValid";
    private static final String AUTHORIZATION_ID_PENDING = "auth123";
    private static final String ORDER_ID_VALID = "order123";

    @Autowired
    private AcmeServiceImpl acmeServiceImpl;
    @Autowired
    private ClientOperationServiceImpl clientOperationServiceImpl;
    @Autowired
    private X509CertificateTypeHandler x509Handler;
    @Autowired
    private CertificateTypeHandlerRegistry typeHandlerRegistry;
    @Autowired
    private RaProfileRepository raProfileRepository;
    @Autowired
    private AuthorityInstanceReferenceRepository authorityInstanceReferenceRepository;
    @Autowired
    private ConnectorRepository connectorRepository;
    @Autowired
    private AcmeNonceRepository acmeNonceRepository;

    @Autowired
    private AcmeAccountRepository acmeAccountRepository;

    @Autowired
    private AcmeProfileRepository acmeProfileRepository;

    @Autowired
    private EstRouteSeeder estRouteSeeder;

    @Autowired
    private AcmeOrderRepository acmeOrderRepository;

    @Autowired
    private AcmeAuthorizationRepository acmeAuthorizationRepository;

    @Autowired
    private AcmeChallengeWriter acmeChallengeWriter;

    @Autowired
    private AcmeOrderWriter acmeOrderWriter;

    @Autowired
    private AcmeChallengeRepository acmeChallengeRepository;

    @Autowired
    private CertificateContentRepository certificateContentRepository;

    @Autowired
    private CertificateRepository certificateRepository;

    @Autowired
    private CertificateProtocolAssociationRepository certificateProtocolAssociationRepository;

    @Autowired
    private AcmeExternalService acmeService;

    @Autowired
    private AcmeAccountExternalService acmeAccountService;

    @Autowired
    private EntityManagerFactory entityManagerFactory;

    private JWSSigner rsa2048Signer;
    private RSAKey rsa2048PublicJWK;
    private JWSSigner newRsa2048Signer;
    private RSAKey newRsa2048PublicJWK;
    private String b64UrlCertificate;
    private String nonAcmeB64UrlCertificate;
    private Certificate certificate;
    private AcmeOrder order1;
    WireMockServer mockServer;

    @BeforeEach
    void setUp() throws JOSEException, NoSuchAlgorithmException, CertificateException, SignatureException,
            InvalidKeyException, NoSuchProviderException, OperatorCreationException {
        // prepare mock server
        mockServer = new WireMockServer(LoopbackWireMock.options());
        mockServer.start();

        mockAcmeRolePermissions();

        WireMock.configureFor(LoopbackWireMock.HOST, mockServer.port());

        mockServer
                .stubFor(WireMock
                        .post(WireMock
                                .urlPathMatching(
                                        "/v2/authorityProvider/authorities/[^/]+/certificates/revoke/attributes/validate"))
                        .willReturn(WireMock.okJson("true")));

        mockServer
                .stubFor(WireMock
                        .get(WireMock
                                .urlPathMatching(
                                        "/v2/authorityProvider/authorities/[^/]+/certificates/revoke/attributes"))
                        .willReturn(WireMock.okJson("[]")));

        RSAKey rsa2048JWK = new RSAKeyGenerator(2048).generate();
        rsa2048PublicJWK = rsa2048JWK.toPublicJWK();
        rsa2048Signer = new RSASSASigner(rsa2048JWK);

        RSAKey newRsa2048JWK = new RSAKeyGenerator(2048).generate();
        newRsa2048PublicJWK = newRsa2048JWK.toPublicJWK();
        newRsa2048Signer = new RSASSASigner(newRsa2048JWK);

        KeyPair keyPair = rsa2048JWK.toKeyPair();
        X509Certificate x509Certificate = CertificateTestUtil.generateRandomX509Certificate(keyPair);
        String b64Certificate = Base64.getEncoder().encodeToString(x509Certificate.getEncoded());
        b64UrlCertificate = Base64.getUrlEncoder().encodeToString(x509Certificate.getEncoded());

        Connector connector = new Connector();
        connector.setUrl(LoopbackWireMock.url(mockServer));
        connector.setVersion(ConnectorVersion.V1);
        connector.setStatus(ConnectorStatus.CONNECTED);
        connector = connectorRepository.save(connector);

        AuthorityInstanceReference authorityInstanceReference = new AuthorityInstanceReference();
        authorityInstanceReference.setAuthorityInstanceUuid("1l");
        authorityInstanceReference.setConnector(connector);
        authorityInstanceReference = authorityInstanceReferenceRepository.save(authorityInstanceReference);

        RaProfile raProfile = new RaProfile();
        raProfile.setEnabled(true);
        raProfile.setName(RA_PROFILE_NAME);
        raProfile.setAuthorityInstanceReference(authorityInstanceReference);
        raProfile = raProfileRepository.save(raProfile);

        RaProfile raProfile2 = new RaProfile();
        raProfile2.setEnabled(true);
        raProfile2.setName(RA_PROFILE_NAME_2);
        raProfile2.setAuthorityInstanceReference(authorityInstanceReference);
        raProfileRepository.save(raProfile2);

        CertificateContent certificateContent = new CertificateContent();
        certificateContent.setContent(b64Certificate);
        certificateContent = certificateContentRepository.save(certificateContent);

        certificate = aCertificate().build();
        certificate.setCertificateContent(certificateContent);
        certificate.setFingerprint(CertificateUtil.getThumbprint(x509Certificate));
        certificate.setState(CertificateState.ISSUED);
        certificate.setValidationStatus(CertificateValidationStatus.VALID);
        certificate.setRaProfile(raProfile);
        certificate = certificateRepository.save(certificate);

        certificateContent.setCertificate(certificate);
        certificateContentRepository.save(certificateContent);

        AcmeProfile acmeProfile = new AcmeProfile();
        acmeProfile.setRaProfile(raProfile);
        acmeProfile.setWebsite("sample website");
        acmeProfile.setTermsOfServiceUrl("sample terms");
        acmeProfile.setValidity(30);
        acmeProfile.setRetryInterval(30);
        acmeProfile.setDescription("sample description");
        acmeProfile.setName(ACME_PROFILE_NAME);
        acmeProfile.setDnsResolverPort("53");
        acmeProfile.setDnsResolverIp("localhost");
        acmeProfile.setTermsOfServiceChangeUrl("change url");
        acmeProfile.setEnabled(true);
        acmeProfile.setDisableNewOrders(false);
        acmeProfile.setRequireContact(true);
        acmeProfileRepository.save(acmeProfile);

        raProfile.setAcmeProfile(acmeProfile);
        raProfileRepository.save(raProfile);

        AcmeProfile acmeProfile2 = new AcmeProfile();
        acmeProfile2.setRaProfile(raProfile2);
        acmeProfile2.setWebsite("sample website");
        acmeProfile2.setTermsOfServiceUrl("sample terms");
        acmeProfile2.setValidity(30);
        acmeProfile2.setRetryInterval(30);
        acmeProfile2.setDescription("sample description");
        acmeProfile2.setName(ACME_PROFILE_NAME_2);
        acmeProfile2.setDnsResolverPort("53");
        acmeProfile2.setDnsResolverIp("localhost");
        acmeProfile2.setTermsOfServiceChangeUrl("change url");
        acmeProfile2.setEnabled(true);
        acmeProfile2.setDisableNewOrders(false);
        acmeProfile2.setRequireContact(true);
        acmeProfileRepository.save(acmeProfile2);

        raProfile2.setAcmeProfile(acmeProfile2);
        raProfileRepository.save(raProfile2);

        AcmeAccount acmeAccount = new AcmeAccount();
        acmeAccount.setStatus(AccountStatus.VALID);
        acmeAccount.setEnabled(true);
        acmeAccount.setAccountId(ACME_ACCOUNT_ID_VALID);
        acmeAccount.setTermsOfServiceAgreed(true);
        acmeAccount.setAcmeProfile(acmeProfile);
        acmeAccount.setRaProfile(raProfile);
        acmeAccount.setPublicKey(Base64.getEncoder().encodeToString(rsa2048JWK.toPublicKey().getEncoded()));
        acmeAccountRepository.save(acmeAccount);

        order1 = new AcmeOrder();
        order1.setOrderId(ORDER_ID_VALID);
        order1.setStatus(OrderStatus.VALID);
        order1.setAcmeAccount(acmeAccount);
        order1.setCertificateReference(certificate);
        order1.setCertificateReferenceUuid(certificate.getUuid());
        acmeOrderRepository.save(order1);

        AcmeAuthorization authorization1 = new AcmeAuthorization();
        authorization1.setAuthorizationId(AUTHORIZATION_ID_PENDING);
        authorization1.setStatus(AuthorizationStatus.PENDING);
        authorization1.setWildcard(false);
        authorization1.setOrderUuid(order1.getUuid());
        acmeAuthorizationRepository.save(authorization1);

        AcmeChallenge challenge2 = new AcmeChallenge();
        challenge2.setChallengeId("challenge123");
        challenge2.setStatus(ChallengeStatus.VALID);
        challenge2.setType(ChallengeType.HTTP01);
        challenge2.setToken("122324");
        challenge2.setAuthorizationUuid(authorization1.getUuid());
        acmeChallengeRepository.save(challenge2);

        // associate certificate with ACME protocol association
        CertificateProtocolAssociation certificateProtocolAssociation = new CertificateProtocolAssociation();
        certificateProtocolAssociation.setCertificate(certificate);
        certificateProtocolAssociation.setProtocol(CertificateProtocol.ACME);
        certificateProtocolAssociation.setProtocolProfileUuid(acmeProfile.getUuid());
        certificateProtocolAssociation.setAdditionalProtocolUuid(acmeAccount.getUuid());
        certificateProtocolAssociationRepository.save(certificateProtocolAssociation);

        certificate.setProtocolAssociation(certificateProtocolAssociation);
        certificateRepository.save(certificate);

        // create certificate without ACME protocol association
        X509Certificate nonAcmeX509Certificate = CertificateTestUtil.generateRandomX509Certificate(keyPair);
        String nonAcmeB64Certificate = Base64.getEncoder().encodeToString(nonAcmeX509Certificate.getEncoded());
        nonAcmeB64UrlCertificate = Base64.getUrlEncoder().encodeToString(nonAcmeX509Certificate.getEncoded());

        CertificateContent nonAcmeCertificateContent = new CertificateContent();
        nonAcmeCertificateContent.setContent(nonAcmeB64Certificate);
        nonAcmeCertificateContent = certificateContentRepository.save(nonAcmeCertificateContent);

        X509CertificateEntity nonAcmeCertificate = aCertificate()
                .withCertificateContent(nonAcmeCertificateContent)
                .withFingerprint(CertificateUtil.getThumbprint(nonAcmeX509Certificate))
                .withState(CertificateState.ISSUED)
                .withValidationStatus(CertificateValidationStatus.VALID)
                .withRaProfile(raProfile)
                .build();
        nonAcmeCertificate = certificateRepository.save(nonAcmeCertificate);

        nonAcmeCertificateContent.setCertificate(nonAcmeCertificate);
        certificateContentRepository.save(nonAcmeCertificateContent);
    }

    private void mockAcmeRolePermissions() {
        OpaResourceAccessResult resourceAccessAllowed = new OpaResourceAccessResult(true,
                List.of("AllResourcesAllowed"));
        OpaResourceAccessResult resourceAccessNotAllowed = new OpaResourceAccessResult(false, List.of());

        // By default, reject all
        when(opaClient.checkResourceAccess(any(), any(), any(), any())).thenReturn(resourceAccessNotAllowed);

        // allow all ACME account actions
        when(opaClient
                .checkResourceAccess(any(),
                        argThat(req -> req != null && req.getProperties().containsKey(Resource.ACME_ACCOUNT.getCode())),
                        any(), any()))
                .thenReturn(resourceAccessAllowed);

        // allow all ACME Profile detail and list
        when(opaClient
                .checkResourceAccess(any(),
                        argThat(req -> isRequestForResourceAction(req, Resource.ACME_PROFILE, ResourceAction.LIST)),
                        any(), any()))
                .thenReturn(resourceAccessAllowed);

        when(opaClient
                .checkResourceAccess(any(),
                        argThat(req -> isRequestForResourceAction(req, Resource.ACME_PROFILE, ResourceAction.DETAIL)),
                        any(), any()))
                .thenReturn(resourceAccessAllowed);

        // Allow attribute members
        when(opaClient
                .checkResourceAccess(any(),
                        argThat(req -> isRequestForResourceAction(req, Resource.ATTRIBUTE, ResourceAction.MEMBERS)),
                        any(), any()))
                .thenReturn(resourceAccessAllowed);

        // Allow authorities detail, list and members
        when(opaClient
                .checkResourceAccess(any(),
                        argThat(req -> isRequestForResourceAction(req, Resource.AUTHORITY, ResourceAction.LIST)), any(),
                        any()))
                .thenReturn(resourceAccessAllowed);

        when(opaClient
                .checkResourceAccess(any(),
                        argThat(req -> isRequestForResourceAction(req, Resource.AUTHORITY, ResourceAction.DETAIL)),
                        any(), any()))
                .thenReturn(resourceAccessAllowed);

        when(opaClient
                .checkResourceAccess(any(),
                        argThat(req -> isRequestForResourceAction(req, Resource.AUTHORITY, ResourceAction.MEMBERS)),
                        any(), any()))
                .thenReturn(resourceAccessAllowed);

        // Allow certificates create, detail, issue, list, renew, revoke, update
        when(opaClient
                .checkResourceAccess(any(),
                        argThat(req -> isRequestForResourceAction(req, Resource.CERTIFICATE, ResourceAction.LIST)),
                        any(), any()))
                .thenReturn(resourceAccessAllowed);

        when(opaClient
                .checkResourceAccess(any(),
                        argThat(req -> isRequestForResourceAction(req, Resource.CERTIFICATE, ResourceAction.CREATE)),
                        any(), any()))
                .thenReturn(resourceAccessAllowed);

        when(opaClient
                .checkResourceAccess(any(),
                        argThat(req -> isRequestForResourceAction(req, Resource.CERTIFICATE, ResourceAction.DETAIL)),
                        any(), any()))
                .thenReturn(resourceAccessAllowed);

        when(opaClient
                .checkResourceAccess(any(),
                        argThat(req -> isRequestForResourceAction(req, Resource.CERTIFICATE, ResourceAction.RENEW)),
                        any(), any()))
                .thenReturn(resourceAccessAllowed);

        when(opaClient
                .checkResourceAccess(any(),
                        argThat(req -> isRequestForResourceAction(req, Resource.CERTIFICATE, ResourceAction.REVOKE)),
                        any(), any()))
                .thenReturn(resourceAccessAllowed);

        when(opaClient
                .checkResourceAccess(any(),
                        argThat(req -> isRequestForResourceAction(req, Resource.CERTIFICATE, ResourceAction.UPDATE)),
                        any(), any()))
                .thenReturn(resourceAccessAllowed);

        // Allow RA Profiles detail, list and members
        when(opaClient
                .checkResourceAccess(any(),
                        argThat(req -> isRequestForResourceAction(req, Resource.RA_PROFILE, ResourceAction.LIST)),
                        any(), any()))
                .thenReturn(resourceAccessAllowed);

        when(opaClient
                .checkResourceAccess(any(),
                        argThat(req -> isRequestForResourceAction(req, Resource.RA_PROFILE, ResourceAction.DETAIL)),
                        any(), any()))
                .thenReturn(resourceAccessAllowed);

        when(opaClient
                .checkResourceAccess(any(),
                        argThat(req -> isRequestForResourceAction(req, Resource.RA_PROFILE, ResourceAction.MEMBERS)),
                        any(), any()))
                .thenReturn(resourceAccessAllowed);

    }

    private static boolean isRequestForResourceAction(OpaRequestedResource requestedResource, Resource resource,
            ResourceAction resourceAction) {
        return requestedResource != null && requestedResource.getProperties() != null
                && (requestedResource.getProperties().containsKey("name")
                        && requestedResource.getProperties().get("name").equals(resource.getCode()))
                && (requestedResource.getProperties().containsKey("action")
                        && requestedResource.getProperties().get("action").equals(resourceAction.getCode()));
    }

    @AfterEach
    void tearDown() {
        mockServer.stop();
        acmeServiceImpl.setClientOperationService(clientOperationServiceImpl);
    }

    @Test
    void testGetDirectory() throws AcmeProblemDocumentException, NotFoundException {
        URI requestUri = URI.create(BASE_URI + ACME_PROFILE_NAME + "/directory");
        ResponseEntity<Directory> directory = acmeService.getDirectory(ACME_PROFILE_NAME, requestUri, false);
        assertGetDirectory(directory);
    }

    @Test
    void testGetDirectory_raProfileBased() throws AcmeProblemDocumentException, NotFoundException {
        URI requestUri = URI.create(RA_BASE_URI + RA_PROFILE_NAME + "/directory");
        ResponseEntity<Directory> directory = acmeService.getDirectory(RA_PROFILE_NAME, requestUri, true);
        assertGetDirectory(directory);
    }

    private void assertGetDirectory(ResponseEntity<Directory> response) {
        Assertions.assertNotNull(response);
        // status code is 200
        Assertions.assertEquals(200, response.getStatusCode().value());

        Assertions.assertTrue(Objects.requireNonNull(response.getBody()).getNewOrder().endsWith("/new-order"));
        Assertions.assertTrue(response.getBody().getKeyChange().endsWith("/key-change"));
        Assertions.assertTrue(response.getBody().getNewAccount().endsWith("/new-account"));
        Assertions.assertTrue(response.getBody().getNewNonce().endsWith("/new-nonce"));
        Assertions.assertTrue(response.getBody().getRevokeCert().endsWith("/revoke-cert"));
    }

    @Test
    void testGetNonce() {
        URI requestUri = URI.create(BASE_URI + ACME_PROFILE_NAME + "/new-nonce");
        ResponseEntity<?> response = acmeService.getNonce(ACME_PROFILE_NAME, true, requestUri, false);
        assertGetNonce(response);
    }

    @Test
    void testGetNonce_raProfileBased() {
        URI requestUri = URI.create(RA_BASE_URI + RA_PROFILE_NAME + "/new-nonce");
        ResponseEntity<?> response = acmeService.getNonce(RA_PROFILE_NAME, true, requestUri, true);
        assertGetNonce(response);
    }

    private void assertGetNonce(ResponseEntity<?> response) {
        // status code is 200
        Assertions.assertEquals(HttpStatus.OK, response.getStatusCode());
        // Nonce header is present
        Assertions.assertNotNull(response.getHeaders().get(AcmeConstants.NONCE_HEADER_NAME));
    }

    @Test
    void testNewAccount_acmeProfileBased_withExistingKey()
            throws AcmeProblemDocumentException, NotFoundException, URISyntaxException, JOSEException {
        URI requestUri = new URI(BASE_URI + ACME_PROFILE_NAME + "/new-account");
        ResponseEntity<Account> account = acmeService
                .newAccount(ACME_PROFILE_NAME, buildNewAccountRequestJSON_withExistingKey(requestUri), requestUri,
                        false);
        assertNewAccount(account);
    }

    @Test
    void testNewAccount_raProfileBased_withExistingKey()
            throws AcmeProblemDocumentException, NotFoundException, URISyntaxException, JOSEException {
        URI requestUri = new URI(RA_BASE_URI + RA_PROFILE_NAME + "/new-account");
        ResponseEntity<Account> account = acmeService
                .newAccount(RA_PROFILE_NAME, buildNewAccountRequestJSON_withExistingKey(requestUri), requestUri, true);
        assertNewAccount(account);
    }

    @Test
    void testNewAccount_acmeProfileBased_withNewKey()
            throws AcmeProblemDocumentException, NotFoundException, URISyntaxException, JOSEException {
        URI requestUri = new URI(BASE_URI + ACME_PROFILE_NAME + "/new-account");
        ResponseEntity<Account> account = acmeService
                .newAccount(ACME_PROFILE_NAME, buildNewAccountRequestJSON_withNewKey(requestUri), requestUri, false);
        assertNewAccount(account);
    }

    @Test
    void testNewAccount_raProfileBased_withNewKey()
            throws AcmeProblemDocumentException, NotFoundException, URISyntaxException, JOSEException {
        URI requestUri = new URI(RA_BASE_URI + RA_PROFILE_NAME + "/new-account");
        ResponseEntity<Account> account = acmeService
                .newAccount(RA_PROFILE_NAME, buildNewAccountRequestJSON_withNewKey(requestUri), requestUri, true);
        assertNewAccount(account);
    }

    private String buildNewAccountRequestJSON_withExistingKey(URI requestUri) throws JOSEException {
        JWSObjectJSON jwsObjectJSON = new JWSObjectJSON(new Payload(
                "{\"contact\":[\"mailto:test.test@test\"],\"termsOfServiceAgreed\":true, \"status\": \"deactivated\"}"));
        jwsObjectJSON
                .sign(new JWSHeader.Builder(JWSAlgorithm.RS256)
                        .jwk(rsa2048PublicJWK)
                        .customParam(NONCE_HEADER_CUSTOM_PARAM, AcmeTestUtil.saveFreshNonce(acmeNonceRepository))
                        .customParam(URL_HEADER_CUSTOM_PARAM, requestUri.toString())
                        .build(), rsa2048Signer);
        return jwsObjectJSON.serializeFlattened();
    }

    private String buildNewAccountRequestJSON_withNewKey(URI requestUri) throws JOSEException {
        JWSObjectJSON jwsObjectJSON = new JWSObjectJSON(new Payload(
                "{\"contact\":[\"mailto:test.test@test\"],\"termsOfServiceAgreed\":true, \"status\": \"deactivated\"}"));
        jwsObjectJSON
                .sign(new JWSHeader.Builder(JWSAlgorithm.RS256)
                        .jwk(newRsa2048PublicJWK)
                        .customParam(NONCE_HEADER_CUSTOM_PARAM, AcmeTestUtil.saveFreshNonce(acmeNonceRepository))
                        .customParam(URL_HEADER_CUSTOM_PARAM, requestUri.toString())
                        .build(), newRsa2048Signer);
        return jwsObjectJSON.serializeFlattened();
    }

    private void assertNewAccount(ResponseEntity<Account> account) {
        // status code is 200
        Assertions.assertEquals(HttpStatus.CREATED, account.getStatusCode());

        Assertions.assertNotNull(account);
        Assertions.assertNotNull(account.getHeaders().getLocation());
        Assertions.assertEquals(AccountStatus.VALID, Objects.requireNonNull(account.getBody()).getStatus());
    }

    @Test
    void testNewAccount_fail() throws URISyntaxException {
        URI requestUri = new URI(BASE_URI + ACME_PROFILE_NAME + "/new-account");
        Assertions
                .assertThrows(AcmeProblemDocumentException.class, () -> acmeService
                        .newAccount(ACME_PROFILE_NAME, buildNewAccountRequestJSON_fail(), requestUri, false));
    }

    @Test
    void testNewAccount_fail_raProfileBased() throws URISyntaxException {
        URI requestUri = new URI(RA_BASE_URI + RA_PROFILE_NAME + "/new-account");
        Assertions
                .assertThrows(AcmeProblemDocumentException.class, () -> acmeService
                        .newAccount(RA_PROFILE_NAME, buildNewAccountRequestJSON_fail(), requestUri, true));
    }

    private String buildNewAccountRequestJSON_fail() throws JOSEException {
        JWSObjectJSON jwsObjectJSON = new JWSObjectJSON(new Payload("dfgdrtyufghgjghktyfghdtu"));
        jwsObjectJSON.sign(new JWSHeader.Builder(JWSAlgorithm.RS256).jwk(rsa2048PublicJWK).build(), rsa2048Signer);
        return jwsObjectJSON.serializeFlattened();
    }

    @Test
    void testOnlyReturnExistingAccount()
            throws URISyntaxException, JOSEException, AcmeProblemDocumentException, NotFoundException {
        URI requestUri = new URI(RA_BASE_URI + RA_PROFILE_NAME + "/new-account");
        ResponseEntity<Account> account = acmeService
                .newAccount(RA_PROFILE_NAME, buildOnlyReturnExistingAccountJSON(requestUri), requestUri, true);
        Assertions.assertEquals(HttpStatus.OK, account.getStatusCode());
        Assertions.assertNotNull(account);
        Assertions.assertEquals(AccountStatus.VALID, Objects.requireNonNull(account.getBody()).getStatus());
    }

    private String buildOnlyReturnExistingAccountJSON(URI requestUri) throws JOSEException {
        JWSObjectJSON jwsObjectJSON = new JWSObjectJSON(new Payload("{\"onlyReturnExisting\":true}"));
        jwsObjectJSON
                .sign(new JWSHeader.Builder(JWSAlgorithm.RS256)
                        .jwk(rsa2048PublicJWK)
                        .customParam(NONCE_HEADER_CUSTOM_PARAM, AcmeTestUtil.saveFreshNonce(acmeNonceRepository))
                        .customParam(URL_HEADER_CUSTOM_PARAM, requestUri.toString())
                        .build(), rsa2048Signer);
        return jwsObjectJSON.serializeFlattened();
    }

    @Test
    void testOnlyReturnExistingAccount_fail() throws URISyntaxException {
        URI requestUri = new URI(RA_BASE_URI + RA_PROFILE_NAME + "/new-account");
        Assertions
                .assertThrows(AcmeProblemDocumentException.class,
                        () -> acmeService
                                .newAccount(RA_PROFILE_NAME, buildOnlyReturnExistingAccountJSON_fail(requestUri),
                                        requestUri, true));
    }

    private String buildOnlyReturnExistingAccountJSON_fail(URI requestUri) throws JOSEException {
        JWSObjectJSON jwsObjectJSON = new JWSObjectJSON(new Payload("{\"onlyReturnExisting\":true}"));
        jwsObjectJSON
                .sign(new JWSHeader.Builder(JWSAlgorithm.RS256)
                        .jwk(newRsa2048PublicJWK)
                        .customParam(NONCE_HEADER_CUSTOM_PARAM, AcmeTestUtil.saveFreshNonce(acmeNonceRepository))
                        .customParam(URL_HEADER_CUSTOM_PARAM, requestUri.toString())
                        .build(), newRsa2048Signer);
        return jwsObjectJSON.serializeFlattened();
    }

    @Test
    void testNewAccountOnExisting_wrongConfiguration() throws URISyntaxException {
        URI requestUri = new URI(BASE_URI + ACME_PROFILE_NAME_2 + "/new-account");
        Assertions
                .assertThrows(AcmeProblemDocumentException.class,
                        () -> acmeService
                                .newAccount(ACME_PROFILE_NAME_2, buildNewAccountRequestJSON_withExistingKey(requestUri),
                                        requestUri, false));
    }

    @Test
    void testNewAccountOnExisting_wrongConfiguration_raProfileBased() throws URISyntaxException {
        URI requestUri = new URI(RA_BASE_URI + RA_PROFILE_NAME_2 + "/new-account");
        Assertions
                .assertThrows(AcmeProblemDocumentException.class,
                        () -> acmeService
                                .newAccount(RA_PROFILE_NAME_2, buildNewAccountRequestJSON_withExistingKey(requestUri),
                                        requestUri, true));
    }

    @Test
    void testNewOrder() throws JOSEException, URISyntaxException, AcmeProblemDocumentException, NotFoundException {
        URI requestUri = new URI(BASE_URI + ACME_PROFILE_NAME + "/new-order");
        ResponseEntity<Order> order = acmeService
                .newOrder(ACME_PROFILE_NAME, buildNewOrderRequestJSON(requestUri, BASE_URI + ACME_PROFILE_NAME),
                        requestUri, false);
        assertNewOrder(order);
    }

    @Test
    void testNewOrder_raProfileBased()
            throws JOSEException, URISyntaxException, AcmeProblemDocumentException, NotFoundException {
        URI requestUri = new URI(RA_BASE_URI + RA_PROFILE_NAME + "/new-order");
        ResponseEntity<Order> order = acmeService
                .newOrder(RA_PROFILE_NAME, buildNewOrderRequestJSON(requestUri, RA_BASE_URI + RA_PROFILE_NAME),
                        requestUri, true);
        assertNewOrder(order);
    }

    private void assertNewOrder(ResponseEntity<Order> order) {
        // status code is 201
        Assertions.assertEquals(HttpStatus.CREATED, order.getStatusCode());

        Assertions.assertNotNull(order.getBody());
        Assertions.assertEquals(OrderStatus.PENDING, order.getBody().getStatus());
        Assertions.assertEquals(1, order.getBody().getAuthorizations().size());
    }

    @Test
    void refusesNewOrder_whenAccountIsDisabled() throws Exception {
        // given
        URI requestUri = new URI(BASE_URI + ACME_PROFILE_NAME + "/new-order");
        String requestJson = buildNewOrderRequestJSON(requestUri, BASE_URI + ACME_PROFILE_NAME);
        long ordersBefore = acmeOrderRepository.count();
        setAccountEnabled(false);

        // when
        ThrowingCallable newOrder = () -> acmeService.newOrder(ACME_PROFILE_NAME, requestJson, requestUri, false);

        // then
        assertThatThrownBy(newOrder)
                .isInstanceOfSatisfying(AcmeProblemDocumentException.class, AcmeServiceITest::assertRefusedAsDisabled);
        assertThat(acmeOrderRepository.count()).isEqualTo(ordersBefore);
    }

    @Test
    void acceptsNewOrder_whenDisabledAccountIsEnabledAgain() throws Exception {
        // given
        URI requestUri = new URI(BASE_URI + ACME_PROFILE_NAME + "/new-order");
        String requestJson = buildNewOrderRequestJSON(requestUri, BASE_URI + ACME_PROFILE_NAME);
        setAccountEnabled(false);
        setAccountEnabled(true);

        // when
        ResponseEntity<Order> order = acmeService.newOrder(ACME_PROFILE_NAME, requestJson, requestUri, false);

        // then
        assertNewOrder(order);
    }

    @Test
    void refusesFinalize_whenAccountIsDisabled() {
        // given
        detachCertificateAndMakeReady(order1);
        setAccountEnabled(false);

        // when
        ThrowingCallable finalize = this::finalizeOrder1;

        // then
        assertThatThrownBy(finalize)
                .isInstanceOfSatisfying(AcmeProblemDocumentException.class, AcmeServiceITest::assertRefusedAsDisabled);
        assertThat(acmeOrderRepository.findByOrderId(ORDER_ID_VALID).orElseThrow().getStatus())
                .isEqualTo(OrderStatus.READY);
    }

    @Test
    void testNewOrder_Fail() throws URISyntaxException {
        URI requestUri = new URI(BASE_URI + ACME_PROFILE_NAME + "/new-order");
        Assertions
                .assertThrows(AcmeProblemDocumentException.class, () -> acmeService
                        .newOrder(ACME_PROFILE_NAME, buildNewOrderRequestJSON_fail(), requestUri, false));
    }

    @Test
    void testNewOrder_fail_raProfileBased() throws URISyntaxException {
        URI requestUri = new URI(RA_BASE_URI + RA_PROFILE_NAME + "/new-order");
        Assertions
                .assertThrows(AcmeProblemDocumentException.class,
                        () -> acmeService.newOrder(RA_PROFILE_NAME, buildNewOrderRequestJSON_fail(), requestUri, true));
    }

    private String buildNewOrderRequestJSON_fail() throws JOSEException {
        JWSObjectJSON jwsObjectJSON = new JWSObjectJSON(new Payload("dfgdrtyufghgjghktyfghdtu"));
        jwsObjectJSON.sign(new JWSHeader.Builder(JWSAlgorithm.RS256).build(), rsa2048Signer);
        return jwsObjectJSON.serializeFlattened();
    }

    @Test
    void storesRequestedValidity_whenTimestampsAreRfc3339() throws Exception {
        // given
        String baseUri = BASE_URI + ACME_PROFILE_NAME;
        URI requestUri = new URI(baseUri + "/new-order");
        var notBeforeTwoHoursEastOfUtc = "2026-11-05T12:00:00.123+02:00";
        var sameInstantInUtc = Instant.parse("2026-11-05T10:00:00.123Z");
        var notAfterInUtc = "2027-11-05T10:00:00Z";
        String requestJson = buildNewOrderRequestJSON(requestUri, baseUri,
                "{\"identifiers\":[{\"type\":\"dns\",\"value\":\"debian10.acme.local\"}],\"notBefore\":\""
                        + notBeforeTwoHoursEastOfUtc + "\",\"notAfter\":\"" + notAfterInUtc + "\"}");

        // when
        ResponseEntity<Order> order = acmeService.newOrder(ACME_PROFILE_NAME, requestJson, requestUri, false);

        // then
        String orderUrl = Objects.requireNonNull(order.getHeaders().getLocation()).toString();
        AcmeOrder stored = acmeOrderRepository
                .findByOrderId(orderUrl.substring(orderUrl.lastIndexOf('/') + 1))
                .orElseThrow();
        assertThat(stored.getNotBefore().toInstant()).isEqualTo(sameInstantInUtc);
        assertThat(stored.getNotAfter().toInstant()).isEqualTo(Instant.parse(notAfterInUtc));
    }

    @ParameterizedTest
    @MethodSource("notBeforeValuesThatAreNotTimestampsInRange")
    void refusesAsMalformedWithoutAddingAnOrder_whenNotBeforeIsNotTimestampInRange(String notBefore) throws Exception {
        // given
        String baseUri = BASE_URI + ACME_PROFILE_NAME;
        URI requestUri = new URI(baseUri + "/new-order");
        String requestJson = buildNewOrderRequestJSON(requestUri, baseUri,
                "{\"identifiers\":[{\"type\":\"dns\",\"value\":\"debian10.acme.local\"}],\"notBefore\":\"" + notBefore
                        + "\"}");
        long ordersBefore = acmeOrderRepository.count();

        // when
        ThrowingCallable newOrder = () -> acmeService.newOrder(ACME_PROFILE_NAME, requestJson, requestUri, false);

        // then
        assertThatThrownBy(newOrder).isInstanceOfSatisfying(AcmeProblemDocumentException.class, refused -> {
            assertThat(refused.getHttpStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST.value());
            assertThat(refused.getProblemDocument().getType()).isEqualTo(Problem.MALFORMED.getType());
            assertThat(refused.getProblemDocument().getDetail())
                    .isEqualTo("notBefore is not a supported RFC 3339 timestamp from 1970 to 9999");
        });
        assertThat(acmeOrderRepository.count()).isEqualTo(ordersBefore);
    }

    @Test
    void testGetAuthorization()
            throws AcmeProblemDocumentException, NotFoundException, URISyntaxException, JOSEException {
        String baseUri = BASE_URI + ACME_PROFILE_NAME;
        URI requestUri = new URI(baseUri + "/authz/" + AUTHORIZATION_ID_PENDING);
        ResponseEntity<Authorization> authorization = acmeService
                .getAuthorization(ACME_PROFILE_NAME, AUTHORIZATION_ID_PENDING,
                        buildGetAuthorizationRequestJSON(requestUri, baseUri), requestUri, false);
        assertGetAuthorization(authorization);
    }

    @Test
    void testGetAuthorization_raProfileBased()
            throws AcmeProblemDocumentException, NotFoundException, URISyntaxException, JOSEException {
        String baseUri = RA_BASE_URI + RA_PROFILE_NAME;
        URI requestUri = new URI(baseUri + "/authz/" + AUTHORIZATION_ID_PENDING);
        ResponseEntity<Authorization> authorization = acmeService
                .getAuthorization(RA_PROFILE_NAME, AUTHORIZATION_ID_PENDING,
                        buildGetAuthorizationRequestJSON(requestUri, baseUri), requestUri, true);
        assertGetAuthorization(authorization);
    }

    private String buildGetAuthorizationRequestJSON(URI requestUri, String baseUri) throws JOSEException {
        JWSObjectJSON jwsObjectJSON = new JWSObjectJSON(new Payload(""));
        jwsObjectJSON
                .sign(new JWSHeader.Builder(JWSAlgorithm.RS256)
                        .keyID(baseUri + "/acct/" + ACME_ACCOUNT_ID_VALID)
                        .customParam(NONCE_HEADER_CUSTOM_PARAM, AcmeTestUtil.saveFreshNonce(acmeNonceRepository))
                        .customParam(URL_HEADER_CUSTOM_PARAM, requestUri.toString())
                        .build(), rsa2048Signer);
        return jwsObjectJSON.serializeFlattened();
    }

    private void assertGetAuthorization(ResponseEntity<Authorization> authorization) {
        // status code is 200
        Assertions.assertEquals(HttpStatus.OK, authorization.getStatusCode());

        Assertions.assertNotNull(authorization);
        Assertions.assertEquals(1, Objects.requireNonNull(authorization.getBody()).getChallenges().size());
        // is pending
        Assertions.assertEquals(AuthorizationStatus.PENDING, authorization.getBody().getStatus());
    }

    @Test
    void countsAFailedOrder_whenFinalizingAnOrderWhoseCertificateFailed() {
        // given
        certificate.setState(CertificateState.FAILED);
        certificateRepository.save(certificate);
        order1.setStatus(OrderStatus.PENDING);
        acmeOrderRepository.save(order1);
        int failedOrdersBefore = failedOrders(order1);

        // when
        ThrowingCallable finalize = this::finalizeOrder1;

        // then
        assertThatThrownBy(finalize).isInstanceOf(AcmeProblemDocumentException.class);
        assertThat(failedOrders(order1)).isEqualTo(failedOrdersBefore + 1);
    }

    @Test
    void countsAValidOrder_whenFinalizingAnOrderWhoseCertificateWasIssued() {
        // given
        order1.setStatus(OrderStatus.PENDING);
        acmeOrderRepository.save(order1);
        int validOrdersBefore = validOrders(order1);

        // when
        ThrowingCallable finalize = this::finalizeOrder1;

        // then
        assertThatThrownBy(finalize).isInstanceOf(AcmeProblemDocumentException.class);
        assertThat(validOrders(order1)).isEqualTo(validOrdersBefore + 1);
    }

    @Test
    void countsAFailedOrder_whenTheCertificateRequestCannotBeSubmitted() throws Exception {
        // given — the connector serves no issue attributes, so the submission fails
        detachCertificateAndMakeReady(order1);
        int failedOrdersBefore = failedOrders(order1);

        // when
        finalizeOrder1();

        // then
        assertThat(failedOrders(order1)).isEqualTo(failedOrdersBefore + 1);
    }

    @Test
    void countsNoFailedOrder_whenTheCertificateRequestIsSubmitted() throws Exception {
        // given
        stubIssueAttributesForSubmission();
        detachCertificateAndMakeReady(order1);
        int failedOrdersBefore = failedOrders(order1);

        // when
        finalizeOrder1();

        // then
        assertThat(failedOrders(order1)).isEqualTo(failedOrdersBefore);
    }

    @Test
    void answersInvalidOrderWithTheAuthorityReason_whenTheCertificateFailedAtTheAuthority() throws Exception {
        // given
        var authorityReason = "CA refused the request: domain is on the deny list";
        endCertificateOfProcessingOrder1(CertificateState.FAILED);
        acmeOrderWriter.recordIssuanceFailure(certificate.getUuid(), authorityReason);

        // when
        ResponseEntity<Order> response = getOrder1();

        // then
        Order order = response.getBody();
        assertThat(order.getStatus()).isEqualTo(OrderStatus.INVALID);
        assertThat(order.getError().getType()).isEqualTo(Problem.SERVER_INTERNAL.getType());
        assertThat(order.getError().getDetail()).isEqualTo(authorityReason);
    }

    @ParameterizedTest
    @EnumSource(value = CertificateState.class, names = {"FAILED", "REJECTED"})
    void answersInvalidOrderWithAGenericReason_whenTheCertificateEndedUnissuedWithoutARecordedReason(
            CertificateState unissuedState) throws Exception {
        // given
        var genericReason = "The certificate was not issued";
        endCertificateOfProcessingOrder1(unissuedState);

        // when
        ResponseEntity<Order> response = getOrder1();

        // then
        Order order = response.getBody();
        assertThat(order.getStatus()).isEqualTo(OrderStatus.INVALID);
        assertThat(order.getError().getType()).isEqualTo(Problem.SERVER_INTERNAL.getType());
        assertThat(order.getError().getDetail()).isEqualTo(genericReason);
    }

    @Test
    void answersInvalidOrderWithAReason_whenTheCertificateRequestCannotBeSubmitted() throws Exception {
        // given — the connector serves no issue attributes, so the submission fails
        var submissionFailure = "The certificate request could not be submitted";
        detachCertificateAndMakeReady(order1);

        // when
        ResponseEntity<Order> response = finalizeOrder1();

        // then
        Order order = response.getBody();
        assertThat(order.getStatus()).isEqualTo(OrderStatus.INVALID);
        assertThat(order.getError().getType()).isEqualTo(Problem.SERVER_INTERNAL.getType());
        assertThat(order.getError().getDetail()).isEqualTo(submissionFailure);
    }

    @Test
    void answersAGenericReasonWithoutCountingAgain_whenTheOrderWasInvalidatedBeforeItKeptAReason() throws Exception {
        // given
        var genericReason = "The certificate was not issued";
        endCertificateOfProcessingOrder1(CertificateState.FAILED);
        order1.setStatus(OrderStatus.INVALID);
        acmeOrderRepository.save(order1);
        int failedOrdersBefore = failedOrders(order1);

        // when
        ResponseEntity<Order> response = getOrder1();

        // then
        assertThat(response.getBody().getError().getDetail()).isEqualTo(genericReason);
        assertThat(failedOrders(order1)).isEqualTo(failedOrdersBefore);
    }

    @Test
    void refusesFinalizeAsServerInternal_whenDefaultRaProfileHasNoAuthority() {
        // given
        detachCertificateAndMakeReady(order1);
        setDefaultRaProfileWithoutAuthority();

        // when
        ThrowingCallable finalize = this::finalizeOrder1;

        // then
        assertThatThrownBy(finalize).isInstanceOfSatisfying(AcmeProblemDocumentException.class, refused -> {
            assertThat(refused.getHttpStatusCode()).isEqualTo(HttpStatus.INTERNAL_SERVER_ERROR.value());
            assertThat(refused.getProblemDocument().getType()).isEqualTo(Problem.SERVER_INTERNAL.getType());
            assertThat(refused.getProblemDocument().getDetail())
                    .contains("does not have an authority with a connector");
        });
    }

    @Test
    void revokesCertificate_whenDefaultRaProfileHasNoAuthority() throws Exception {
        // given
        setDefaultRaProfileWithoutAuthority();
        String baseUri = BASE_URI + ACME_PROFILE_NAME;
        URI requestUri = new URI(baseUri + "/revoke-cert");
        String request = buildRevokeCertRequestJSON_withAccountKey(requestUri, baseUri, b64UrlCertificate);

        // when
        ResponseEntity<?> response = revokeInRequest(ACME_PROFILE_NAME, request, requestUri, false);

        // then
        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.OK);
    }

    @Test
    void answersInvalidOrderWithoutAnError_whenItsCertificateWasRevoked() throws Exception {
        // given
        endCertificateOfProcessingOrder1(CertificateState.REVOKED);

        // when
        ResponseEntity<Order> response = getOrder1();

        // then
        Order order = response.getBody();
        assertThat(order.getStatus()).isEqualTo(OrderStatus.INVALID);
        assertThat(order.getError()).isNull();
    }

    @Test
    void answersValidOrderWithoutAnError_whenTheCertificateWasIssued() throws Exception {
        // given — the seeded order is valid and its certificate issued

        // when
        ResponseEntity<Order> response = getOrder1();

        // then
        assertThat(response.getBody().getError()).isNull();
    }

    @Test
    void failsTheOrderWithoutLinkingTheCertificate_whenTheAccountMayNotReadIt() throws Exception {
        // given
        stubIssueAttributesForSubmission();
        when(opaClient
                .checkResourceAccess(any(),
                        argThat(req -> isRequestForResourceAction(req, Resource.CERTIFICATE, ResourceAction.DETAIL)),
                        any(), any()))
                .thenReturn(new OpaResourceAccessResult(false, List.of()));
        detachCertificateAndMakeReady(order1);

        // when
        ResponseEntity<Order> response = finalizeOrder1();

        // then
        assertThat(response.getBody().getStatus()).isEqualTo(OrderStatus.INVALID);
        assertThat(acmeOrderRepository.findByOrderId(ORDER_ID_VALID).orElseThrow().getCertificateReferenceUuid())
                .isNull();
    }

    @Test
    void keepsTheOrderProcessing_whenAReadOfTheCertificateIsRefusedOnceItIsLinked() throws Exception {
        // given
        stubIssueAttributesForSubmission();
        when(opaClient
                .checkResourceAccess(any(),
                        argThat(req -> isRequestForResourceAction(req, Resource.CERTIFICATE, ResourceAction.DETAIL)),
                        any(), any()))
                .thenAnswer(invocation -> new OpaResourceAccessResult(committedCertificateOf(ORDER_ID_VALID) == null,
                        List.of("AllResourcesAllowed")));
        detachCertificateAndMakeReady(order1);

        // when
        ResponseEntity<Order> response = finalizeOrder1();

        // then
        assertThat(response.getBody().getStatus()).isEqualTo(OrderStatus.PROCESSING);
        assertThat(acmeOrderRepository.findByOrderId(ORDER_ID_VALID).orElseThrow().getCertificateReferenceUuid())
                .isNotNull();
    }

    @Test
    void refusesAsBadCsrNamingTheOperation_whenTheTypeCannotBeEnrolledThroughAcme() {
        // given
        var unsupported = CertificateOperation.ENROLL_ACME;
        detachCertificateAndMakeReady(order1);
        clientOperationServiceImpl.setTypeHandlerRegistry(registryWithX509Lacking(x509Handler, unsupported));

        // when
        ThrowingCallable finalizeOrder = this::finalizeOrder1;

        // then
        try {
            assertThatThrownBy(finalizeOrder)
                    .isInstanceOfSatisfying(AcmeProblemDocumentException.class,
                            e -> assertThat(e.getProblemDocument().getType()).isEqualTo(Problem.BAD_CSR.getType()))
                    .hasMessageContaining(unsupported.getLabel());
        } finally {
            clientOperationServiceImpl.setTypeHandlerRegistry(typeHandlerRegistry);
        }
        AcmeOrder refused = acmeOrderRepository.findByOrderId(ORDER_ID_VALID).orElseThrow();
        assertThat(refused.getStatus()).isEqualTo(OrderStatus.INVALID);
        assertThat(refused.getErrorDetail()).contains(unsupported.getLabel());
    }

    @Test
    void refusesAsNotReady_whenFinalizingAValidOrderThroughTheRaProfileUrl() throws Exception {
        // given — the seeded order is already valid
        String baseUri = RA_BASE_URI + RA_PROFILE_NAME;
        URI requestUri = new URI(baseUri + "/order/" + ORDER_ID_VALID + "/finalize");
        String requestJson = buildFinalizeRequestJSON(requestUri, baseUri);

        // when
        ThrowingCallable finalize = () -> finalizeInRequest(RA_PROFILE_NAME, ORDER_ID_VALID, requestJson, requestUri,
                true);

        // then
        assertThatThrownBy(finalize)
                .isInstanceOfSatisfying(AcmeProblemDocumentException.class,
                        refused -> assertThat(refused.getProblemDocument().getType())
                                .isEqualTo(Problem.ORDER_NOT_READY.getType()));
    }

    /** Finalizes {@link #order1} through its ACME profile URL with the seeded CSR. */
    private ResponseEntity<Order> finalizeOrder1() throws Exception {
        String baseUri = BASE_URI + ACME_PROFILE_NAME;
        URI requestUri = new URI(baseUri + "/order/" + ORDER_ID_VALID + "/finalize");
        return finalizeInRequest(ACME_PROFILE_NAME, ORDER_ID_VALID, buildFinalizeRequestJSON(requestUri, baseUri),
                requestUri, false);
    }

    /**
     * The certificate the order references as committed, read on an EntityManager of its own: the request's one may
     * still hold the order as it read it before.
     */
    private UUID committedCertificateOf(String orderId) {
        EntityManager reader = entityManagerFactory.createEntityManager();
        try {
            return reader
                    .createQuery("SELECT o.certificateReferenceUuid FROM AcmeOrder o WHERE o.orderId = :orderId",
                            UUID.class)
                    .setParameter("orderId", orderId)
                    .getSingleResult();
        } finally {
            reader.close();
        }
    }

    private void stubIssueAttributesForSubmission() {
        mockServer
                .stubFor(WireMock
                        .post(WireMock
                                .urlPathMatching(
                                        "/v2/authorityProvider/authorities/[^/]+/certificates/issue/attributes/validate"))
                        .willReturn(WireMock.okJson("true")));
        mockServer
                .stubFor(WireMock
                        .get(WireMock
                                .urlPathMatching(
                                        "/v2/authorityProvider/authorities/[^/]+/certificates/issue/attributes"))
                        .willReturn(WireMock.okJson("[]")));
    }

    private void endCertificateOfProcessingOrder1(CertificateState finalState) {
        certificate.setState(finalState);
        certificateRepository.save(certificate);
        order1.setStatus(OrderStatus.PROCESSING);
        acmeOrderRepository.save(order1);
    }

    private ResponseEntity<Order> getOrder1() throws Exception {
        URI requestUri = URI.create(BASE_URI + ACME_PROFILE_NAME + "/order/" + ORDER_ID_VALID);
        return acmeService.getOrder(ACME_PROFILE_NAME, ORDER_ID_VALID, postAsGet(requestUri), requestUri, false);
    }

    private void setDefaultRaProfileWithoutAuthority() {
        AcmeProfile profile = acmeProfileRepository.findByName(ACME_PROFILE_NAME).orElseThrow();
        profile.setRaProfile(estRouteSeeder.seedRaProfileWithoutAuthority("raProfileWithoutAuthority"));
        acmeProfileRepository.save(profile);
    }

    private void detachCertificateAndMakeReady(AcmeOrder order) {
        order.setCertificateReference(null);
        order.setCertificateReferenceUuid(null);
        order.setStatus(OrderStatus.READY);
        acmeOrderRepository.save(order);
    }

    private String buildFinalizeRequestJSON(URI requestUri, String baseUri) throws JOSEException {
        JWSObjectJSON jwsObjectJSON = new JWSObjectJSON(new Payload(
                "{\"csr\":\"MIICdjCCAV4CAQIwADCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBALeJvx7JWbwzobWL74KyHz0FjPqt0R5iOaOxiYqpfMY-ZVhMBkS0FqnCBQzMn5BkHukdx7HsIMkJ-sM01HVHJaRpgpf1zeTyRQjY7ESDikRL_1Ekxi6Sgf5unzB35aP2EBxiAaomG610HjpqSfGtOzEf12hy4jkcC446TT8nE9dm6CBf7XAoq9vXxXRjnAgdkr62yIzanXedDwdcNyk5EiiRWQXwW-L5Pex5808ip2gmE5Al5SPUiv8eDCq02QVDJ8Ln4UPYkxL1b6RMlfEgKLsGEZX0e-FC0w_fiBN48zrvHxqM2fdU7Ae8pRDwUOClYOxDkrvDv60RGikLlQZ45FcCAwEAAaAxMC8GCSqGSIb3DQEJDjEiMCAwHgYDVR0RBBcwFYITZGViaWFuMTAuYWNtZS5sb2NhbDANBgkqhkiG9w0BAQsFAAOCAQEAHlO0ZuPuYEtplU0gEUj88Yi1MWkrElx0JoTk7qonRsufu_Y2P_u-RrkWOzM3VJ08lNz90L_mnc8NOONMl_WlYWBywbUMsGar4Y_1x0ySOEdp5fg87rxY1b2jbSL7tPe4OV7yAebdCEzzXXBi3Ay9NoJAhwNONjyRp92vqT5-MWMXQyZvdcUMM38l6aNc9jof3EluNbgO7nWSle6MQJJvlEYwXx7ZPvvgxMfrRa-Yc_aWS7w25MSAODKKwvIivGn5q_owfd5AozYp0pymiLLbvAWhYVWL_-bGvJ13xpyfNPnGJIdwcY8zgikYPyBfbRmPyKJLPI4QnWz8GsWGiaUgjA\"}"));
        jwsObjectJSON
                .sign(new JWSHeader.Builder(JWSAlgorithm.RS256)
                        .keyID(baseUri + "/acct/" + ACME_ACCOUNT_ID_VALID)
                        .customParam(NONCE_HEADER_CUSTOM_PARAM, AcmeTestUtil.saveFreshNonce(acmeNonceRepository))
                        .customParam(URL_HEADER_CUSTOM_PARAM, requestUri.toString())
                        .build(), rsa2048Signer);
        return jwsObjectJSON.serializeFlattened();
    }

    /**
     * Finalizes as one HTTP request does: an EntityManager stays bound to the thread throughout, as open-in-view binds
     * one.
     */
    private ResponseEntity<Order> finalizeInRequest(String acmeProfileName, String orderId, String requestJson,
            URI requestUri, boolean isRaProfileBased) throws AcmeProblemDocumentException, ConnectorException,
            JsonProcessingException, CertificateException, AlreadyExistException {
        EntityManager requestEntityManager = entityManagerFactory.createEntityManager();
        TransactionSynchronizationManager
                .bindResource(entityManagerFactory, new EntityManagerHolder(requestEntityManager));
        try {
            return acmeService.finalizeOrder(acmeProfileName, orderId, requestJson, requestUri, isRaProfileBased);
        } finally {
            TransactionSynchronizationManager.unbindResource(entityManagerFactory);
            requestEntityManager.close();
        }
    }

    @Test
    void refusesAsNotFound_whenAccountRevokesUnknownCertificate() throws Exception {
        // given
        String baseUri = BASE_URI + ACME_PROFILE_NAME;
        URI requestUri = new URI(baseUri + "/revoke-cert");
        String requestJson = buildRevokeCertRequestJSON_unknownCertificate(requestUri, baseUri);

        // when
        ThrowingCallable revoke = () -> revokeInRequest(ACME_PROFILE_NAME, requestJson, requestUri, false);

        // then
        assertThatThrownBy(revoke)
                .isInstanceOfSatisfying(AcmeProblemDocumentException.class, AcmeServiceITest::assertRefusedAsNotFound);
    }

    @Test
    void refusesAsNotFound_whenAccountRevokesUnknownCertificateThroughRaProfile() throws Exception {
        // given
        String baseUri = RA_BASE_URI + RA_PROFILE_NAME;
        URI requestUri = new URI(baseUri + "/revoke-cert");
        String requestJson = buildRevokeCertRequestJSON_unknownCertificate(requestUri, baseUri);

        // when
        ThrowingCallable revoke = () -> revokeInRequest(RA_PROFILE_NAME, requestJson, requestUri, true);

        // then
        assertThatThrownBy(revoke)
                .isInstanceOfSatisfying(AcmeProblemDocumentException.class, AcmeServiceITest::assertRefusedAsNotFound);
    }

    /**
     * A request signed with the key of the certificate needs no account, so anyone can send one. Parsing the
     * certificate builds its public key, which costs seconds for a large key, so Core finds the certificate in its
     * inventory first.
     */
    @Test
    void refusesWithoutParsingTheCertificate_whenKeyHolderRevokesUnknownCertificate() throws Exception {
        // given
        URI requestUri = new URI(BASE_URI + ACME_PROFILE_NAME + "/revoke-cert");
        RSAKey certificateKey = new RSAKeyGenerator(2048).generate();
        X509Certificate unknownCertificate = CertificateTestUtil
                .generateRandomX509Certificate(certificateKey.toKeyPair());
        String requestJson = buildRevokeCertRequestJSON(requestUri,
                Base64.getUrlEncoder().withoutPadding().encodeToString(unknownCertificate.getEncoded()),
                certificateKey.toPublicJWK(), new RSASSASigner(certificateKey));

        try (MockedStatic<CertificateUtil> certificates = mockStatic(CertificateUtil.class, CALLS_REAL_METHODS)) {
            // when
            ThrowingCallable revoke = () -> revokeInRequest(ACME_PROFILE_NAME, requestJson, requestUri, false);

            // then
            assertThatThrownBy(revoke)
                    .isInstanceOfSatisfying(AcmeProblemDocumentException.class,
                            AcmeServiceITest::assertRefusedAsNotFound);
            certificates.verify(() -> CertificateUtil.getX509Certificate(any(byte[].class)), never());
        }
    }

    @Test
    void refusesAsMalformedNamingTheOperation_whenTheTypeOfTheCertificateCannotBeRevoked() throws Exception {
        // given
        var unsupported = CertificateOperation.REVOKE;
        URI requestUri = new URI(BASE_URI + ACME_PROFILE_NAME + "/revoke-cert");
        String requestJson = buildRevokeCertRequestJSON_withPrivateKey(requestUri);
        acmeServiceImpl.setTypeHandlerRegistry(registryWithX509Lacking(x509Handler, unsupported));

        // when
        ThrowingCallable revoke = () -> revokeInRequest(ACME_PROFILE_NAME, requestJson, requestUri, false);

        // then
        try {
            assertThatThrownBy(revoke)
                    .isInstanceOfSatisfying(AcmeProblemDocumentException.class,
                            e -> assertThat(e.getProblemDocument().getType()).isEqualTo(Problem.MALFORMED.getType()))
                    .hasMessageContaining(unsupported.getLabel());
        } finally {
            acmeServiceImpl.setTypeHandlerRegistry(typeHandlerRegistry);
        }
    }

    @Test
    void throwsIllegalState_whenFingerprintCannotBeComputed() throws Exception {
        // given
        URI requestUri = new URI(BASE_URI + ACME_PROFILE_NAME + "/revoke-cert");
        String requestJson = buildRevokeCertRequestJSON_withPrivateKey(requestUri);
        var sha256Unavailable = new NoSuchAlgorithmException("SHA-256 MessageDigest not available");

        try (MockedStatic<CertificateUtil> certificates = mockStatic(CertificateUtil.class, CALLS_REAL_METHODS)) {
            certificates.when(() -> CertificateUtil.getThumbprint(any(byte[].class))).thenThrow(sha256Unavailable);

            // when
            ThrowingCallable revoke = () -> revokeInRequest(ACME_PROFILE_NAME, requestJson, requestUri, false);

            // then
            assertThatThrownBy(revoke)
                    .isInstanceOfSatisfying(IllegalStateException.class,
                            thrown -> assertThat(thrown.getCause()).isSameAs(sha256Unavailable));
        }
    }

    /**
     * A request that names no account proves only the key in its JWS header, so its signature has to verify with that
     * key. A certificate is public, and its key alone would otherwise let anyone revoke it.
     */
    @Test
    void refusesAsUnauthorizedWithoutContactingTheAuthority_whenRevocationIsNotSignedByItsKey() throws Exception {
        // given
        URI requestUri = new URI(BASE_URI + ACME_PROFILE_NAME + "/revoke-cert");
        String requestSignedByAnotherKey = buildRevokeCertRequestJSON(requestUri, b64UrlCertificate, rsa2048PublicJWK,
                newRsa2048Signer);

        // when
        ThrowingCallable revoke = () -> revokeInRequest(ACME_PROFILE_NAME, requestSignedByAnotherKey, requestUri,
                false);

        // then
        assertThatThrownBy(revoke)
                .isInstanceOfSatisfying(AcmeProblemDocumentException.class,
                        AcmeServiceITest::assertRefusedAsUnauthorized);
        assertThat(mockServer.getAllServeEvents()).isEmpty();
    }

    @Test
    void refusesAsUnauthorizedWithoutCreatingAnAccount_whenNewAccountIsNotSignedByItsKey() throws Exception {
        // given
        URI requestUri = new URI(BASE_URI + ACME_PROFILE_NAME + "/new-account");
        String requestSignedByAnotherKey = signedWithJwk(
                "{\"contact\":[\"mailto:test.test@test\"],\"termsOfServiceAgreed\":true}", requestUri,
                newRsa2048PublicJWK, rsa2048Signer);
        long accountsBefore = acmeAccountRepository.count();

        // when
        ThrowingCallable newAccount = () -> acmeService
                .newAccount(ACME_PROFILE_NAME, requestSignedByAnotherKey, requestUri, false);

        // then
        assertThatThrownBy(newAccount)
                .isInstanceOfSatisfying(AcmeProblemDocumentException.class,
                        AcmeServiceITest::assertRefusedAsUnauthorized);
        assertThat(acmeAccountRepository.count()).isEqualTo(accountsBefore);
    }

    @Test
    void refusesAsUnauthorizedAndKeepsAccountKey_whenNewKeyDoesNotSignTheInnerKeyChange() throws Exception {
        // given
        String baseUri = BASE_URI + ACME_PROFILE_NAME;
        URI requestUri = new URI(baseUri + "/key-change");
        String accountKeyBefore = acmeAccountRepository
                .findByAccountId(ACME_ACCOUNT_ID_VALID)
                .orElseThrow()
                .getPublicKey();
        String innerJwsSignedByTheOldKey = buildKeyRolloverRequestJSON(requestUri, baseUri, rsa2048Signer);

        // when
        ThrowingCallable keyChange = () -> acmeService
                .keyRollover(ACME_PROFILE_NAME, innerJwsSignedByTheOldKey, requestUri, false);

        // then
        assertThatThrownBy(keyChange)
                .isInstanceOfSatisfying(AcmeProblemDocumentException.class,
                        AcmeServiceITest::assertRefusedAsUnauthorized);
        assertThat(acmeAccountRepository.findByAccountId(ACME_ACCOUNT_ID_VALID).orElseThrow().getPublicKey())
                .isEqualTo(accountKeyBefore);
    }

    @ParameterizedTest
    @MethodSource("payloadsWithoutAUsableCertificate")
    void refusesAsMalformed_whenPayloadCarriesNoUsableCertificate(String payload, String detailFragment)
            throws Exception {
        // given
        URI requestUri = new URI(BASE_URI + ACME_PROFILE_NAME + "/revoke-cert");
        String requestJson = signedWithJwk(payload, requestUri, rsa2048PublicJWK, rsa2048Signer);

        // when
        ThrowingCallable revoke = () -> revokeInRequest(ACME_PROFILE_NAME, requestJson, requestUri, false);

        // then
        assertThatThrownBy(revoke).isInstanceOfSatisfying(AcmeProblemDocumentException.class, refused -> {
            assertThat(refused.getHttpStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST.value());
            assertThat(refused.getProblemDocument().getType()).isEqualTo(Problem.MALFORMED.getType());
            assertThat(refused.getProblemDocument().getDetail()).contains(detailFragment);
        });
    }

    @Test
    void refusesAsMalformed_whenNewAccountPayloadHasFieldOfWrongType() throws Exception {
        // given
        URI requestUri = new URI(BASE_URI + ACME_PROFILE_NAME + "/new-account");
        String contactThatIsAnObject = "{\"contact\":{},\"termsOfServiceAgreed\":true}";
        String requestJson = signedWithJwk(contactThatIsAnObject, requestUri, newRsa2048PublicJWK, newRsa2048Signer);

        // when
        ThrowingCallable newAccount = () -> acmeService.newAccount(ACME_PROFILE_NAME, requestJson, requestUri, false);

        // then
        assertThatThrownBy(newAccount)
                .isInstanceOfSatisfying(AcmeProblemDocumentException.class,
                        AcmeServiceITest::assertRefusedAsMalformedPayload);
    }

    @Test
    void refusesAsMalformed_whenAccountUpdatePayloadHasFieldOfWrongType() throws Exception {
        // given
        String baseUri = BASE_URI + ACME_PROFILE_NAME;
        URI requestUri = new URI(baseUri + "/acct/" + ACME_ACCOUNT_ID_VALID);
        String contactThatIsAnObject = "{\"contact\":{}}";
        String requestJson = signedWithAccountKey(contactThatIsAnObject, requestUri, baseUri);

        // when
        ThrowingCallable update = () -> acmeService
                .updateAccount(ACME_PROFILE_NAME, ACME_ACCOUNT_ID_VALID, requestJson, requestUri, false);

        // then
        assertThatThrownBy(update)
                .isInstanceOfSatisfying(AcmeProblemDocumentException.class,
                        AcmeServiceITest::assertRefusedAsMalformedPayload);
    }

    @Test
    void refusesAsMalformed_whenNewOrderPayloadHasFieldOfWrongType() throws Exception {
        // given
        String baseUri = BASE_URI + ACME_PROFILE_NAME;
        URI requestUri = new URI(baseUri + "/new-order");
        String identifiersThatAreAnObject = "{\"identifiers\":{}}";
        String requestJson = signedWithAccountKey(identifiersThatAreAnObject, requestUri, baseUri);

        // when
        ThrowingCallable newOrder = () -> acmeService.newOrder(ACME_PROFILE_NAME, requestJson, requestUri, false);

        // then
        assertThatThrownBy(newOrder)
                .isInstanceOfSatisfying(AcmeProblemDocumentException.class,
                        AcmeServiceITest::assertRefusedAsMalformedPayload);
    }

    @Test
    void refusesAsMalformed_whenAccountUpdatePayloadIsJsonArray() throws Exception {
        // given
        String baseUri = BASE_URI + ACME_PROFILE_NAME;
        URI requestUri = new URI(baseUri + "/acct/" + ACME_ACCOUNT_ID_VALID);
        String arrayOfMemberPairs = "[[\"status\",\"deactivated\"]]";
        String requestJson = signedWithAccountKey(arrayOfMemberPairs, requestUri, baseUri);

        // when
        ThrowingCallable update = () -> acmeService
                .updateAccount(ACME_PROFILE_NAME, ACME_ACCOUNT_ID_VALID, requestJson, requestUri, false);

        // then
        assertThatThrownBy(update)
                .isInstanceOfSatisfying(AcmeProblemDocumentException.class,
                        AcmeServiceITest::assertRefusedAsMalformedPayload);
        assertThat(acmeAccountRepository.findByAccountId(ACME_ACCOUNT_ID_VALID).orElseThrow().getStatus())
                .isEqualTo(AccountStatus.VALID);
    }

    @ParameterizedTest
    @MethodSource("finalizePayloadsWithoutAUsableCsr")
    void refusesAsMalformed_whenFinalizePayloadCarriesNoUsableCsr(String payload, String detail) throws Exception {
        // given
        String baseUri = BASE_URI + ACME_PROFILE_NAME;
        URI requestUri = new URI(baseUri + "/order/" + ORDER_ID_VALID + "/finalize");
        order1.setCertificateReference(null);
        order1.setCertificateReferenceUuid(null);
        order1.setStatus(OrderStatus.READY);
        acmeOrderRepository.save(order1);
        String requestJson = signedWithAccountKey(payload, requestUri, baseUri);

        // when
        ThrowingCallable finalize = () -> finalizeInRequest(ACME_PROFILE_NAME, ORDER_ID_VALID, requestJson, requestUri,
                false);

        // then
        assertThatThrownBy(finalize).isInstanceOfSatisfying(AcmeProblemDocumentException.class, refused -> {
            assertThat(refused.getHttpStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST.value());
            assertThat(refused.getProblemDocument().getType()).isEqualTo(Problem.MALFORMED.getType());
            assertThat(refused.getProblemDocument().getDetail()).isEqualTo(detail);
        });
        assertThat(acmeOrderRepository.findByOrderId(ORDER_ID_VALID).orElseThrow().getStatus())
                .isEqualTo(OrderStatus.READY);
    }

    @ParameterizedTest
    @MethodSource("authorizationPayloadsThatDoNotMap")
    void refusesAsMalformed_whenAuthorizationPayloadDoesNotMap(String payload) throws Exception {
        // given
        pendingDnsChallenge(pendingOrder("orderArray"), "authArray", "challengeArray", "tokenArray");
        String baseUri = BASE_URI + ACME_PROFILE_NAME;
        URI requestUri = new URI(baseUri + "/authz/authArray");
        String requestJson = signedWithAccountKey(payload, requestUri, baseUri);

        // when
        ThrowingCallable deactivate = () -> acmeService
                .getAuthorization(ACME_PROFILE_NAME, "authArray", requestJson, requestUri, false);

        // then
        assertThatThrownBy(deactivate)
                .isInstanceOfSatisfying(AcmeProblemDocumentException.class,
                        AcmeServiceITest::assertRefusedAsMalformedPayload);
        assertThat(acmeAuthorizationRepository.findByAuthorizationId("authArray").orElseThrow().getStatus())
                .isEqualTo(AuthorizationStatus.PENDING);
    }

    @Test
    void refusesBeforeSettlingStaleStatuses_whenAuthorizationPayloadDoesNotMap() throws Exception {
        // given
        failedChallengeLeftUnpropagated("orderStaleMalformed", "authStaleMalformed", "challengeStaleMalformed");
        String baseUri = BASE_URI + ACME_PROFILE_NAME;
        URI requestUri = new URI(baseUri + "/authz/authStaleMalformed");
        String payloadThatIsNotAnObject = "[]";
        String requestJson = signedWithAccountKey(payloadThatIsNotAnObject, requestUri, baseUri);

        // when
        ThrowingCallable deactivate = () -> acmeService
                .getAuthorization(ACME_PROFILE_NAME, "authStaleMalformed", requestJson, requestUri, false);

        // then
        assertThatThrownBy(deactivate)
                .isInstanceOfSatisfying(AcmeProblemDocumentException.class,
                        AcmeServiceITest::assertRefusedAsMalformedPayload);
        assertThat(acmeAuthorizationRepository.findByAuthorizationId("authStaleMalformed").orElseThrow().getStatus())
                .isEqualTo(AuthorizationStatus.PENDING);
    }

    @ParameterizedTest
    @MethodSource("finalizePayloadsWithoutACsr")
    void refusesBeforeSettlingStaleStatuses_whenFinalizePayloadCarriesNoCsr(String payloadWithoutACsr)
            throws Exception {
        // given
        orderLeftOpenBehindFailedAuthorization("orderStaleMalformedFin", "authStaleMalformedFin", OrderStatus.READY);
        String baseUri = BASE_URI + ACME_PROFILE_NAME;
        URI requestUri = new URI(baseUri + "/order/orderStaleMalformedFin/finalize");
        String requestJson = signedWithAccountKey(payloadWithoutACsr, requestUri, baseUri);

        // when
        ThrowingCallable finalize = () -> finalizeInRequest(ACME_PROFILE_NAME, "orderStaleMalformedFin", requestJson,
                requestUri, false);

        // then
        assertThatThrownBy(finalize).isInstanceOfSatisfying(AcmeProblemDocumentException.class, refused -> {
            assertThat(refused.getHttpStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST.value());
            assertThat(refused.getProblemDocument().getType()).isEqualTo(Problem.MALFORMED.getType());
        });
        assertThat(acmeOrderRepository.findByOrderId("orderStaleMalformedFin").orElseThrow().getStatus())
                .isEqualTo(OrderStatus.READY);
    }

    @ParameterizedTest
    @MethodSource("orderPayloadsWithAnIncompleteIdentifier")
    void refusesAsMalformedWithoutAddingAnOrder_whenIdentifierLacksTypeOrValue(String payload) throws Exception {
        // given
        String baseUri = BASE_URI + ACME_PROFILE_NAME;
        URI requestUri = new URI(baseUri + "/new-order");
        String requestJson = signedWithAccountKey(payload, requestUri, baseUri);
        long ordersBefore = acmeOrderRepository.count();

        // when
        ThrowingCallable newOrder = () -> acmeService.newOrder(ACME_PROFILE_NAME, requestJson, requestUri, false);

        // then
        assertThatThrownBy(newOrder).isInstanceOfSatisfying(AcmeProblemDocumentException.class, refused -> {
            assertThat(refused.getHttpStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST.value());
            assertThat(refused.getProblemDocument().getType()).isEqualTo(Problem.MALFORMED.getType());
        });
        assertThat(acmeOrderRepository.count()).isEqualTo(ordersBefore);
    }

    @Test
    void refusesAsMalformed_whenKeyChangePayloadIsNotJsonObject() throws Exception {
        // given
        String baseUri = BASE_URI + ACME_PROFILE_NAME;
        URI requestUri = new URI(baseUri + "/key-change");
        String payloadThatIsNotJson = "rollover";
        String requestJson = signedWithAccountKey(payloadThatIsNotJson, requestUri, baseUri);

        // when
        ThrowingCallable keyChange = () -> acmeService.keyRollover(ACME_PROFILE_NAME, requestJson, requestUri, false);

        // then
        assertThatThrownBy(keyChange)
                .isInstanceOfSatisfying(AcmeProblemDocumentException.class,
                        AcmeServiceITest::assertRefusedAsMalformedPayload);
    }

    @Test
    void refusesAsMalformed_whenInnerKeyChangePayloadIsNotJsonObject() throws Exception {
        // given
        String baseUri = BASE_URI + ACME_PROFILE_NAME;
        URI requestUri = new URI(baseUri + "/key-change");
        String innerPayloadThatIsNotJson = "rollover";
        String requestJson = buildKeyRolloverRequestJSON(requestUri, baseUri, innerPayloadThatIsNotJson);

        // when
        ThrowingCallable keyChange = () -> acmeService.keyRollover(ACME_PROFILE_NAME, requestJson, requestUri, false);

        // then
        assertThatThrownBy(keyChange)
                .isInstanceOfSatisfying(AcmeProblemDocumentException.class,
                        AcmeServiceITest::assertRefusedAsMalformedPayload);
    }

    @Test
    void refusesAsMalformed_whenKeyChangePayloadIsNotJws() throws Exception {
        // given
        String baseUri = BASE_URI + ACME_PROFILE_NAME;
        URI requestUri = new URI(baseUri + "/key-change");
        String objectWithoutJwsMembers = "{}";
        String requestJson = signedWithAccountKey(objectWithoutJwsMembers, requestUri, baseUri);

        // when
        ThrowingCallable keyChange = () -> acmeService.keyRollover(ACME_PROFILE_NAME, requestJson, requestUri, false);

        // then
        assertThatThrownBy(keyChange).isInstanceOfSatisfying(AcmeProblemDocumentException.class, refused -> {
            assertThat(refused.getHttpStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST.value());
            assertThat(refused.getProblemDocument().getType()).isEqualTo(Problem.MALFORMED.getType());
        });
    }

    @Test
    void refusesAsMalformed_whenInnerKeyChangePayloadNamesNoAccount() throws Exception {
        // given
        String baseUri = BASE_URI + ACME_PROFILE_NAME;
        URI requestUri = new URI(baseUri + "/key-change");
        String innerPayload = "{\"account\":null,\"oldKey\":" + rsa2048PublicJWK + "}";
        String requestJson = buildKeyRolloverRequestJSON(requestUri, baseUri, innerPayload);

        // when
        ThrowingCallable keyChange = () -> acmeService.keyRollover(ACME_PROFILE_NAME, requestJson, requestUri, false);

        // then
        assertThatThrownBy(keyChange)
                .isInstanceOfSatisfying(AcmeProblemDocumentException.class,
                        AcmeServiceITest::assertRefusedAsMalformedPayload);
    }

    @Test
    void refusesAsMalformed_whenInnerKeyChangePayloadCarriesNoOldKey() throws Exception {
        // given
        String baseUri = BASE_URI + ACME_PROFILE_NAME;
        URI requestUri = new URI(baseUri + "/key-change");
        String innerPayload = "{\"account\":\"" + baseUri + "/acct/" + ACME_ACCOUNT_ID_VALID + "\"}";
        String requestJson = buildKeyRolloverRequestJSON(requestUri, baseUri, innerPayload);

        // when
        ThrowingCallable keyChange = () -> acmeService.keyRollover(ACME_PROFILE_NAME, requestJson, requestUri, false);

        // then
        assertThatThrownBy(keyChange)
                .isInstanceOfSatisfying(AcmeProblemDocumentException.class,
                        AcmeServiceITest::assertRefusedAsMalformedPayload);
    }

    @Test
    void refusesAsMalformed_whenInnerKeyChangeOldKeyIsJsonArray() throws Exception {
        // given
        String baseUri = BASE_URI + ACME_PROFILE_NAME;
        URI requestUri = new URI(baseUri + "/key-change");
        String accountKeyBefore = acmeAccountRepository
                .findByAccountId(ACME_ACCOUNT_ID_VALID)
                .orElseThrow()
                .getPublicKey();
        String innerPayload = "{\"account\":\"" + baseUri + "/acct/" + ACME_ACCOUNT_ID_VALID + "\",\"oldKey\":"
                + convertToJsonArrayOfMemberPairs(rsa2048PublicJWK) + "}";
        String requestJson = buildKeyRolloverRequestJSON(requestUri, baseUri, innerPayload);

        // when
        ThrowingCallable keyChange = () -> acmeService.keyRollover(ACME_PROFILE_NAME, requestJson, requestUri, false);

        // then
        assertThatThrownBy(keyChange)
                .isInstanceOfSatisfying(AcmeProblemDocumentException.class,
                        AcmeServiceITest::assertRefusedAsMalformedPayload);
        assertThat(acmeAccountRepository.findByAccountId(ACME_ACCOUNT_ID_VALID).orElseThrow().getPublicKey())
                .isEqualTo(accountKeyBefore);
    }

    @Test
    void refusesAsMalformed_whenInnerKeyChangeOldKeyListsAnotherPrimeWithoutItsMembers() throws Exception {
        // given
        String baseUri = BASE_URI + ACME_PROFILE_NAME;
        URI requestUri = new URI(baseUri + "/key-change");
        String oldKeyListingAPrimeWithoutItsMembers = "{\"kty\":\"RSA\",\"n\":\"AQAB\",\"e\":\"AQAB\",\"oth\":[{}]}";
        String innerPayload = "{\"account\":\"" + baseUri + "/acct/" + ACME_ACCOUNT_ID_VALID + "\",\"oldKey\":"
                + oldKeyListingAPrimeWithoutItsMembers + "}";
        String requestJson = buildKeyRolloverRequestJSON(requestUri, baseUri, innerPayload);

        // when
        ThrowingCallable keyChange = () -> acmeService.keyRollover(ACME_PROFILE_NAME, requestJson, requestUri, false);

        // then
        assertThatThrownBy(keyChange)
                .isInstanceOfSatisfying(AcmeProblemDocumentException.class,
                        AcmeServiceITest::assertRefusedAsMalformedPayload);
    }

    @Test
    void refusesAsMalformed_whenInnerKeyChangeJwsHasNullUrl() throws Exception {
        // given
        String baseUri = BASE_URI + ACME_PROFILE_NAME;
        URI requestUri = new URI(baseUri + "/key-change");
        String innerHeaderWithNullUrl = "{\"alg\":\"RS256\",\"jwk\":" + newRsa2048PublicJWK.toJSONString()
                + ",\"url\":null}";
        String requestJson = buildKeyRolloverRequestJSONWithInnerHeader(requestUri, baseUri, innerHeaderWithNullUrl);

        // when
        ThrowingCallable keyChange = () -> acmeService.keyRollover(ACME_PROFILE_NAME, requestJson, requestUri, false);

        // then
        assertThatThrownBy(keyChange).isInstanceOfSatisfying(AcmeProblemDocumentException.class, refused -> {
            assertThat(refused.getHttpStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST.value());
            assertThat(refused.getProblemDocument().getType()).isEqualTo(Problem.MALFORMED.getType());
        });
    }

    @Test
    void refusesAsMalformed_whenInnerKeyChangeOldKeyIsSymmetric() throws Exception {
        // given
        String baseUri = BASE_URI + ACME_PROFILE_NAME;
        URI requestUri = new URI(baseUri + "/key-change");
        String symmetricOldKey = "{\"kty\":\"oct\",\"k\":\"AQAB\"}";
        String innerPayload = "{\"account\":\"" + baseUri + "/acct/" + ACME_ACCOUNT_ID_VALID + "\",\"oldKey\":"
                + symmetricOldKey + "}";
        String requestJson = buildKeyRolloverRequestJSON(requestUri, baseUri, innerPayload);

        // when
        ThrowingCallable keyChange = () -> acmeService.keyRollover(ACME_PROFILE_NAME, requestJson, requestUri, false);

        // then
        assertThatThrownBy(keyChange)
                .isInstanceOfSatisfying(AcmeProblemDocumentException.class,
                        AcmeServiceITest::assertRefusedAsMalformedPayload);
    }

    @Test
    void refusesAsMalformed_whenInnerKeyChangeJwsNamesAnAccountInsteadOfItsKey() throws Exception {
        // given
        String baseUri = BASE_URI + ACME_PROFILE_NAME;
        URI requestUri = new URI(baseUri + "/key-change");
        String innerPayload = "{\"account\":\"" + baseUri + "/acct/" + ACME_ACCOUNT_ID_VALID + "\",\"oldKey\":"
                + rsa2048PublicJWK + "}";
        String innerJwsSignedWithAccountKey = signedWithAccountKey(innerPayload, requestUri, baseUri);
        String requestJson = signedWithAccountKey(innerJwsSignedWithAccountKey, requestUri, baseUri);

        // when
        ThrowingCallable keyChange = () -> acmeService.keyRollover(ACME_PROFILE_NAME, requestJson, requestUri, false);

        // then
        assertThatThrownBy(keyChange).isInstanceOfSatisfying(AcmeProblemDocumentException.class, refused -> {
            assertThat(refused.getHttpStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST.value());
            assertThat(refused.getProblemDocument().getType()).isEqualTo(Problem.MALFORMED.getType());
        });
    }

    @Test
    void refusesAsNotOwner_whenKeyChangeAccountEndsWithoutAnIdentifier() throws Exception {
        // given
        String baseUri = BASE_URI + ACME_PROFILE_NAME;
        URI requestUri = new URI(baseUri + "/key-change");
        String innerPayload = "{\"account\":\"/\",\"oldKey\":" + rsa2048PublicJWK + "}";
        String requestJson = buildKeyRolloverRequestJSON(requestUri, baseUri, innerPayload);

        // when
        ThrowingCallable keyChange = () -> acmeService.keyRollover(ACME_PROFILE_NAME, requestJson, requestUri, false);

        // then
        assertThatThrownBy(keyChange)
                .isInstanceOfSatisfying(AcmeProblemDocumentException.class, AcmeServiceITest::assertRefusedAsNotOwner);
    }

    @Test
    void refusesAsUnknownAccount_whenKidEndsWithoutAnIdentifier() throws Exception {
        // given
        String baseUri = BASE_URI + ACME_PROFILE_NAME;
        URI requestUri = new URI(baseUri + "/new-order");
        String kidWithoutAnIdentifier = "/";
        String requestJson = signedWithAccountKeyAs(kidWithoutAnIdentifier, "{}", requestUri);

        // when
        ThrowingCallable newOrder = () -> acmeService.newOrder(ACME_PROFILE_NAME, requestJson, requestUri, false);

        // then
        assertThatThrownBy(newOrder)
                .isInstanceOfSatisfying(AcmeProblemDocumentException.class,
                        refused -> assertThat(refused.getProblemDocument().getType())
                                .isEqualTo(Problem.ACCOUNT_DOES_NOT_EXIST.getType()));
    }

    @Test
    void refusesAsArchived_whenAccountRevokesArchivedCertificate() throws Exception {
        // given
        String baseUri = BASE_URI + ACME_PROFILE_NAME;
        URI requestUri = new URI(baseUri + "/revoke-cert");
        certificate.setArchived(true);
        certificateRepository.save(certificate);
        String requestJson = buildRevokeCertRequestJSON_withAccountKey(requestUri, baseUri, b64UrlCertificate);

        // when
        ThrowingCallable revoke = () -> revokeInRequest(ACME_PROFILE_NAME, requestJson, requestUri, false);

        // then
        assertThatThrownBy(revoke).isInstanceOfSatisfying(AcmeProblemDocumentException.class, refused -> {
            assertThat(refused.getHttpStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST.value());
            assertThat(refused.getProblemDocument().getType()).isEqualTo(Problem.ARCHIVED.getType());
        });
    }

    @Test
    void answersOk_whenTheAccountRevokesItsCertificate() throws Exception {
        // given
        String baseUri = BASE_URI + ACME_PROFILE_NAME;
        URI requestUri = new URI(baseUri + "/revoke-cert");
        String requestJson = buildRevokeCertRequestJSON_withAccountKey(requestUri, baseUri, b64UrlCertificate);

        // when
        ResponseEntity<?> response = revokeInRequest(ACME_PROFILE_NAME, requestJson, requestUri, false);

        // then
        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.OK);
    }

    @Test
    void answersOk_whenTheAccountRevokesItsCertificateThroughRaProfile() throws Exception {
        // given
        String baseUri = RA_BASE_URI + RA_PROFILE_NAME;
        URI requestUri = new URI(baseUri + "/revoke-cert");
        String requestJson = buildRevokeCertRequestJSON_withAccountKey(requestUri, baseUri, b64UrlCertificate);

        // when
        ResponseEntity<?> response = revokeInRequest(RA_PROFILE_NAME, requestJson, requestUri, true);

        // then
        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.OK);
    }

    @Test
    void refusesAsForbidden_whenTheAccountRevokesACertificateNotIssuedThroughAcme() throws Exception {
        // given
        var issuedOutsideAcme = nonAcmeB64UrlCertificate;
        String baseUri = BASE_URI + ACME_PROFILE_NAME;
        URI requestUri = new URI(baseUri + "/revoke-cert");
        String requestJson = buildRevokeCertRequestJSON_withAccountKey(requestUri, baseUri, issuedOutsideAcme);

        // when
        ThrowingCallable revoke = () -> revokeInRequest(ACME_PROFILE_NAME, requestJson, requestUri, false);

        // then
        assertThatThrownBy(revoke)
                .isInstanceOfSatisfying(AcmeProblemDocumentException.class,
                        refused -> assertThat(refused.getHttpStatusCode()).isEqualTo(HttpStatus.FORBIDDEN.value()));
    }

    @Test
    void refusesAsForbidden_whenTheAccountRevokesACertificateNotIssuedThroughAcmeThroughRaProfile() throws Exception {
        // given
        var issuedOutsideAcme = nonAcmeB64UrlCertificate;
        String baseUri = RA_BASE_URI + RA_PROFILE_NAME;
        URI requestUri = new URI(baseUri + "/revoke-cert");
        String requestJson = buildRevokeCertRequestJSON_withAccountKey(requestUri, baseUri, issuedOutsideAcme);

        // when
        ThrowingCallable revoke = () -> revokeInRequest(RA_PROFILE_NAME, requestJson, requestUri, true);

        // then
        assertThatThrownBy(revoke)
                .isInstanceOfSatisfying(AcmeProblemDocumentException.class,
                        refused -> assertThat(refused.getHttpStatusCode()).isEqualTo(HttpStatus.FORBIDDEN.value()));
    }

    @Test
    void deactivatesTheAccount_whenItsOwnerAsks() throws Exception {
        // given
        String baseUri = BASE_URI + ACME_PROFILE_NAME;
        URI requestUri = new URI(baseUri + "/acct/" + ACME_ACCOUNT_ID_VALID);
        String requestJson = buildDeactivateRequestJSON(requestUri, baseUri);

        // when
        acmeService.updateAccount(ACME_PROFILE_NAME, ACME_ACCOUNT_ID_VALID, requestJson, requestUri, false);

        // then
        AcmeAccount acmeAccount = acmeAccountRepository.findByAccountId(ACME_ACCOUNT_ID_VALID).orElseThrow();
        assertThat(acmeAccount.getStatus()).isEqualTo(AccountStatus.DEACTIVATED);
        assertThat(acmeAccount.getFailedOrders()).isEqualTo(1);
    }

    @Test
    void refusesAsUnauthorizedAndKeepsAccountValid_whenAnotherAccountUpdatesIt() throws Exception {
        // given
        otherAccount();
        String baseUri = BASE_URI + ACME_PROFILE_NAME;
        URI requestUri = new URI(baseUri + "/acct/" + ACME_ACCOUNT_ID_VALID);
        String requestJson = signedByOtherAccount("{\"status\":\"deactivated\"}", requestUri, baseUri);

        // when
        ThrowingCallable update = () -> acmeService
                .updateAccount(ACME_PROFILE_NAME, ACME_ACCOUNT_ID_VALID, requestJson, requestUri, false);

        // then
        assertThatThrownBy(update)
                .isInstanceOfSatisfying(AcmeProblemDocumentException.class,
                        refused -> assertThat(refused.getProblemDocument().getType())
                                .isEqualTo(Problem.UNAUTHORIZED.getType()));
        assertThat(acmeAccountRepository.findByAccountId(ACME_ACCOUNT_ID_VALID).orElseThrow().getStatus())
                .isEqualTo(AccountStatus.VALID);
    }

    @Test
    void refusesAsMalformedAndKeepsAccountValid_whenAccountUpdateNamesNoAccount() throws Exception {
        // given
        String baseUri = BASE_URI + ACME_PROFILE_NAME;
        URI requestUri = new URI(baseUri + "/acct/" + ACME_ACCOUNT_ID_VALID);
        String requestSignedByAnotherKey = signedWithJwk("{\"status\":\"deactivated\"}", requestUri,
                newRsa2048PublicJWK, newRsa2048Signer);

        // when
        ThrowingCallable update = () -> acmeService
                .updateAccount(ACME_PROFILE_NAME, ACME_ACCOUNT_ID_VALID, requestSignedByAnotherKey, requestUri, false);

        // then
        assertThatThrownBy(update)
                .isInstanceOfSatisfying(AcmeProblemDocumentException.class,
                        refused -> assertThat(refused.getProblemDocument().getType())
                                .isEqualTo(Problem.MALFORMED.getType()));
        assertThat(acmeAccountRepository.findByAccountId(ACME_ACCOUNT_ID_VALID).orElseThrow().getStatus())
                .isEqualTo(AccountStatus.VALID);
    }

    /**
     * The outer JWS of a key change is signed by the account that changes its key (RFC 8555 section 7.3.5), so another
     * account cannot name the fixture's account and its public key in the inner payload and take the account over.
     */
    @Test
    void refusesAsUnauthorizedAndKeepsAccountKey_whenAnotherAccountChangesItsKey() throws Exception {
        // given
        otherAccount();
        String baseUri = BASE_URI + ACME_PROFILE_NAME;
        URI requestUri = new URI(baseUri + "/key-change");
        String accountKeyBefore = acmeAccountRepository
                .findByAccountId(ACME_ACCOUNT_ID_VALID)
                .orElseThrow()
                .getPublicKey();
        String innerJws = buildInnerKeyChangeJws(requestUri, baseUri, new RSAKeyGenerator(2048).generate());
        String requestJson = signedByOtherAccount(innerJws, requestUri, baseUri);

        // when
        ThrowingCallable keyChange = () -> acmeService.keyRollover(ACME_PROFILE_NAME, requestJson, requestUri, false);

        // then
        assertThatThrownBy(keyChange)
                .isInstanceOfSatisfying(AcmeProblemDocumentException.class,
                        refused -> assertThat(refused.getProblemDocument().getType())
                                .isEqualTo(Problem.UNAUTHORIZED.getType()));
        assertThat(acmeAccountRepository.findByAccountId(ACME_ACCOUNT_ID_VALID).orElseThrow().getPublicKey())
                .isEqualTo(accountKeyBefore);
    }

    @Test
    void refusesAsMalformedAndKeepsAccountKey_whenKeyChangeNamesNoAccount() throws Exception {
        // given
        String baseUri = BASE_URI + ACME_PROFILE_NAME;
        URI requestUri = new URI(baseUri + "/key-change");
        String accountKeyBefore = acmeAccountRepository
                .findByAccountId(ACME_ACCOUNT_ID_VALID)
                .orElseThrow()
                .getPublicKey();
        RSAKey attackerKey = new RSAKeyGenerator(2048).generate();
        String innerJws = buildInnerKeyChangeJws(requestUri, baseUri, attackerKey);
        String requestJson = signedWithJwk(innerJws, requestUri, attackerKey.toPublicJWK(),
                new RSASSASigner(attackerKey));

        // when
        ThrowingCallable keyChange = () -> acmeService.keyRollover(ACME_PROFILE_NAME, requestJson, requestUri, false);

        // then
        assertThatThrownBy(keyChange)
                .isInstanceOfSatisfying(AcmeProblemDocumentException.class,
                        refused -> assertThat(refused.getProblemDocument().getType())
                                .isEqualTo(Problem.MALFORMED.getType()));
        assertThat(acmeAccountRepository.findByAccountId(ACME_ACCOUNT_ID_VALID).orElseThrow().getPublicKey())
                .isEqualTo(accountKeyBefore);
    }

    @Test
    void answersOk_whenTheKeyHolderRevokesTheCertificate() throws Exception {
        // given
        URI requestUri = new URI(BASE_URI + ACME_PROFILE_NAME + "/revoke-cert");
        String requestJson = buildRevokeCertRequestJSON_withPrivateKey(requestUri);

        // when
        ResponseEntity<?> response = revokeInRequest(ACME_PROFILE_NAME, requestJson, requestUri, false);

        // then
        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.OK);
    }

    @Test
    void callsTheRevocationOutsideATransaction_whenTheKeyHolderRevokesTheCertificate() throws Exception {
        // given
        URI requestUri = new URI(BASE_URI + ACME_PROFILE_NAME + "/revoke-cert");
        String requestJson = buildRevokeCertRequestJSON_withPrivateKey(requestUri);
        List<Boolean> transactionActiveWhenRevoking = new ArrayList<>();
        var revoking = mock(ClientOperationInternalService.class);
        doAnswer(invocation -> {
            transactionActiveWhenRevoking.add(TransactionSynchronizationManager.isActualTransactionActive());
            return null;
        }).when(revoking).revokeCertificate(any(), any(), any(), any());
        acmeServiceImpl.setClientOperationService(revoking);

        // when
        revokeInRequest(ACME_PROFILE_NAME, requestJson, requestUri, false);

        // then
        assertThat(transactionActiveWhenRevoking).containsExactly(false);
    }

    @Test
    void refusesAsMalformedWithoutRevoking_whenTheCertificateHasNoRaProfile() throws Exception {
        // given
        RaProfile deletedRaProfile = null;
        certificate.setRaProfile(deletedRaProfile);
        certificateRepository.save(certificate);
        URI requestUri = new URI(BASE_URI + ACME_PROFILE_NAME + "/revoke-cert");
        String requestJson = buildRevokeCertRequestJSON_withPrivateKey(requestUri);
        var revoking = mock(ClientOperationInternalService.class);
        acmeServiceImpl.setClientOperationService(revoking);

        // when
        ThrowingCallable revoke = () -> revokeInRequest(ACME_PROFILE_NAME, requestJson, requestUri, false);

        // then
        assertThatThrownBy(revoke)
                .isInstanceOfSatisfying(AcmeProblemDocumentException.class,
                        refused -> assertRefusedWith(refused, HttpStatus.BAD_REQUEST, Problem.MALFORMED))
                .hasMessageContaining("no RA profile");
        verifyNoInteractions(revoking);
    }

    @Test
    void refusesAsMalformedWithoutRevoking_whenTheRaProfileOfTheCertificateHasNoAuthority() throws Exception {
        // given
        var raProfileWithoutAuthority = new RaProfile();
        raProfileWithoutAuthority.setName("raProfileWithoutAuthority");
        raProfileWithoutAuthority.setEnabled(true);
        certificate.setRaProfile(raProfileRepository.save(raProfileWithoutAuthority));
        certificateRepository.save(certificate);
        URI requestUri = new URI(BASE_URI + ACME_PROFILE_NAME + "/revoke-cert");
        String requestJson = buildRevokeCertRequestJSON_withPrivateKey(requestUri);
        var revoking = mock(ClientOperationInternalService.class);
        acmeServiceImpl.setClientOperationService(revoking);

        // when
        ThrowingCallable revoke = () -> revokeInRequest(ACME_PROFILE_NAME, requestJson, requestUri, false);

        // then
        assertThatThrownBy(revoke)
                .isInstanceOfSatisfying(AcmeProblemDocumentException.class,
                        refused -> assertRefusedWith(refused, HttpStatus.BAD_REQUEST, Problem.MALFORMED))
                .hasMessageContaining("no authority");
        verifyNoInteractions(revoking);
    }

    @Test
    void revokesThroughTheCertificatesOwnRaProfileAndAuthority_whenTheyDifferFromTheAcmeProfiles() throws Exception {
        // given
        var anotherAuthority = new AuthorityInstanceReference();
        anotherAuthority.setAuthorityInstanceUuid("another-authority");
        anotherAuthority = authorityInstanceReferenceRepository.save(anotherAuthority);
        var raProfileOfAnotherAuthority = new RaProfile();
        raProfileOfAnotherAuthority.setName("raProfileOfAnotherAuthority");
        raProfileOfAnotherAuthority.setEnabled(true);
        raProfileOfAnotherAuthority.setAuthorityInstanceReference(anotherAuthority);
        raProfileOfAnotherAuthority = raProfileRepository.save(raProfileOfAnotherAuthority);
        certificate.setRaProfile(raProfileOfAnotherAuthority);
        certificateRepository.save(certificate);
        URI requestUri = new URI(BASE_URI + ACME_PROFILE_NAME + "/revoke-cert");
        String requestJson = buildRevokeCertRequestJSON_withPrivateKey(requestUri);
        var revoking = mock(ClientOperationInternalService.class);
        acmeServiceImpl.setClientOperationService(revoking);

        // when
        revokeInRequest(ACME_PROFILE_NAME, requestJson, requestUri, false);

        // then
        var authority = ArgumentCaptor.forClass(SecuredParentUUID.class);
        var raProfile = ArgumentCaptor.forClass(SecuredUUID.class);
        verify(revoking).revokeCertificate(authority.capture(), raProfile.capture(), any(), any());
        assertThat(authority.getValue().getValue()).isEqualTo(anotherAuthority.getUuid());
        assertThat(raProfile.getValue().getValue()).isEqualTo(raProfileOfAnotherAuthority.getUuid());
    }

    @Test
    void holdsNoConnectionOfTheRequest_whenTheCertificateBelongsToAnotherRaProfile() throws Exception {
        // given
        var raProfileOtherThanTheAcmeProfiles = raProfileRepository.findByName(RA_PROFILE_NAME_2).orElseThrow();
        certificate.setRaProfile(raProfileOtherThanTheAcmeProfiles);
        certificateRepository.save(certificate);
        URI requestUri = new URI(BASE_URI + ACME_PROFILE_NAME + "/revoke-cert");
        String requestJson = buildRevokeCertRequestJSON_withPrivateKey(requestUri);
        List<Boolean> requestConnectedWhileRevoking = new ArrayList<>();
        var revoking = mock(ClientOperationInternalService.class);
        doAnswer(invocation -> {
            requestConnectedWhileRevoking.add(isRequestEntityManagerConnected());
            return null;
        }).when(revoking).revokeCertificate(any(), any(), any(), any());
        acmeServiceImpl.setClientOperationService(revoking);

        // when
        revokeInRequest(ACME_PROFILE_NAME, requestJson, requestUri, false);

        // then
        assertThat(requestConnectedWhileRevoking).containsExactly(false);
    }

    @Test
    void answersOk_whenTheKeyHolderRevokesTheCertificateThroughRaProfile() throws Exception {
        // given
        URI requestUri = new URI(RA_BASE_URI + RA_PROFILE_NAME + "/revoke-cert");
        String requestJson = buildRevokeCertRequestJSON_withPrivateKey(requestUri);

        // when
        ResponseEntity<?> response = revokeInRequest(RA_PROFILE_NAME, requestJson, requestUri, true);

        // then
        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.OK);
    }

    @ParameterizedTest
    @EnumSource(NonValidAccount.class)
    void refusesAsUnauthorized_whenNonValidAccountRevokesWithItsKey(NonValidAccount account) throws Exception {
        // given
        String baseUri = BASE_URI + ACME_PROFILE_NAME;
        URI requestUri = new URI(baseUri + "/revoke-cert");
        arrange(account);
        CertificateState stateBefore = certificateRepository.findByUuid(certificate.getUuid()).orElseThrow().getState();
        String requestJson = buildRevokeCertRequestJSON_withAccountKey(requestUri, baseUri, b64UrlCertificate);

        // when
        ThrowingCallable revoke = () -> revokeInRequest(ACME_PROFILE_NAME, requestJson, requestUri, false);

        // then
        assertThatThrownBy(revoke)
                .isInstanceOfSatisfying(AcmeProblemDocumentException.class,
                        AcmeServiceITest::assertRefusedAsNonValidAccount);
        assertThat(certificateRepository.findByUuid(certificate.getUuid()).orElseThrow().getState())
                .isEqualTo(stateBefore);
    }

    @ParameterizedTest
    @EnumSource(NonValidAccount.class)
    void revokes_whenCertificateKeySignsForNonValidAccount(NonValidAccount account) throws Exception {
        // given
        URI requestUri = new URI(BASE_URI + ACME_PROFILE_NAME + "/revoke-cert");
        arrange(account);
        RSAKey certificateKey = new RSAKeyGenerator(2048).generate();
        assertThat(certificateKey.toPublicJWK().toPublicKey()).isNotEqualTo(rsa2048PublicJWK.toPublicKey());
        X509Certificate x509Certificate = CertificateTestUtil.generateRandomX509Certificate(certificateKey.toKeyPair());
        savedCertificate(x509Certificate);
        String requestJson = buildRevokeCertRequestJSON(requestUri,
                Base64.getUrlEncoder().encodeToString(x509Certificate.getEncoded()), certificateKey.toPublicJWK(),
                new RSASSASigner(certificateKey));

        // when
        ResponseEntity<?> response = revokeInRequest(ACME_PROFILE_NAME, requestJson, requestUri, false);

        // then
        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.OK);
    }

    @Test
    void refusesAsBadPublicKey_whenAccountKeySignsRevocationOfCertificateWithAnotherKey() throws Exception {
        // given
        URI requestUri = new URI(BASE_URI + ACME_PROFILE_NAME + "/revoke-cert");
        RSAKey certificateKey = new RSAKeyGenerator(2048).generate();
        X509Certificate x509Certificate = CertificateTestUtil.generateRandomX509Certificate(certificateKey.toKeyPair());
        savedCertificate(x509Certificate);
        String requestJson = buildRevokeCertRequestJSON(requestUri,
                Base64.getUrlEncoder().encodeToString(x509Certificate.getEncoded()), rsa2048PublicJWK, rsa2048Signer);

        // when
        ThrowingCallable revoke = () -> revokeInRequest(ACME_PROFILE_NAME, requestJson, requestUri, false);

        // then
        assertThatThrownBy(revoke)
                .isInstanceOfSatisfying(AcmeProblemDocumentException.class,
                        refused -> assertRefusedWith(refused, HttpStatus.BAD_REQUEST, Problem.BAD_PUBLIC_KEY));
    }

    @ParameterizedTest
    @EnumSource(NonValidAccount.class)
    void refusesAsUnauthorized_whenNonValidAccountReadsAnAuthorization(NonValidAccount account) throws Exception {
        // given
        String baseUri = BASE_URI + ACME_PROFILE_NAME;
        URI requestUri = new URI(baseUri + "/authz/" + AUTHORIZATION_ID_PENDING);
        arrange(account);
        String requestJson = buildGetAuthorizationRequestJSON(requestUri, baseUri);

        // when
        ThrowingCallable getAuthorization = () -> acmeService
                .getAuthorization(ACME_PROFILE_NAME, AUTHORIZATION_ID_PENDING, requestJson, requestUri, false);

        // then
        assertThatThrownBy(getAuthorization)
                .isInstanceOfSatisfying(AcmeProblemDocumentException.class,
                        AcmeServiceITest::assertRefusedAsNonValidAccount);
    }

    @ParameterizedTest
    @EnumSource(NonValidAccount.class)
    void refusesAsUnauthorized_whenNonValidAccountDeactivatesAuthorization(NonValidAccount account) throws Exception {
        // given
        String baseUri = BASE_URI + ACME_PROFILE_NAME;
        URI requestUri = new URI(baseUri + "/authz/" + AUTHORIZATION_ID_PENDING);
        arrange(account);
        AuthorizationStatus statusBefore = acmeAuthorizationRepository
                .findByAuthorizationId(AUTHORIZATION_ID_PENDING)
                .orElseThrow()
                .getStatus();
        String requestJson = buildDeactivateRequestJSON(requestUri, baseUri);

        // when
        ThrowingCallable deactivate = () -> acmeService
                .getAuthorization(ACME_PROFILE_NAME, AUTHORIZATION_ID_PENDING, requestJson, requestUri, false);

        // then
        assertThatThrownBy(deactivate)
                .isInstanceOfSatisfying(AcmeProblemDocumentException.class,
                        AcmeServiceITest::assertRefusedAsNonValidAccount);
        assertThat(
                acmeAuthorizationRepository.findByAuthorizationId(AUTHORIZATION_ID_PENDING).orElseThrow().getStatus())
                .isEqualTo(statusBefore);
    }

    @Test
    void countsAFailedOrder_whenListingOrdersOfAnAccountWithAnExpiredOrder() throws Exception {
        // given
        URI requestUri = URI.create(BASE_URI + ACME_PROFILE_NAME + "/orders/" + ACME_ACCOUNT_ID_VALID);
        order1.setStatus(OrderStatus.READY);
        order1.setExpires(Date.from(Instant.now().minus(1, ChronoUnit.DAYS)));
        acmeOrderRepository.save(order1);

        // when
        acmeService.listOrders(ACME_PROFILE_NAME, ACME_ACCOUNT_ID_VALID, postAsGet(requestUri), requestUri, false);

        // then
        AcmeAccount acmeAccount = acmeAccountRepository.findByUuid(order1.getAcmeAccountUuid()).orElseThrow();
        assertThat(acmeAccount.getFailedOrders()).isEqualTo(1);
    }

    @Test
    void returnsOk_whenOrdersAreListedThroughTheRaProfile() throws Exception {
        // given
        URI requestUri = URI.create(RA_BASE_URI + RA_PROFILE_NAME + "/orders/" + ACME_ACCOUNT_ID_VALID);

        // when
        ResponseEntity<OrderList> orders = acmeService
                .listOrders(RA_PROFILE_NAME, ACME_ACCOUNT_ID_VALID, postAsGet(requestUri), requestUri, true);

        // then
        assertGetOrderList(orders);
    }

    @Test
    void listsTheUrlsOfTheAccountsOrders_whenTheAccountHasAnOrder() throws Exception {
        // given
        URI requestUri = URI.create(BASE_URI + ACME_PROFILE_NAME + "/orders/" + ACME_ACCOUNT_ID_VALID);
        String orderUrl = "http://localhost/v1/protocols/acme/" + ACME_PROFILE_NAME + "/order/" + ORDER_ID_VALID;

        // when
        ResponseEntity<OrderList> orders = acmeService
                .listOrders(ACME_PROFILE_NAME, ACME_ACCOUNT_ID_VALID, postAsGet(requestUri), requestUri, false);

        // then
        assertThat(orders.getBody().getOrders()).containsExactly(orderUrl);
    }

    @Test
    void listsTheRaProfileUrlsOfTheAccountsOrders_whenListedThroughTheRaProfile() throws Exception {
        // given
        String raProfilePath = "/v1/protocols/acme/raProfile/" + RA_PROFILE_NAME;
        currentRequest().setRequestURI(raProfilePath + "/orders/" + ACME_ACCOUNT_ID_VALID);
        URI requestUri = URI.create(RA_BASE_URI + RA_PROFILE_NAME + "/orders/" + ACME_ACCOUNT_ID_VALID);
        String orderUrl = "http://localhost" + raProfilePath + "/order/" + ORDER_ID_VALID;

        // when
        ResponseEntity<OrderList> orders = acmeService
                .listOrders(RA_PROFILE_NAME, ACME_ACCOUNT_ID_VALID, postAsGet(requestUri), requestUri, true);

        // then
        assertThat(orders.getBody().getOrders()).containsExactly(orderUrl);
    }

    @ParameterizedTest
    @ValueSource(strings = {OTHER_ACCOUNT_ID, ACME_ACCOUNT_ID_INVALID})
    void refusesAsUnauthorized_whenAccountListsOrdersOfAnotherAccount(String listedAccountId) throws Exception {
        // given
        otherAccount();
        URI requestUri = URI.create(BASE_URI + ACME_PROFILE_NAME + "/orders/" + listedAccountId);
        String signedByOwnerOfAnotherList = postAsGet(requestUri);

        // when
        ThrowingCallable listOrders = () -> acmeService
                .listOrders(ACME_PROFILE_NAME, listedAccountId, signedByOwnerOfAnotherList, requestUri, false);

        // then
        assertThatThrownBy(listOrders)
                .isInstanceOfSatisfying(AcmeProblemDocumentException.class,
                        refused -> assertRefusedWith(refused, HttpStatus.FORBIDDEN, Problem.UNAUTHORIZED));
    }

    @Test
    void refusesAsUnauthorized_whenAccountListsOrdersOfAnotherAccount_raProfileBased() throws Exception {
        // given
        URI requestUri = URI.create(RA_BASE_URI + RA_PROFILE_NAME + "/orders/" + ACME_ACCOUNT_ID_INVALID);
        String signedByOwnerOfAnotherList = postAsGet(requestUri);

        // when
        ThrowingCallable listOrders = () -> acmeService
                .listOrders(RA_PROFILE_NAME, ACME_ACCOUNT_ID_INVALID, signedByOwnerOfAnotherList, requestUri, true);

        // then
        assertThatThrownBy(listOrders)
                .isInstanceOfSatisfying(AcmeProblemDocumentException.class,
                        refused -> assertRefusedWith(refused, HttpStatus.FORBIDDEN, Problem.UNAUTHORIZED));
    }

    @ParameterizedTest
    @NullAndEmptySource
    void refusesAsMalformed_whenOrderIsRequestedWithoutBody(String missingBody) throws Exception {
        // given
        URI requestUri = URI.create(BASE_URI + ACME_PROFILE_NAME + "/order/" + ORDER_ID_VALID);

        // when
        ThrowingCallable getOrder = () -> acmeService
                .getOrder(ACME_PROFILE_NAME, ORDER_ID_VALID, missingBody, requestUri, false);

        // then
        assertThatThrownBy(getOrder)
                .isInstanceOfSatisfying(AcmeProblemDocumentException.class,
                        refused -> assertRefusedWith(refused, HttpStatus.BAD_REQUEST, Problem.MALFORMED));
    }

    @Test
    void refusesAsMalformed_whenOrderIsRequestedWithAPayload() throws Exception {
        // given
        URI requestUri = URI.create(BASE_URI + ACME_PROFILE_NAME + "/order/" + ORDER_ID_VALID);
        String payloadThatIsNotEmpty = signedWithAccountKey("{}", requestUri, BASE_URI + ACME_PROFILE_NAME);

        // when
        ThrowingCallable getOrder = () -> acmeService
                .getOrder(ACME_PROFILE_NAME, ORDER_ID_VALID, payloadThatIsNotEmpty, requestUri, false);

        // then
        assertThatThrownBy(getOrder).isInstanceOfSatisfying(AcmeProblemDocumentException.class, refused -> {
            assertRefusedWith(refused, HttpStatus.BAD_REQUEST, Problem.MALFORMED);
            assertThat(refused.getProblemDocument().getDetail())
                    .isEqualTo("A POST-as-GET request must have an empty payload");
        });
    }

    @ParameterizedTest
    @ValueSource(strings = {"A", "===="})
    void refusesAsMalformed_whenOrderIsRequestedWithAPayloadMemberThatDecodesToNothing(String rawPayload)
            throws Exception {
        // given
        URI requestUri = URI.create(BASE_URI + ACME_PROFILE_NAME + "/order/" + ORDER_ID_VALID);
        String requestJson = signedWithRawPayloadMember(rawPayload, requestUri, BASE_URI + ACME_PROFILE_NAME);

        // when
        ThrowingCallable getOrder = () -> acmeService
                .getOrder(ACME_PROFILE_NAME, ORDER_ID_VALID, requestJson, requestUri, false);

        // then
        assertThatThrownBy(getOrder).isInstanceOfSatisfying(AcmeProblemDocumentException.class, refused -> {
            assertRefusedWith(refused, HttpStatus.BAD_REQUEST, Problem.MALFORMED);
            assertThat(refused.getProblemDocument().getDetail())
                    .isEqualTo("A POST-as-GET request must have an empty payload");
        });
    }

    @Test
    void refusesAsUnauthorized_whenAnotherAccountReadsTheOrder() throws Exception {
        // given
        otherAccount();
        String baseUri = BASE_URI + ACME_PROFILE_NAME;
        URI requestUri = URI.create(baseUri + "/order/" + ORDER_ID_VALID);
        String signedByAnotherAccount = signedByOtherAccount("", requestUri, baseUri);

        // when
        ThrowingCallable getOrder = () -> acmeService
                .getOrder(ACME_PROFILE_NAME, ORDER_ID_VALID, signedByAnotherAccount, requestUri, false);

        // then
        assertThatThrownBy(getOrder)
                .isInstanceOfSatisfying(AcmeProblemDocumentException.class,
                        refused -> assertRefusedWith(refused, HttpStatus.FORBIDDEN, Problem.UNAUTHORIZED));
    }

    @ParameterizedTest
    @NullAndEmptySource
    void refusesAsMalformed_whenCertificateIsRequestedWithoutBody(String missingBody) throws Exception {
        // given
        order1.setCertificateId(CERTIFICATE_ID_VALID);
        acmeOrderRepository.save(order1);
        URI requestUri = URI.create(BASE_URI + ACME_PROFILE_NAME + "/cert/" + CERTIFICATE_ID_VALID);

        // when
        ThrowingCallable download = () -> acmeService
                .downloadCertificate(ACME_PROFILE_NAME, CERTIFICATE_ID_VALID, missingBody, requestUri, false);

        // then
        assertThatThrownBy(download)
                .isInstanceOfSatisfying(AcmeProblemDocumentException.class,
                        refused -> assertRefusedWith(refused, HttpStatus.BAD_REQUEST, Problem.MALFORMED));
    }

    @Test
    void refusesAsUnauthorized_whenAnotherAccountDownloadsTheCertificate() throws Exception {
        // given
        order1.setCertificateId(CERTIFICATE_ID_VALID);
        acmeOrderRepository.save(order1);
        otherAccount();
        String baseUri = BASE_URI + ACME_PROFILE_NAME;
        URI requestUri = URI.create(baseUri + "/cert/" + CERTIFICATE_ID_VALID);
        String signedByAnotherAccount = signedByOtherAccount("", requestUri, baseUri);

        // when
        ThrowingCallable download = () -> acmeService
                .downloadCertificate(ACME_PROFILE_NAME, CERTIFICATE_ID_VALID, signedByAnotherAccount, requestUri,
                        false);

        // then
        assertThatThrownBy(download)
                .isInstanceOfSatisfying(AcmeProblemDocumentException.class,
                        refused -> assertRefusedWith(refused, HttpStatus.FORBIDDEN, Problem.UNAUTHORIZED));
    }

    @Test
    void refusesAsUnauthorized_whenAnotherAccountValidatesTheChallenge() throws Exception {
        // given
        AcmeChallenge challenge = pendingDnsChallenge(pendingOrder("orderForeignChall"), "authForeignChall",
                "challengeForeignChall", "tokenForeignChall");
        otherAccount();
        String baseUri = BASE_URI + ACME_PROFILE_NAME;
        URI requestUri = URI.create(baseUri + "/chall/" + challenge.getChallengeId());
        String signedByAnotherAccount = signedByOtherAccount("{}", requestUri, baseUri);

        // when
        ThrowingCallable validate = () -> acmeService
                .validateChallenge(ACME_PROFILE_NAME, challenge.getChallengeId(), signedByAnotherAccount, requestUri,
                        false);

        // then
        assertThatThrownBy(validate)
                .isInstanceOfSatisfying(AcmeProblemDocumentException.class,
                        refused -> assertRefusedWith(refused, HttpStatus.FORBIDDEN, Problem.UNAUTHORIZED));
        assertThat(reload(challenge).getStatus()).isEqualTo(ChallengeStatus.PENDING);
    }

    @Test
    void returnsPendingChallenge_whenChallengeIsFetchedWithPostAsGet() throws Exception {
        // given
        AcmeChallenge challenge = pendingDnsChallenge(pendingOrder("orderFetchChall"), "authFetchChall",
                "challengeFetchChall", "tokenFetchChall");
        URI requestUri = URI.create(BASE_URI + ACME_PROFILE_NAME + "/chall/" + challenge.getChallengeId());
        String postAsGetFetch = postAsGet(requestUri);

        // when
        ResponseEntity<Challenge> response = acmeService
                .validateChallenge(ACME_PROFILE_NAME, challenge.getChallengeId(), postAsGetFetch, requestUri, false);

        // then
        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(Objects.requireNonNull(response.getBody()).getStatus()).isEqualTo(ChallengeStatus.PENDING);
        assertThat(reload(challenge).getStatus()).isEqualTo(ChallengeStatus.PENDING);
    }

    @ParameterizedTest
    @ValueSource(strings = {"A", "===="})
    void refusesAsMalformed_whenChallengeIsRequestedWithAPayloadMemberThatDecodesToNothing(String rawPayload)
            throws Exception {
        // given
        AcmeChallenge challenge = pendingDnsChallenge(pendingOrder("orderRawChall"), "authRawChall",
                "challengeRawChall", "tokenRawChall");
        URI requestUri = URI.create(BASE_URI + ACME_PROFILE_NAME + "/chall/" + challenge.getChallengeId());
        String requestJson = signedWithRawPayloadMember(rawPayload, requestUri, BASE_URI + ACME_PROFILE_NAME);

        // when
        ThrowingCallable validate = () -> acmeService
                .validateChallenge(ACME_PROFILE_NAME, challenge.getChallengeId(), requestJson, requestUri, false);

        // then
        assertThatThrownBy(validate)
                .isInstanceOfSatisfying(AcmeProblemDocumentException.class,
                        refused -> assertRefusedWith(refused, HttpStatus.BAD_REQUEST, Problem.MALFORMED));
        assertThat(reload(challenge).getStatus()).isEqualTo(ChallengeStatus.PENDING);
    }

    @ParameterizedTest
    @ValueSource(strings = {"[]", "\"text\""})
    void refusesAsMalformed_whenChallengeIsValidatedWithoutAnObjectPayload(String payloadThatIsNotAnObject)
            throws Exception {
        // given
        AcmeChallenge challenge = pendingDnsChallenge(pendingOrder("orderEmptyChall"), "authEmptyChall",
                "challengeEmptyChall", "tokenEmptyChall");
        URI requestUri = URI.create(BASE_URI + ACME_PROFILE_NAME + "/chall/" + challenge.getChallengeId());
        String signedPayload = signedWithAccountKey(payloadThatIsNotAnObject, requestUri, BASE_URI + ACME_PROFILE_NAME);

        // when
        ThrowingCallable validate = () -> acmeService
                .validateChallenge(ACME_PROFILE_NAME, challenge.getChallengeId(), signedPayload, requestUri, false);

        // then
        assertThatThrownBy(validate)
                .isInstanceOfSatisfying(AcmeProblemDocumentException.class,
                        AcmeServiceITest::assertRefusedAsMalformedPayload);
        assertThat(reload(challenge).getStatus()).isEqualTo(ChallengeStatus.PENDING);
    }

    @Test
    void refusesAsUnauthorized_whenAnotherAccountReadsAnExpiredOrder() throws Exception {
        // given
        AcmeOrder expiredOrder = pendingOrder("orderForeignExpired");
        expiredOrder.setExpires(new Date(System.currentTimeMillis() - 60_000));
        acmeOrderRepository.save(expiredOrder);
        int failedOrdersBefore = failedOrders(expiredOrder);
        otherAccount();
        String baseUri = BASE_URI + ACME_PROFILE_NAME;
        URI requestUri = URI.create(baseUri + "/order/orderForeignExpired");
        String signedByAnotherAccount = signedByOtherAccount("", requestUri, baseUri);

        // when
        ThrowingCallable getOrder = () -> acmeService
                .getOrder(ACME_PROFILE_NAME, "orderForeignExpired", signedByAnotherAccount, requestUri, false);

        // then
        assertThatThrownBy(getOrder)
                .isInstanceOfSatisfying(AcmeProblemDocumentException.class,
                        refused -> assertRefusedWith(refused, HttpStatus.FORBIDDEN, Problem.UNAUTHORIZED));
        assertThat(acmeOrderRepository.findByOrderId("orderForeignExpired").orElseThrow().getStatus())
                .isEqualTo(OrderStatus.PENDING);
        assertThat(failedOrders(expiredOrder)).isEqualTo(failedOrdersBefore);
    }

    @ParameterizedTest
    @EnumSource(SignedEndpoint.class)
    void refusesAsMalformed_whenRequestIsSignedWithAnInlineKey(SignedEndpoint endpoint) throws Exception {
        // given
        order1.setCertificateId(CERTIFICATE_ID_VALID);
        acmeOrderRepository.save(order1);
        AcmeChallenge challenge = pendingDnsChallenge(pendingOrder("orderInline"), "authInline", "challengeInline",
                "tokenInline");

        // when
        ThrowingCallable request = () -> callWithInlineKey(endpoint, challenge);

        // then
        assertThatThrownBy(request).isInstanceOfSatisfying(AcmeProblemDocumentException.class, refused -> {
            assertRefusedWith(refused, HttpStatus.BAD_REQUEST, Problem.MALFORMED);
            assertThat(refused.getProblemDocument().getDetail())
                    .isEqualTo("The request must be signed with the account key and name the account");
        });
        assertThat(reload(challenge).getStatus()).isEqualTo(ChallengeStatus.PENDING);
    }

    @ParameterizedTest
    @MethodSource("nonValidAccountsOnEverySignedEndpoint")
    void refusesAsUnauthorized_whenNonValidAccountSignsRequest(NonValidAccount account, SignedEndpoint endpoint)
            throws Exception {
        // given
        order1.setCertificateId(CERTIFICATE_ID_VALID);
        acmeOrderRepository.save(order1);
        AcmeChallenge challenge = pendingDnsChallenge(pendingOrder("orderNonValid"), "authNonValid",
                "challengeNonValid", "tokenNonValid");
        arrange(account);

        // when
        ThrowingCallable request = () -> callWithAccountKey(endpoint, challenge);

        // then
        assertThatThrownBy(request)
                .isInstanceOfSatisfying(AcmeProblemDocumentException.class,
                        AcmeServiceITest::assertRefusedAsNonValidAccount);
    }

    @ParameterizedTest
    @EnumSource(NonValidAccount.class)
    void refusesAsUnauthorized_whenNonValidAccountSignsForAnotherAccountsChallenge(NonValidAccount account)
            throws Exception {
        // given
        AcmeAccount other = otherAccount();
        AcmeOrder otherOrder = pendingOrder("orderOtherNonValid");
        otherOrder.setAcmeAccount(other);
        acmeOrderRepository.save(otherOrder);
        AcmeChallenge challenge = pendingDnsChallenge(otherOrder, "authOtherNonValid", "challengeOtherNonValid",
                "tokenOtherNonValid");
        arrange(account);

        // when
        ThrowingCallable validate = () -> validateChallenge(challenge);

        // then
        assertThatThrownBy(validate)
                .isInstanceOfSatisfying(AcmeProblemDocumentException.class,
                        AcmeServiceITest::assertRefusedAsNonValidAccount);
        assertThat(reload(challenge).getStatus()).isEqualTo(ChallengeStatus.PENDING);
    }

    @Test
    void returnsTheOrder_whenFetchedWithPostAsGet() throws Exception {
        // given
        URI requestUri = URI.create(BASE_URI + ACME_PROFILE_NAME + "/order/" + ORDER_ID_VALID);

        // when
        ResponseEntity<Order> order = acmeService
                .getOrder(ACME_PROFILE_NAME, ORDER_ID_VALID, postAsGet(requestUri), requestUri, false);

        // then
        assertThat(order.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(Objects.requireNonNull(order.getBody()).getStatus()).isEqualTo(OrderStatus.VALID);
    }

    @Test
    void returnsTheOrder_whenFetchedThroughTheRaProfile() throws Exception {
        // given
        URI requestUri = URI.create(RA_BASE_URI + RA_PROFILE_NAME + "/order/" + ORDER_ID_VALID);

        // when
        ResponseEntity<Order> order = acmeService
                .getOrder(RA_PROFILE_NAME, ORDER_ID_VALID, postAsGet(requestUri), requestUri, true);

        // then
        assertThat(order.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(Objects.requireNonNull(order.getBody()).getStatus()).isEqualTo(OrderStatus.VALID);
    }

    @Test
    void answersOrderWithDocumentedRetryAfter_whenProfileSetsNoRetryInterval() throws Exception {
        // given
        changeProfile(profile -> profile.setRetryInterval(null));
        URI requestUri = URI.create(BASE_URI + ACME_PROFILE_NAME + "/order/" + ORDER_ID_VALID);
        var documentedRetryInterval = "30";

        // when
        ResponseEntity<Order> order = acmeService
                .getOrder(ACME_PROFILE_NAME, ORDER_ID_VALID, postAsGet(requestUri), requestUri, false);

        // then
        assertThat(order.getHeaders().getFirst("Retry-After")).isEqualTo(documentedRetryInterval);
    }

    @Test
    void answersNewOrderWithDocumentedRetryAfter_whenProfileSetsNoRetryInterval() throws Exception {
        // given
        changeProfile(profile -> profile.setRetryInterval(null));
        String baseUri = BASE_URI + ACME_PROFILE_NAME;
        URI requestUri = new URI(baseUri + "/new-order");
        var documentedRetryInterval = "30";

        // when
        ResponseEntity<Order> order = acmeService
                .newOrder(ACME_PROFILE_NAME, buildNewOrderRequestJSON(requestUri, baseUri), requestUri, false);

        // then
        assertThat(order.getHeaders().getFirst("Retry-After")).isEqualTo(documentedRetryInterval);
    }

    @Test
    void answersAccountUpdateWithDocumentedRetryAfter_whenProfileSetsNoRetryInterval() throws Exception {
        // given
        changeProfile(profile -> profile.setRetryInterval(null));
        String baseUri = BASE_URI + ACME_PROFILE_NAME;
        URI requestUri = new URI(baseUri + "/acct/" + ACME_ACCOUNT_ID_VALID);
        var documentedRetryInterval = "30";

        // when
        ResponseEntity<Account> account = acmeService
                .updateAccount(ACME_PROFILE_NAME, ACME_ACCOUNT_ID_VALID,
                        buildDeactivateRequestJSON(requestUri, baseUri), requestUri, false);

        // then
        assertThat(account.getHeaders().getFirst("Retry-After")).isEqualTo(documentedRetryInterval);
    }

    @Test
    void expiresNewOrderAfterDocumentedValidity_whenProfileSetsNone() throws Exception {
        // given
        changeProfile(profile -> profile.setValidity(null));
        String baseUri = BASE_URI + ACME_PROFILE_NAME;
        URI requestUri = new URI(baseUri + "/new-order");
        var documentedValidity = Duration.ofSeconds(36000);
        Instant requested = Instant.now();

        // when
        ResponseEntity<Order> order = acmeService
                .newOrder(ACME_PROFILE_NAME, buildNewOrderRequestJSON(requestUri, baseUri), requestUri, false);

        // then
        Order created = Objects.requireNonNull(order.getBody());
        String authorizationUrl = created.getAuthorizations().get(0);
        AcmeAuthorization authorization = acmeAuthorizationRepository
                .findByAuthorizationId(authorizationUrl.substring(authorizationUrl.lastIndexOf('/') + 1))
                .orElseThrow();
        Instant earliest = requested.plus(documentedValidity).minusSeconds(1);
        Instant latest = Instant.now().plus(documentedValidity);
        assertThat(Instant.parse(created.getExpires())).isBetween(earliest, latest);
        assertThat(authorization.getExpires().toInstant()).isBetween(earliest, latest);
    }

    @Test
    void testKeyRollover() throws JOSEException, AcmeProblemDocumentException, NotFoundException {
        URI requestUri = URI.create(BASE_URI + ACME_PROFILE_NAME + "/key-change");
        ResponseEntity<?> response = acmeService
                .keyRollover(ACME_PROFILE_NAME, buildKeyRolloverRequestJSON(requestUri, BASE_URI + ACME_PROFILE_NAME),
                        requestUri, false);
        assertKeyRollover(response);
    }

    @Test
    void testKeyRollover_raProfileBased() throws JOSEException, AcmeProblemDocumentException, NotFoundException {
        URI requestUri = URI.create(RA_BASE_URI + RA_PROFILE_NAME + "/key-change");
        ResponseEntity<?> response = acmeService
                .keyRollover(RA_PROFILE_NAME, buildKeyRolloverRequestJSON(requestUri, RA_BASE_URI + RA_PROFILE_NAME),
                        requestUri, true);
        assertKeyRollover(response);
    }

    @ParameterizedTest
    @MethodSource("keyChangesToAnotherKeyType")
    void replacesAccountKey_whenNewKeyHasAnotherType(JWK accountKey, JWK newKey) throws Exception {
        // given
        String baseUri = BASE_URI + ACME_PROFILE_NAME;
        URI requestUri = new URI(baseUri + "/key-change");
        useAsAccountKey(accountKey);
        String requestJson = buildKeyChangeRequestJSON(requestUri, baseUri, accountKey, newKey);

        // when
        ResponseEntity<?> response = acmeService.keyRollover(ACME_PROFILE_NAME, requestJson, requestUri, false);

        // then
        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(acmeAccountRepository.findByAccountId(ACME_ACCOUNT_ID_VALID).orElseThrow().getPublicKey())
                .isEqualTo(encodePublicKey(newKey));
    }

    private void assertKeyRollover(ResponseEntity<?> response) {
        // status code is 200
        Assertions.assertEquals(HttpStatus.OK, response.getStatusCode());
        // contains Link header
        Assertions.assertNotNull(response.getHeaders().get("Link"));
    }

    /**
     * The expected record is accepted when the name also carries records left behind by earlier attempts, which a name
     * under continuous renewal regularly does.
     */
    @Test
    void testValidateChallenge_Dns01() throws AcmeProblemDocumentException, JOSEException, NotFoundException,
            NoSuchAlgorithmException, InvalidKeySpecException {
        AcmeChallenge challenge = pendingDnsChallenge(pendingOrder("orderDns01"), "authDns01", "challengeDns01",
                "tokenDns01");

        try (var mockedContext = mockTxtRecords(STALE_DNS_VALIDATION_TOKEN,
                expectedDnsValidationToken(challenge.getToken()))) {
            ResponseEntity<Challenge> response = validateChallenge(challenge);

            Assertions.assertEquals(HttpStatus.OK, response.getStatusCode());
            Assertions.assertEquals(ChallengeStatus.VALID, Objects.requireNonNull(response.getBody()).getStatus());
            Assertions.assertNull(response.getBody().getError());

            AcmeChallenge updatedChallenge = reload(challenge);
            Assertions.assertEquals(ChallengeStatus.VALID, updatedChallenge.getStatus());
            Assertions.assertNotNull(updatedChallenge.getValidated());
            Assertions.assertEquals(AuthorizationStatus.VALID, updatedChallenge.getAuthorization().getStatus());
            Assertions
                    .assertEquals(OrderStatus.READY,
                            acmeOrderRepository.findByOrderId("orderDns01").orElseThrow().getStatus());
            Assertions.assertEquals(1, mockedContext.constructed().size());
        }
    }

    /**
     * A challenge whose records do not match invalidates its authorization and order, so a client waiting for the
     * authorization to settle learns that validation failed instead of polling a permanently pending one.
     */
    @Test
    void invalidatesChallengeAuthorizationAndOrder_whenNoTxtRecordMatches() throws Exception {
        // given
        AcmeChallenge challenge = pendingDnsChallenge(pendingOrder("orderDns01Invalid"), "authDns01Invalid",
                "challengeDns01Invalid", "tokenDns01Invalid");

        try (var mockedContext = mockTxtRecords(STALE_DNS_VALIDATION_TOKEN)) {
            // when
            ResponseEntity<Challenge> response = validateChallenge(challenge);

            // then
            assertThat(Objects.requireNonNull(response.getBody()).getStatus()).isEqualTo(ChallengeStatus.INVALID);
            assertThat(response.getBody().getError().getType()).isEqualTo(Problem.INCORRECT_RESPONSE.getType());
            assertThat(response.getBody().getError().getDetail())
                    .contains(AcmeConstants.DNS_ACME_PREFIX + "example.com")
                    .doesNotContain(STALE_DNS_VALIDATION_TOKEN);

            AcmeChallenge updatedChallenge = reload(challenge);
            assertThat(updatedChallenge.getStatus()).isEqualTo(ChallengeStatus.INVALID);
            assertThat(updatedChallenge.getValidated()).isNull();
            assertThat(updatedChallenge.getErrorProblem()).isEqualTo(Problem.INCORRECT_RESPONSE);
            assertThat(updatedChallenge.getAuthorization().getStatus()).isEqualTo(AuthorizationStatus.INVALID);
            assertThat(acmeOrderRepository.findByOrderId("orderDns01Invalid").orElseThrow().getStatus())
                    .isEqualTo(OrderStatus.INVALID);
        }
    }

    /**
     * A client may accept the same challenge more than once. A challenge that has already settled reports its recorded
     * state and is not validated again, so a repeated request cannot revive a failed authorization.
     */
    @Test
    void testValidateChallenge_Dns01_settledChallengeIsNotValidatedAgain() throws AcmeProblemDocumentException,
            JOSEException, NotFoundException, NoSuchAlgorithmException, InvalidKeySpecException {
        AcmeChallenge challenge = pendingDnsChallenge(pendingOrder("orderDns01Settled"), "authDns01Settled",
                "challengeDns01Settled", "tokenDns01Settled");
        challenge.setStatus(ChallengeStatus.INVALID);
        challenge.setErrorProblem(Problem.DNS);
        challenge.setErrorDetail("No TXT record found at " + AcmeConstants.DNS_ACME_PREFIX + "example.com");
        acmeChallengeRepository.save(challenge);

        try (var mockedContext = mockTxtRecords(expectedDnsValidationToken(challenge.getToken()))) {
            ResponseEntity<Challenge> response = validateChallenge(challenge);

            Assertions.assertEquals(HttpStatus.OK, response.getStatusCode());
            Assertions.assertEquals(ChallengeStatus.INVALID, Objects.requireNonNull(response.getBody()).getStatus());
            Assertions.assertEquals(Problem.DNS.getType(), response.getBody().getError().getType());
            Assertions.assertEquals(ChallengeStatus.INVALID, reload(challenge).getStatus());
            Assertions.assertTrue(mockedContext.constructed().isEmpty());
        }
    }

    /**
     * An authorization that has already failed is terminal (RFC 8555 section 7.1.6), so the challenge still pending
     * beside the failed one cannot revive it even once the record it expects is published.
     */
    @Test
    void testValidateChallenge_Dns01_failedAuthorizationIsNotRevived() throws AcmeProblemDocumentException,
            JOSEException, NotFoundException, NoSuchAlgorithmException, InvalidKeySpecException {
        AcmeChallenge challenge = pendingDnsChallenge(pendingOrder("orderDns01Failed"), "authDns01Failed",
                "challengeDns01Failed", "tokenDns01Failed");
        AcmeAuthorization authorization = challenge.getAuthorization();
        authorization.setStatus(AuthorizationStatus.INVALID);
        acmeAuthorizationRepository.save(authorization);

        try (var mockedContext = mockTxtRecords(expectedDnsValidationToken(challenge.getToken()))) {
            ResponseEntity<Challenge> response = validateChallenge(challenge);

            Assertions.assertEquals(ChallengeStatus.PENDING, Objects.requireNonNull(response.getBody()).getStatus());
            Assertions.assertEquals(ChallengeStatus.PENDING, reload(challenge).getStatus());
            Assertions
                    .assertEquals(AuthorizationStatus.INVALID,
                            acmeAuthorizationRepository
                                    .findByAuthorizationId("authDns01Failed")
                                    .orElseThrow()
                                    .getStatus());
            Assertions.assertTrue(mockedContext.constructed().isEmpty());
        }
    }

    /**
     * The recorded reason names the challenge record, so it grows with the identifier and can exceed the width a
     * generated schema gives a plain string column. It has to persist in full.
     */
    @Test
    void testValidateChallenge_recordedReasonPersistsInFull() {
        AcmeChallenge challenge = pendingDnsChallenge(pendingOrder("orderDns01Detail"), "authDns01Detail",
                "challengeDns01Detail", "tokenDns01Detail");
        String recordName = AcmeConstants.DNS_ACME_PREFIX + "a".repeat(250) + ".example.com";
        String detail = "No TXT record at " + recordName + " matches the expected key authorization";
        challenge.setErrorProblem(Problem.DNS);
        challenge.setErrorDetail(detail);

        acmeChallengeRepository.saveAndFlush(challenge);

        Assertions.assertTrue(detail.length() > 255);
        Assertions.assertEquals(detail, reload(challenge).getErrorDetail());
    }

    /**
     * An instance that does not yet propagate a failure leaves the authorization pending behind the failed challenge. A
     * client asking for that authorization is answered with the settled state instead of waiting for it to change.
     */
    @Test
    void testGetAuthorization_settlesAuthorizationLeftPendingBehindFailedChallenge() throws Exception {
        AcmeChallenge challenge = failedChallengeLeftUnpropagated("orderStale", "authStale", "challengeStale");
        int failedOrdersBefore = failedOrders(challenge);
        String baseUri = BASE_URI + ACME_PROFILE_NAME;
        URI requestUri = new URI(baseUri + "/authz/authStale");

        ResponseEntity<Authorization> response = acmeService
                .getAuthorization(ACME_PROFILE_NAME, "authStale", buildGetAuthorizationRequestJSON(requestUri, baseUri),
                        requestUri, false);

        Assertions.assertEquals(AuthorizationStatus.INVALID, Objects.requireNonNull(response.getBody()).getStatus());
        Assertions
                .assertEquals(AuthorizationStatus.INVALID,
                        acmeAuthorizationRepository.findByAuthorizationId("authStale").orElseThrow().getStatus());
        Assertions
                .assertEquals(OrderStatus.INVALID,
                        acmeOrderRepository.findByOrderId("orderStale").orElseThrow().getStatus());
        Assertions.assertEquals(failedOrdersBefore + 1, failedOrders(challenge));
    }

    @Test
    void testValidateChallenge_settlesAuthorizationLeftPendingBehindFailedChallenge() throws Exception {
        AcmeChallenge challenge = failedChallengeLeftUnpropagated("orderStaleChall", "authStaleChall",
                "challengeStaleChall");

        try (var mockedContext = mockTxtRecords(STALE_DNS_VALIDATION_TOKEN)) {
            ResponseEntity<Challenge> response = validateChallenge(challenge);

            Assertions.assertEquals(ChallengeStatus.INVALID, Objects.requireNonNull(response.getBody()).getStatus());
            Assertions
                    .assertEquals(AuthorizationStatus.INVALID,
                            acmeAuthorizationRepository
                                    .findByAuthorizationId("authStaleChall")
                                    .orElseThrow()
                                    .getStatus());
            Assertions
                    .assertEquals(OrderStatus.INVALID,
                            acmeOrderRepository.findByOrderId("orderStaleChall").orElseThrow().getStatus());
            Assertions.assertTrue(mockedContext.constructed().isEmpty());
        }
    }

    /**
     * An order left open behind a failed authorization is settled before it is answered, so it is reported the way an
     * invalid order is reported.
     */
    @Test
    void settlesTheOrderAsInvalid_whenItIsLeftPendingBehindAFailedAuthorization() throws Exception {
        // given
        AcmeOrder order = orderLeftOpenBehindFailedAuthorization("orderStaleGet", "authStaleGet", OrderStatus.PENDING);
        int failedOrdersBefore = failedOrders(order);
        URI requestUri = new URI(BASE_URI + ACME_PROFILE_NAME + "/order/orderStaleGet");

        // when
        ResponseEntity<Order> response = acmeService
                .getOrder(ACME_PROFILE_NAME, "orderStaleGet", postAsGet(requestUri), requestUri, false);

        // then
        assertThat(Objects.requireNonNull(response.getBody()).getStatus()).isEqualTo(OrderStatus.INVALID);
        assertThat(acmeOrderRepository.findByOrderId("orderStaleGet").orElseThrow().getStatus())
                .isEqualTo(OrderStatus.INVALID);
        assertThat(failedOrders(order)).isEqualTo(failedOrdersBefore + 1);
    }

    /**
     * An order cannot be finalized while one of its authorizations has failed, however it came to be ready.
     */
    @Test
    void refusesAsNotReady_whenTheOrderIsLeftReadyBehindAFailedAuthorization() throws Exception {
        // given
        orderLeftOpenBehindFailedAuthorization("orderStaleFin", "authStaleFin", OrderStatus.READY);
        String baseUri = BASE_URI + ACME_PROFILE_NAME;
        URI requestUri = new URI(baseUri + "/order/orderStaleFin/finalize");
        String requestJson = buildFinalizeRequestJSON(requestUri, baseUri);

        // when
        ThrowingCallable finalize = () -> finalizeInRequest(ACME_PROFILE_NAME, "orderStaleFin", requestJson, requestUri,
                false);

        // then
        assertThatThrownBy(finalize)
                .isInstanceOfSatisfying(AcmeProblemDocumentException.class,
                        refused -> assertThat(refused.getProblemDocument().getType())
                                .isEqualTo(Problem.ORDER_NOT_READY.getType()));
        assertThat(acmeOrderRepository.findByOrderId("orderStaleFin").orElseThrow().getStatus())
                .isEqualTo(OrderStatus.INVALID);
    }

    /**
     * The order is asked for before its authorization ever was: the failed challenge under the still-pending
     * authorization is what settles it.
     */
    @Test
    void settlesTheOrderAsInvalid_whenItsAuthorizationIsPendingBehindAFailedChallenge() throws Exception {
        // given
        failedChallengeLeftUnpropagated("orderStaleChall2", "authStaleChall2", "challengeStaleChall2");
        URI requestUri = new URI(BASE_URI + ACME_PROFILE_NAME + "/order/orderStaleChall2");

        // when
        ResponseEntity<Order> response = acmeService
                .getOrder(ACME_PROFILE_NAME, "orderStaleChall2", postAsGet(requestUri), requestUri, false);

        // then
        assertThat(Objects.requireNonNull(response.getBody()).getStatus()).isEqualTo(OrderStatus.INVALID);
        assertThat(acmeAuthorizationRepository.findByAuthorizationId("authStaleChall2").orElseThrow().getStatus())
                .isEqualTo(AuthorizationStatus.INVALID);
        assertThat(acmeOrderRepository.findByOrderId("orderStaleChall2").orElseThrow().getStatus())
                .isEqualTo(OrderStatus.INVALID);
    }

    @Test
    void refusesAsNotReady_whenTheAuthorizationIsStillPendingBehindAFailedChallenge() throws Exception {
        // given
        AcmeChallenge challenge = failedChallengeLeftUnpropagated("orderStaleFin2", "authStaleFin2",
                "challengeStaleFin2");
        AcmeOrder order = challenge.getAuthorization().getOrder();
        order.setStatus(OrderStatus.READY);
        acmeOrderRepository.save(order);
        String baseUri = BASE_URI + ACME_PROFILE_NAME;
        URI requestUri = new URI(baseUri + "/order/orderStaleFin2/finalize");
        String requestJson = buildFinalizeRequestJSON(requestUri, baseUri);

        // when
        ThrowingCallable finalize = () -> finalizeInRequest(ACME_PROFILE_NAME, "orderStaleFin2", requestJson,
                requestUri, false);

        // then
        assertThatThrownBy(finalize)
                .isInstanceOfSatisfying(AcmeProblemDocumentException.class,
                        refused -> assertThat(refused.getProblemDocument().getType())
                                .isEqualTo(Problem.ORDER_NOT_READY.getType()));
        assertThat(acmeAuthorizationRepository.findByAuthorizationId("authStaleFin2").orElseThrow().getStatus())
                .isEqualTo(AuthorizationStatus.INVALID);
        assertThat(acmeOrderRepository.findByOrderId("orderStaleFin2").orElseThrow().getStatus())
                .isEqualTo(OrderStatus.INVALID);
    }

    /**
     * A certificate has already been issued for the order, so a challenge validated afterwards leaves the order and the
     * account's counts as they are.
     */
    @Test
    void testValidateChallenge_leavesAnOrderWithAnIssuedCertificateAlone() throws Exception {
        AcmeChallenge challenge = pendingDnsChallenge(order1, "authIssued", "challengeIssued", "tokenIssued");
        int failedOrdersBefore = failedOrders(challenge);

        try (var mockedContext = mockTxtRecords(expectedDnsValidationToken(challenge.getToken()))) {
            ResponseEntity<Challenge> response = validateChallenge(challenge);

            Assertions.assertEquals(ChallengeStatus.VALID, Objects.requireNonNull(response.getBody()).getStatus());
            Assertions
                    .assertEquals(OrderStatus.VALID,
                            acmeOrderRepository.findByOrderId(ORDER_ID_VALID).orElseThrow().getStatus());
            Assertions.assertEquals(failedOrdersBefore, failedOrders(challenge));
            Assertions.assertEquals(1, mockedContext.constructed().size());
        }
    }

    /**
     * A multi-identifier order has an authorization per identifier and becomes ready only once every one of them has
     * been proven.
     */
    @Test
    void testValidateChallenge_multiIdentifierOrderBecomesReadyOnlyWhenEveryAuthorizationIsValid() throws Exception {
        AcmeOrder order = pendingOrder("orderMulti");
        AcmeChallenge first = pendingDnsChallenge(order, "authMulti1", "challengeMulti1", "tokenMulti1");
        AcmeChallenge second = pendingDnsChallenge(order, "authMulti2", "challengeMulti2", "tokenMulti2");

        try (var mockedContext = mockTxtRecords(expectedDnsValidationToken(first.getToken()))) {
            validateChallenge(first);
        }
        Assertions
                .assertEquals(OrderStatus.PENDING,
                        acmeOrderRepository.findByOrderId("orderMulti").orElseThrow().getStatus());

        try (var mockedContext = mockTxtRecords(expectedDnsValidationToken(second.getToken()))) {
            validateChallenge(second);
        }
        Assertions
                .assertEquals(OrderStatus.READY,
                        acmeOrderRepository.findByOrderId("orderMulti").orElseThrow().getStatus());
    }

    /**
     * Two accepts of one challenge can overlap: the second finds the challenge settled under the order lock and leaves
     * the recorded outcome alone instead of applying its own.
     */
    @Test
    void testWriter_leavesAChallengeSettledMeanwhileAlone() {
        AcmeChallenge challenge = failedChallengeLeftUnpropagated("orderRaced", "authRaced", "challengeRaced");
        AcmeAuthorization authorization = challenge.getAuthorization();
        authorization.setStatus(AuthorizationStatus.INVALID);
        acmeAuthorizationRepository.save(authorization);

        AcmeChallenge outcome = acmeChallengeWriter
                .applyValidationResult(authorization.getOrder().getUuid(), "challengeRaced",
                        ChallengeValidationResult.success());

        Assertions.assertEquals(ChallengeStatus.INVALID, outcome.getStatus());
        Assertions.assertEquals(AuthorizationStatus.INVALID, reload(challenge).getAuthorization().getStatus());
    }

    /**
     * The failed-order count is incremented in the database, so counting twice yields two whatever the entity held.
     */
    @Test
    void testWriter_countsFailedOrdersInTheDatabase() {
        UUID accountUuid = order1.getAcmeAccountUuid();
        int before = acmeAccountRepository.findByUuid(accountUuid).orElseThrow().getFailedOrders();

        acmeChallengeWriter.countFailedOrder(accountUuid);
        acmeChallengeWriter.countFailedOrder(accountUuid);

        Assertions
                .assertEquals(before + 2,
                        acmeAccountRepository.findByUuid(accountUuid).orElseThrow().getFailedOrders());
    }

    /**
     * An authorization left pending behind a failed challenge is settled before its expiry is enforced, so the request
     * is still refused but the rows no longer stay pending.
     */
    @Test
    void testGetAuthorization_settlesAnExpiredStaleAuthorizationBeforeRefusingIt() throws Exception {
        AcmeChallenge challenge = failedChallengeLeftUnpropagated("orderStaleExp", "authStaleExp", "challengeStaleExp");
        AcmeAuthorization authorization = challenge.getAuthorization();
        authorization.setExpires(new Date(System.currentTimeMillis() - 60_000));
        acmeAuthorizationRepository.save(authorization);
        String baseUri = BASE_URI + ACME_PROFILE_NAME;
        URI requestUri = new URI(baseUri + "/authz/authStaleExp");

        Assertions
                .assertThrows(AcmeProblemDocumentException.class,
                        () -> acmeService
                                .getAuthorization(ACME_PROFILE_NAME, "authStaleExp",
                                        buildGetAuthorizationRequestJSON(requestUri, baseUri), requestUri, false));

        Assertions
                .assertEquals(AuthorizationStatus.INVALID,
                        acmeAuthorizationRepository.findByAuthorizationId("authStaleExp").orElseThrow().getStatus());
        Assertions
                .assertEquals(OrderStatus.INVALID,
                        acmeOrderRepository.findByOrderId("orderStaleExp").orElseThrow().getStatus());
    }

    /**
     * An order left open behind a failed authorization is settled before its expiry is enforced, so the request is
     * still refused but the row no longer stays open.
     */
    @Test
    void refusesAsMalformed_whenAnExpiredOrderIsLeftOpenBehindAFailedAuthorization() throws Exception {
        // given
        AcmeOrder order = orderLeftOpenBehindFailedAuthorization("orderStaleExpired", "authStaleExpired",
                OrderStatus.READY);
        order.setExpires(new Date(System.currentTimeMillis() - 60_000));
        acmeOrderRepository.save(order);
        URI requestUri = new URI(BASE_URI + ACME_PROFILE_NAME + "/order/orderStaleExpired");

        // when
        ThrowingCallable getExpiredOrder = () -> acmeService
                .getOrder(ACME_PROFILE_NAME, "orderStaleExpired", postAsGet(requestUri), requestUri, false);

        // then
        assertThatThrownBy(getExpiredOrder)
                .isInstanceOfSatisfying(AcmeProblemDocumentException.class,
                        refused -> assertThat(refused.getProblemDocument().getType())
                                .isEqualTo(Problem.MALFORMED.getType()));
        assertThat(acmeOrderRepository.findByOrderId("orderStaleExpired").orElseThrow().getStatus())
                .isEqualTo(OrderStatus.INVALID);
    }

    /**
     * A client deactivates an authorization by posting its status (RFC 8555 section 7.5.2).
     */
    @Test
    void testGetAuthorization_deactivatesTheAuthorizationOnRequest() throws Exception {
        pendingDnsChallenge(pendingOrder("orderDeact"), "authDeact", "challengeDeact", "tokenDeact");
        String baseUri = BASE_URI + ACME_PROFILE_NAME;
        URI requestUri = new URI(baseUri + "/authz/authDeact");

        ResponseEntity<Authorization> response = acmeService
                .getAuthorization(ACME_PROFILE_NAME, "authDeact", buildDeactivateRequestJSON(requestUri, baseUri),
                        requestUri, false);

        Assertions
                .assertEquals(AuthorizationStatus.DEACTIVATED, Objects.requireNonNull(response.getBody()).getStatus());
        Assertions
                .assertEquals(AuthorizationStatus.DEACTIVATED,
                        acmeAuthorizationRepository.findByAuthorizationId("authDeact").orElseThrow().getStatus());
        Assertions
                .assertEquals(OrderStatus.INVALID,
                        acmeOrderRepository.findByOrderId("orderDeact").orElseThrow().getStatus());
    }

    /**
     * A request that both settles a stale sibling and deactivates the asked-for authorization runs in one transaction;
     * the settlement of the sibling must survive the second lock on the order.
     */
    @Test
    void testGetAuthorization_deactivationKeepsTheSettlementOfAStaleSibling() throws Exception {
        AcmeOrder order = pendingOrder("orderDeactSibling");
        AcmeChallenge stale = pendingDnsChallenge(order, "authDeactStale", "challengeDeactStale", "tokenDeactStale");
        stale.setStatus(ChallengeStatus.INVALID);
        acmeChallengeRepository.save(stale);
        pendingDnsChallenge(order, "authDeactTarget", "challengeDeactTarget", "tokenDeactTarget");
        String baseUri = BASE_URI + ACME_PROFILE_NAME;
        URI requestUri = new URI(baseUri + "/authz/authDeactTarget");

        acmeService
                .getAuthorization(ACME_PROFILE_NAME, "authDeactTarget", buildDeactivateRequestJSON(requestUri, baseUri),
                        requestUri, false);

        Assertions
                .assertEquals(AuthorizationStatus.INVALID,
                        acmeAuthorizationRepository.findByAuthorizationId("authDeactStale").orElseThrow().getStatus());
        Assertions
                .assertEquals(AuthorizationStatus.DEACTIVATED,
                        acmeAuthorizationRepository.findByAuthorizationId("authDeactTarget").orElseThrow().getStatus());
        Assertions
                .assertEquals(OrderStatus.INVALID,
                        acmeOrderRepository.findByOrderId("orderDeactSibling").orElseThrow().getStatus());
    }

    /**
     * An authorization can be read or deactivated only by the account that placed its order.
     */
    @Test
    void testGetAuthorization_refusesAnotherAccount() throws Exception {
        pendingDnsChallenge(pendingOrder("orderForeign"), "authForeign", "challengeForeign", "tokenForeign");
        otherAccount();
        String baseUri = BASE_URI + ACME_PROFILE_NAME;
        URI requestUri = new URI(baseUri + "/authz/authForeign");

        AcmeProblemDocumentException refused = Assertions
                .assertThrows(AcmeProblemDocumentException.class,
                        () -> acmeService
                                .getAuthorization(ACME_PROFILE_NAME, "authForeign",
                                        signedByOtherAccount("{\"status\":\"deactivated\"}", requestUri, baseUri),
                                        requestUri, false));

        Assertions.assertEquals(Problem.UNAUTHORIZED.getType(), refused.getProblemDocument().getType());
        Assertions
                .assertEquals(AuthorizationStatus.PENDING,
                        acmeAuthorizationRepository.findByAuthorizationId("authForeign").orElseThrow().getStatus());
    }

    @Test
    void refusesAsMalformed_whenAuthorizationIsRequestedWithAnInlineKey() throws Exception {
        // given
        pendingDnsChallenge(pendingOrder("orderInlineKey"), "authInlineKey", "challengeInlineKey", "tokenInlineKey");
        String baseUri = BASE_URI + ACME_PROFILE_NAME;
        URI requestUri = new URI(baseUri + "/authz/authInlineKey");
        JWSObjectJSON jwsObjectJSON = new JWSObjectJSON(new Payload(""));
        jwsObjectJSON
                .sign(new JWSHeader.Builder(JWSAlgorithm.RS256)
                        .jwk(rsa2048PublicJWK)
                        .customParam(NONCE_HEADER_CUSTOM_PARAM, AcmeTestUtil.saveFreshNonce(acmeNonceRepository))
                        .customParam(URL_HEADER_CUSTOM_PARAM, requestUri.toString())
                        .build(), rsa2048Signer);

        // when
        ThrowingCallable getAuthorization = () -> acmeService
                .getAuthorization(ACME_PROFILE_NAME, "authInlineKey", jwsObjectJSON.serializeFlattened(), requestUri,
                        false);

        // then
        assertThatThrownBy(getAuthorization)
                .isInstanceOfSatisfying(AcmeProblemDocumentException.class,
                        refused -> assertThat(refused.getProblemDocument().getType())
                                .isEqualTo(Problem.MALFORMED.getType()));
    }

    /**
     * An order can be finalized only by the account that placed it.
     */
    @Test
    void refusesAsUnauthorized_whenAnotherAccountFinalizesTheOrder() throws Exception {
        // given
        AcmeOrder order = pendingOrder("orderForeignFin");
        order.setStatus(OrderStatus.READY);
        acmeOrderRepository.save(order);
        otherAccount();
        String baseUri = BASE_URI + ACME_PROFILE_NAME;
        URI requestUri = new URI(baseUri + "/order/orderForeignFin/finalize");
        String signedByAnotherAccount = signedByOtherAccount("{\"csr\":\"MIIB\"}", requestUri, baseUri);

        // when
        ThrowingCallable finalize = () -> finalizeInRequest(ACME_PROFILE_NAME, "orderForeignFin",
                signedByAnotherAccount, requestUri, false);

        // then
        assertThatThrownBy(finalize)
                .isInstanceOfSatisfying(AcmeProblemDocumentException.class,
                        refused -> assertThat(refused.getProblemDocument().getType())
                                .isEqualTo(Problem.UNAUTHORIZED.getType()));
        assertThat(acmeOrderRepository.findByOrderId("orderForeignFin").orElseThrow().getStatus())
                .isEqualTo(OrderStatus.READY);
    }

    @ParameterizedTest
    @EnumSource(NonValidAccount.class)
    void refusesAsNotOwner_whenAnotherAccountUpdatesANonValidAccount(NonValidAccount account) throws Exception {
        // given
        otherAccount();
        arrange(account);
        String baseUri = BASE_URI + ACME_PROFILE_NAME;
        URI requestUri = new URI(baseUri + "/acct/" + ACME_ACCOUNT_ID_VALID);
        String requestJson = signedByOtherAccount("{\"contact\":[\"mailto:other@example.com\"]}", requestUri, baseUri);

        // when
        ThrowingCallable update = () -> acmeService
                .updateAccount(ACME_PROFILE_NAME, ACME_ACCOUNT_ID_VALID, requestJson, requestUri, false);

        // then
        assertThatThrownBy(update)
                .isInstanceOfSatisfying(AcmeProblemDocumentException.class, AcmeServiceITest::assertRefusedAsNotOwner);
    }

    @Test
    void refusesAsNotOwner_whenAnotherAccountUpdatesAnAccountThatDoesNotExist() throws Exception {
        // given
        otherAccount();
        var missingAccountId = "missingAccount";
        String baseUri = BASE_URI + ACME_PROFILE_NAME;
        URI requestUri = new URI(baseUri + "/acct/" + missingAccountId);
        String requestJson = signedByOtherAccount("{}", requestUri, baseUri);

        // when
        ThrowingCallable update = () -> acmeService
                .updateAccount(ACME_PROFILE_NAME, missingAccountId, requestJson, requestUri, false);

        // then
        assertThatThrownBy(update)
                .isInstanceOfSatisfying(AcmeProblemDocumentException.class, AcmeServiceITest::assertRefusedAsNotOwner);
    }

    @ParameterizedTest
    @EnumSource(NonValidAccount.class)
    void refusesAsNotOwner_whenAnotherAccountChangesTheKeyOfANonValidAccount(NonValidAccount account) throws Exception {
        // given
        otherAccount();
        arrange(account);
        String baseUri = BASE_URI + ACME_PROFILE_NAME;
        URI requestUri = new URI(baseUri + "/key-change");
        String innerJws = buildInnerKeyChangeJws(requestUri, baseUri, new RSAKeyGenerator(2048).generate());
        String requestJson = signedByOtherAccount(innerJws, requestUri, baseUri);

        // when
        ThrowingCallable keyChange = () -> acmeService.keyRollover(ACME_PROFILE_NAME, requestJson, requestUri, false);

        // then
        assertThatThrownBy(keyChange)
                .isInstanceOfSatisfying(AcmeProblemDocumentException.class, AcmeServiceITest::assertRefusedAsNotOwner);
    }

    @ParameterizedTest
    @EnumSource(NonValidAccount.class)
    void refusesAsNotOwner_whenAnotherAccountFinalizesAnOrderOfANonValidAccount(NonValidAccount account)
            throws Exception {
        // given
        AcmeOrder order = pendingOrder("orderForeignFinNonValid");
        order.setStatus(OrderStatus.READY);
        acmeOrderRepository.save(order);
        otherAccount();
        arrange(account);
        String baseUri = BASE_URI + ACME_PROFILE_NAME;
        URI requestUri = new URI(baseUri + "/order/orderForeignFinNonValid/finalize");
        String signedByAnotherAccount = signedByOtherAccount("{\"csr\":\"MIIB\"}", requestUri, baseUri);

        // when
        ThrowingCallable finalize = () -> finalizeInRequest(ACME_PROFILE_NAME, "orderForeignFinNonValid",
                signedByAnotherAccount, requestUri, false);

        // then
        assertThatThrownBy(finalize)
                .isInstanceOfSatisfying(AcmeProblemDocumentException.class, AcmeServiceITest::assertRefusedAsNotOwner);
    }

    @Test
    void refusesAsNotOwnerWithoutSettlingTheOrder_whenAnotherAccountFinalizesAnExpiredOrder() throws Exception {
        // given
        AcmeOrder expiredOrder = orderLeftOpenBehindFailedAuthorization("orderForeignFinExpired",
                "authForeignFinExpired", OrderStatus.READY);
        expiredOrder.setExpires(new Date(System.currentTimeMillis() - 60_000));
        acmeOrderRepository.save(expiredOrder);
        int failedOrdersBefore = failedOrders(expiredOrder);
        otherAccount();
        String baseUri = BASE_URI + ACME_PROFILE_NAME;
        URI requestUri = new URI(baseUri + "/order/orderForeignFinExpired/finalize");
        String signedByAnotherAccount = signedByOtherAccount("{\"csr\":\"MIIB\"}", requestUri, baseUri);

        // when
        ThrowingCallable finalize = () -> finalizeInRequest(ACME_PROFILE_NAME, "orderForeignFinExpired",
                signedByAnotherAccount, requestUri, false);

        // then
        assertThatThrownBy(finalize)
                .isInstanceOfSatisfying(AcmeProblemDocumentException.class, AcmeServiceITest::assertRefusedAsNotOwner);
        assertThat(acmeOrderRepository.findByOrderId("orderForeignFinExpired").orElseThrow().getStatus())
                .isEqualTo(OrderStatus.READY);
        assertThat(failedOrders(expiredOrder)).isEqualTo(failedOrdersBefore);
    }

    private AcmeAccount otherAccount() throws JOSEException {
        AcmeAccount other = new AcmeAccount();
        other.setStatus(AccountStatus.VALID);
        other.setEnabled(true);
        other.setAccountId(OTHER_ACCOUNT_ID);
        other.setTermsOfServiceAgreed(true);
        other.setAcmeProfile(order1.getAcmeAccount().getAcmeProfile());
        other.setRaProfile(order1.getAcmeAccount().getRaProfile());
        other.setPublicKey(Base64.getEncoder().encodeToString(newRsa2048PublicJWK.toPublicKey().getEncoded()));
        return acmeAccountRepository.save(other);
    }

    private String signedByOtherAccount(String payload, URI requestUri, String baseUri) throws JOSEException {
        JWSObjectJSON jwsObjectJSON = new JWSObjectJSON(new Payload(payload));
        jwsObjectJSON
                .sign(new JWSHeader.Builder(JWSAlgorithm.RS256)
                        .keyID(baseUri + "/acct/" + OTHER_ACCOUNT_ID)
                        .customParam(NONCE_HEADER_CUSTOM_PARAM, AcmeTestUtil.saveFreshNonce(acmeNonceRepository))
                        .customParam(URL_HEADER_CUSTOM_PARAM, requestUri.toString())
                        .build(), newRsa2048Signer);
        return jwsObjectJSON.serializeFlattened();
    }

    /**
     * A request that deactivates whatever it is addressed to: the payload is the same for an account and for an
     * authorization (RFC 8555 sections 7.3.6 and 7.5.2).
     */
    private String buildDeactivateRequestJSON(URI requestUri, String baseUri) throws JOSEException {
        JWSObjectJSON jwsObjectJSON = new JWSObjectJSON(new Payload("{\"status\":\"deactivated\"}"));
        jwsObjectJSON
                .sign(new JWSHeader.Builder(JWSAlgorithm.RS256)
                        .keyID(baseUri + "/acct/" + ACME_ACCOUNT_ID_VALID)
                        .customParam(NONCE_HEADER_CUSTOM_PARAM, AcmeTestUtil.saveFreshNonce(acmeNonceRepository))
                        .customParam(URL_HEADER_CUSTOM_PARAM, requestUri.toString())
                        .build(), rsa2048Signer);
        return jwsObjectJSON.serializeFlattened();
    }

    @Test
    void testValidateChallenge_refusesAnAuthorizationWithoutAnIdentifier() {
        AcmeChallenge challenge = pendingDnsChallenge(pendingOrder("orderNoId"), "authNoId", "challengeNoId",
                "tokenNoId");
        AcmeAuthorization authorization = challenge.getAuthorization();
        authorization.setIdentifier(null);
        acmeAuthorizationRepository.save(authorization);

        AcmeProblemDocumentException refused = Assertions
                .assertThrows(AcmeProblemDocumentException.class, () -> validateChallenge(challenge));

        Assertions.assertEquals(Problem.SERVER_INTERNAL.getType(), refused.getProblemDocument().getType());
        Assertions.assertEquals(ChallengeStatus.PENDING, reload(challenge).getStatus());
    }

    /**
     * An order the previous behaviour let finalize despite a failed authorization already has its certificate. Polling
     * that authorization settles it, but the order keeps its status and is not counted as failed.
     */
    @Test
    void testGetAuthorization_doesNotFailAnOrderWhoseCertificateWasIssued() throws Exception {
        AcmeChallenge challenge = failedChallengeLeftUnpropagated("orderIssuedStale", "authIssuedStale",
                "challengeIssuedStale");
        AcmeOrder order = challenge.getAuthorization().getOrder();
        order.setStatus(OrderStatus.READY);
        order.setCertificateReference(order1.getCertificateReference());
        order.setCertificateReferenceUuid(order1.getCertificateReferenceUuid());
        acmeOrderRepository.save(order);
        int failedOrdersBefore = failedOrders(order);
        String baseUri = BASE_URI + ACME_PROFILE_NAME;
        URI requestUri = new URI(baseUri + "/authz/authIssuedStale");

        ResponseEntity<Authorization> response = acmeService
                .getAuthorization(ACME_PROFILE_NAME, "authIssuedStale",
                        buildGetAuthorizationRequestJSON(requestUri, baseUri), requestUri, false);

        Assertions.assertEquals(AuthorizationStatus.INVALID, Objects.requireNonNull(response.getBody()).getStatus());
        Assertions
                .assertEquals(OrderStatus.READY,
                        acmeOrderRepository.findByOrderId("orderIssuedStale").orElseThrow().getStatus());
        Assertions.assertEquals(failedOrdersBefore, failedOrders(order));
    }

    /**
     * An invalid order is a protocol state, so it is reported with that status rather than as a server fault.
     */
    @Test
    void returnsInvalidStatus_whenTheOrderIsInvalid() throws Exception {
        // given
        AcmeOrder order = pendingOrder("orderInvalidReport");
        order.setStatus(OrderStatus.INVALID);
        acmeOrderRepository.save(order);
        URI requestUri = new URI(BASE_URI + ACME_PROFILE_NAME + "/order/orderInvalidReport");

        // when
        ResponseEntity<Order> response = acmeService
                .getOrder(ACME_PROFILE_NAME, "orderInvalidReport", postAsGet(requestUri), requestUri, false);

        // then
        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(Objects.requireNonNull(response.getBody()).getStatus()).isEqualTo(OrderStatus.INVALID);
    }

    /**
     * The status an order takes from its certificate is decided under the order lock and counted once, so two requests
     * polling the same order between them record one transition rather than one each.
     */
    @Test
    void testWriter_countsACertificateDerivedTransitionOnce() {
        UUID accountUuid = order1.getAcmeAccountUuid();
        order1.setStatus(OrderStatus.PROCESSING);
        acmeOrderRepository.save(order1);
        int validBefore = acmeAccountRepository.findByUuid(accountUuid).orElseThrow().getValidOrders();

        AcmeOrder first = acmeChallengeWriter.reconcileCertificateStatus(order1.getUuid());
        AcmeOrder second = acmeChallengeWriter.reconcileCertificateStatus(order1.getUuid());

        Assertions.assertEquals(OrderStatus.VALID, first.getStatus());
        Assertions.assertEquals(OrderStatus.VALID, second.getStatus());
        Assertions
                .assertEquals(validBefore + 1,
                        acmeAccountRepository.findByUuid(accountUuid).orElseThrow().getValidOrders());
    }

    /**
     * Deactivating an account counts each order it closes in the database, so a count recorded while the orders were
     * being locked survives the account being written back.
     */
    @Test
    void testUpdateAccount_deactivationKeepsACountRecordedWhileItRan() throws Exception {
        AcmeOrder open = pendingOrder("orderDeactCount");
        UUID accountUuid = open.getAcmeAccountUuid();
        int failedBefore = acmeAccountRepository.findByUuid(accountUuid).orElseThrow().getFailedOrders();
        // stands in for a challenge that failed while the deactivation was acquiring its order locks
        acmeChallengeWriter.countFailedOrder(accountUuid);
        String baseUri = BASE_URI + ACME_PROFILE_NAME;
        URI requestUri = new URI(baseUri + "/acct/" + ACME_ACCOUNT_ID_VALID);

        acmeService
                .updateAccount(ACME_PROFILE_NAME, ACME_ACCOUNT_ID_VALID,
                        buildDeactivateRequestJSON(requestUri, baseUri), requestUri, false);

        AcmeAccount reloaded = acmeAccountRepository.findByUuid(accountUuid).orElseThrow();
        Assertions.assertEquals(AccountStatus.DEACTIVATED, reloaded.getStatus());
        Assertions
                .assertEquals(OrderStatus.INVALID,
                        acmeOrderRepository.findByOrderId("orderDeactCount").orElseThrow().getStatus());
        // the concurrent count, plus every order this deactivation closed
        Assertions.assertTrue(reloaded.getFailedOrders() >= failedBefore + 2);
    }

    @Test
    void refusesAsUnauthorized_whenAnotherAccountRevokesARevokedCertificate() throws Exception {
        // given
        otherAccount();
        certificate.setState(CertificateState.REVOKED);
        certificateRepository.save(certificate);
        String baseUri = BASE_URI + ACME_PROFILE_NAME;
        URI requestUri = new URI(baseUri + "/revoke-cert");
        String revokedByAnotherAccount = signedByOtherAccount(
                "{\"certificate\":\"" + b64UrlCertificate + "\",\"reason\":0}", requestUri, baseUri);

        // when
        ThrowingCallable revoke = () -> revokeInRequest(ACME_PROFILE_NAME, revokedByAnotherAccount, requestUri, false);

        // then
        assertThatThrownBy(revoke)
                .isInstanceOfSatisfying(AcmeProblemDocumentException.class,
                        refused -> assertRefusedWith(refused, HttpStatus.FORBIDDEN, Problem.UNAUTHORIZED));
    }

    @Test
    void refusesAsUnauthorized_whenTheAccountIsUsedThroughAnotherAcmeProfile() throws Exception {
        // given
        String otherProfileUri = BASE_URI + ACME_PROFILE_NAME_2;
        URI requestUri = URI.create(otherProfileUri + "/order/" + ORDER_ID_VALID);
        String request = signedWithAccountKey("", requestUri, otherProfileUri);

        // when
        ThrowingCallable getOrder = () -> acmeService
                .getOrder(ACME_PROFILE_NAME_2, ORDER_ID_VALID, request, requestUri, false);

        // then
        assertThatThrownBy(getOrder)
                .isInstanceOfSatisfying(AcmeProblemDocumentException.class,
                        refused -> assertRefusedWith(refused, HttpStatus.FORBIDDEN, Problem.UNAUTHORIZED));
    }

    @Test
    void refusesAsUnauthorized_whenTheAccountIsUsedThroughAnotherRaProfile() throws Exception {
        // given
        String otherProfileUri = RA_BASE_URI + RA_PROFILE_NAME_2;
        URI requestUri = URI.create(otherProfileUri + "/order/" + ORDER_ID_VALID);
        String request = signedWithAccountKey("", requestUri, otherProfileUri);

        // when
        ThrowingCallable getOrder = () -> acmeService
                .getOrder(RA_PROFILE_NAME_2, ORDER_ID_VALID, request, requestUri, true);

        // then
        assertThatThrownBy(getOrder)
                .isInstanceOfSatisfying(AcmeProblemDocumentException.class,
                        refused -> assertRefusedWith(refused, HttpStatus.FORBIDDEN, Problem.UNAUTHORIZED));
    }

    @Test
    void pointsTheAccountAtItsOrdersList_whenAnExistingAccountIsLookedUp() throws Exception {
        // given
        URI requestUri = new URI(BASE_URI + ACME_PROFILE_NAME + "/new-account");
        String ordersUrl = "http://localhost/v1/protocols/acme/" + ACME_PROFILE_NAME + "/orders/"
                + ACME_ACCOUNT_ID_VALID;

        // when
        ResponseEntity<Account> account = acmeService
                .newAccount(ACME_PROFILE_NAME, buildNewAccountRequestJSON_withExistingKey(requestUri), requestUri,
                        false);

        // then
        assertThat(account.getBody().getOrders()).isEqualTo(ordersUrl);
    }

    @Test
    void pointsTheAccountAtItsOrdersList_whenRegisteredThroughTheRaProfile() throws Exception {
        // given
        URI requestUri = new URI(RA_BASE_URI + RA_PROFILE_NAME + "/new-account");
        String ordersUrl = "http://localhost/v1/protocols/acme/raProfile/" + RA_PROFILE_NAME + "/orders/"
                + ACME_ACCOUNT_ID_VALID;

        // when
        ResponseEntity<Account> account = acmeService
                .newAccount(RA_PROFILE_NAME, buildNewAccountRequestJSON_withExistingKey(requestUri), requestUri, true);

        // then
        assertThat(account.getBody().getOrders()).isEqualTo(ordersUrl);
    }

    @Test
    void listsOrders_whenAnAccountRegisteredThroughAnRaProfileUsesItsAcmeProfile() throws Exception {
        // given
        JWSSigner raRegisteredAccount = registerAccountThroughNonDefaultRaProfile();
        String acmeProfileUri = BASE_URI + ACME_PROFILE_NAME;
        URI requestUri = URI.create(acmeProfileUri + "/orders/" + RA_REGISTERED_ACCOUNT_ID);
        String request = listOrdersOfRaRegisteredAccount(raRegisteredAccount, acmeProfileUri, requestUri);

        // when
        ResponseEntity<OrderList> orders = acmeService
                .listOrders(ACME_PROFILE_NAME, RA_REGISTERED_ACCOUNT_ID, request, requestUri, false);

        // then
        assertThat(orders.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(orders.getBody().getOrders()).isEmpty();
    }

    @Test
    void refusesAsUnauthorized_whenAnAccountRegisteredThroughAnRaProfileUsesTheDefaultRaProfile() throws Exception {
        // given
        JWSSigner raRegisteredAccount = registerAccountThroughNonDefaultRaProfile();
        String defaultRaProfileUri = RA_BASE_URI + RA_PROFILE_NAME;
        URI requestUri = URI.create(defaultRaProfileUri + "/orders/" + RA_REGISTERED_ACCOUNT_ID);
        String request = listOrdersOfRaRegisteredAccount(raRegisteredAccount, defaultRaProfileUri, requestUri);

        // when
        ThrowingCallable listOrders = () -> acmeService
                .listOrders(RA_PROFILE_NAME, RA_REGISTERED_ACCOUNT_ID, request, requestUri, true);

        // then
        assertThatThrownBy(listOrders)
                .isInstanceOfSatisfying(AcmeProblemDocumentException.class,
                        refused -> assertRefusedWith(refused, HttpStatus.FORBIDDEN, Problem.UNAUTHORIZED));
    }

    @Test
    void pointsTheUpdatedAccountAtItsOrdersList_whenItsContactIsUpdated() throws Exception {
        // given
        String baseUri = BASE_URI + ACME_PROFILE_NAME;
        URI requestUri = new URI(baseUri + "/acct/" + ACME_ACCOUNT_ID_VALID);
        String requestJson = signedWithAccountKey("{\"contact\":[\"mailto:new@test\"]}", requestUri, baseUri);
        String ordersUrl = "http://localhost/v1/protocols/acme/" + ACME_PROFILE_NAME + "/orders/"
                + ACME_ACCOUNT_ID_VALID;

        // when
        ResponseEntity<Account> account = acmeService
                .updateAccount(ACME_PROFILE_NAME, ACME_ACCOUNT_ID_VALID, requestJson, requestUri, false);

        // then
        assertThat(account.getBody().getOrders()).isEqualTo(ordersUrl);
    }

    @Test
    void pointsTheUpdatedAccountAtItsOrdersList_whenUpdatedThroughTheRaProfile() throws Exception {
        // given
        String baseUri = RA_BASE_URI + RA_PROFILE_NAME;
        URI requestUri = new URI(baseUri + "/acct/" + ACME_ACCOUNT_ID_VALID);
        String requestJson = signedWithAccountKey("{\"contact\":[\"mailto:new@test\"]}", requestUri, baseUri);
        String ordersUrl = "http://localhost/v1/protocols/acme/raProfile/" + RA_PROFILE_NAME + "/orders/"
                + ACME_ACCOUNT_ID_VALID;

        // when
        ResponseEntity<Account> account = acmeService
                .updateAccount(RA_PROFILE_NAME, ACME_ACCOUNT_ID_VALID, requestJson, requestUri, true);

        // then
        assertThat(account.getBody().getOrders()).isEqualTo(ordersUrl);
    }

    @Test
    void refusesAsUnauthorized_whenTheRaProfileMovedToAnotherAcmeProfile() throws Exception {
        // given
        RaProfile accountsRaProfile = raProfileRepository.findByName(RA_PROFILE_NAME).orElseThrow();
        accountsRaProfile.setAcmeProfile(acmeProfileRepository.findByName(ACME_PROFILE_NAME_2).orElseThrow());
        raProfileRepository.save(accountsRaProfile);
        String raProfileUri = RA_BASE_URI + RA_PROFILE_NAME;
        URI requestUri = URI.create(raProfileUri + "/order/" + ORDER_ID_VALID);
        String request = signedWithAccountKey("", requestUri, raProfileUri);

        // when
        ThrowingCallable getOrder = () -> acmeService
                .getOrder(RA_PROFILE_NAME, ORDER_ID_VALID, request, requestUri, true);

        // then
        assertThatThrownBy(getOrder)
                .isInstanceOfSatisfying(AcmeProblemDocumentException.class,
                        refused -> assertRefusedWith(refused, HttpStatus.FORBIDDEN, Problem.UNAUTHORIZED));
    }

    @Test
    void downloadsTheCertificate_whenNewOrdersAreDisabled() throws Exception {
        // given
        AcmeProfile acmeProfile = acmeProfileRepository.findByName(ACME_PROFILE_NAME).orElseThrow();
        acmeProfile.setDisableNewOrders(true);
        acmeProfileRepository.save(acmeProfile);
        order1.setCertificateId(CERTIFICATE_ID_VALID);
        acmeOrderRepository.save(order1);
        URI requestUri = URI.create(BASE_URI + ACME_PROFILE_NAME + "/cert/" + CERTIFICATE_ID_VALID);

        // when
        ResponseEntity<?> download = acmeService
                .downloadCertificate(ACME_PROFILE_NAME, CERTIFICATE_ID_VALID, postAsGet(requestUri), requestUri, false);

        // then
        assertThat(download.getStatusCode()).isEqualTo(HttpStatus.OK);
    }

    @Test
    void returnsTheChallenge_whenItIsFetchedWhileNewOrdersAreDisabled() throws Exception {
        // given
        AcmeChallenge challenge = pendingDnsChallenge(pendingOrder("orderFetchBan"), "authFetchBan",
                "challengeFetchBan", "tokenFetchBan");
        disableNewOrders();
        URI requestUri = URI.create(BASE_URI + ACME_PROFILE_NAME + "/chall/" + challenge.getChallengeId());
        String postAsGetFetch = postAsGet(requestUri);

        // when
        ResponseEntity<Challenge> response = acmeService
                .validateChallenge(ACME_PROFILE_NAME, challenge.getChallengeId(), postAsGetFetch, requestUri, false);

        // then
        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(reload(challenge).getStatus()).isEqualTo(ChallengeStatus.PENDING);
    }

    @Test
    void refusesAsUserActionRequired_whenAChallengeIsValidatedWhileNewOrdersAreDisabled() throws Exception {
        // given
        AcmeChallenge challenge = pendingDnsChallenge(pendingOrder("orderValidateBan"), "authValidateBan",
                "challengeValidateBan", "tokenValidateBan");
        disableNewOrders();

        // when
        ThrowingCallable validate = () -> validateChallenge(challenge);

        // then
        assertThatThrownBy(validate)
                .isInstanceOfSatisfying(AcmeProblemDocumentException.class,
                        refused -> assertRefusedWith(refused, HttpStatus.FORBIDDEN, Problem.USER_ACTION_REQUIRED));
        assertThat(reload(challenge).getStatus()).isEqualTo(ChallengeStatus.PENDING);
    }

    @Test
    void refusesAsUserActionRequired_whenAChallengeIsValidatedThroughTheRaProfileWhileNewOrdersAreDisabled()
            throws Exception {
        // given
        AcmeChallenge challenge = pendingDnsChallenge(pendingOrder("orderRaValidateBan"), "authRaValidateBan",
                "challengeRaValidateBan", "tokenRaValidateBan");
        disableNewOrders();
        String raProfileUri = RA_BASE_URI + RA_PROFILE_NAME;
        URI requestUri = URI.create(raProfileUri + "/chall/" + challenge.getChallengeId());
        String validationRequest = signedWithAccountKey("{}", requestUri, raProfileUri);

        // when
        ThrowingCallable validate = () -> acmeService
                .validateChallenge(RA_PROFILE_NAME, challenge.getChallengeId(), validationRequest, requestUri, true);

        // then
        assertThatThrownBy(validate)
                .isInstanceOfSatisfying(AcmeProblemDocumentException.class,
                        refused -> assertRefusedWith(refused, HttpStatus.FORBIDDEN, Problem.USER_ACTION_REQUIRED));
        assertThat(reload(challenge).getStatus()).isEqualTo(ChallengeStatus.PENDING);
    }

    @Test
    void returnsTheOrder_whenItIsReadThroughTheRaProfileWhileNewOrdersAreDisabled() throws Exception {
        // given
        disableNewOrders();
        String raProfileUri = RA_BASE_URI + RA_PROFILE_NAME;
        URI requestUri = URI.create(raProfileUri + "/order/" + ORDER_ID_VALID);
        String postAsGetRead = signedWithAccountKey("", requestUri, raProfileUri);

        // when
        ResponseEntity<Order> response = acmeService
                .getOrder(RA_PROFILE_NAME, ORDER_ID_VALID, postAsGetRead, requestUri, true);

        // then
        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.OK);
    }

    @Test
    void returnsTheAuthorization_whenItIsReadWhileNewOrdersAreDisabled() throws Exception {
        // given
        disableNewOrders();
        String baseUri = BASE_URI + ACME_PROFILE_NAME;
        URI requestUri = URI.create(baseUri + "/authz/" + AUTHORIZATION_ID_PENDING);
        String postAsGetRead = signedWithAccountKey("", requestUri, baseUri);

        // when
        ResponseEntity<Authorization> response = acmeService
                .getAuthorization(ACME_PROFILE_NAME, AUTHORIZATION_ID_PENDING, postAsGetRead, requestUri, false);

        // then
        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.OK);
    }

    @Test
    void returnsTheAuthorization_whenItIsReadThroughTheRaProfileWhileNewOrdersAreDisabled() throws Exception {
        // given
        disableNewOrders();
        String raProfileUri = RA_BASE_URI + RA_PROFILE_NAME;
        URI requestUri = URI.create(raProfileUri + "/authz/" + AUTHORIZATION_ID_PENDING);
        String postAsGetRead = signedWithAccountKey("", requestUri, raProfileUri);

        // when
        ResponseEntity<Authorization> response = acmeService
                .getAuthorization(RA_PROFILE_NAME, AUTHORIZATION_ID_PENDING, postAsGetRead, requestUri, true);

        // then
        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.OK);
    }

    @Test
    void refusesAsUserActionRequired_whenAnAuthorizationIsDeactivatedWhileNewOrdersAreDisabled() throws Exception {
        // given
        disableNewOrders();
        String baseUri = BASE_URI + ACME_PROFILE_NAME;
        URI requestUri = URI.create(baseUri + "/authz/" + AUTHORIZATION_ID_PENDING);
        String deactivationRequest = buildDeactivateRequestJSON(requestUri, baseUri);

        // when
        ThrowingCallable deactivate = () -> acmeService
                .getAuthorization(ACME_PROFILE_NAME, AUTHORIZATION_ID_PENDING, deactivationRequest, requestUri, false);

        // then
        assertThatThrownBy(deactivate)
                .isInstanceOfSatisfying(AcmeProblemDocumentException.class,
                        refused -> assertRefusedWith(refused, HttpStatus.FORBIDDEN, Problem.USER_ACTION_REQUIRED));
        assertThat(
                acmeAuthorizationRepository.findByAuthorizationId(AUTHORIZATION_ID_PENDING).orElseThrow().getStatus())
                .isEqualTo(AuthorizationStatus.PENDING);
    }

    @Test
    void leavesTheOrderOutOfTheOrdersList_whenItHasExpired() throws Exception {
        // given
        order1.setStatus(OrderStatus.READY);
        order1.setExpires(Date.from(Instant.now().minus(1, ChronoUnit.DAYS)));
        acmeOrderRepository.save(order1);
        URI requestUri = URI.create(BASE_URI + ACME_PROFILE_NAME + "/orders/" + ACME_ACCOUNT_ID_VALID);

        // when
        ResponseEntity<OrderList> orders = acmeService
                .listOrders(ACME_PROFILE_NAME, ACME_ACCOUNT_ID_VALID, postAsGet(requestUri), requestUri, false);

        // then
        assertThat(orders.getBody().getOrders()).isEmpty();
    }

    @Test
    void refusesAccountUpdate_whenAdministratorDisabledTheAccountAfterTheRequestReadIt() throws Exception {
        // given
        String baseUri = BASE_URI + ACME_PROFILE_NAME;
        URI requestUri = new URI(baseUri + "/acct/" + ACME_ACCOUNT_ID_VALID);
        String contactBefore = acmeAccountRepository.findByAccountId(ACME_ACCOUNT_ID_VALID).orElseThrow().getContact();
        String contactUpdate = signedWithAccountKey("{\"contact\":[\"mailto:changed@test\"]}", requestUri, baseUri);

        // when
        ThrowingCallable updateOnStaleCopy = () -> callOnCopyReadBeforeAdministratorChange(
                acmeAccountService::disableAccount, () -> acmeService
                        .updateAccount(ACME_PROFILE_NAME, ACME_ACCOUNT_ID_VALID, contactUpdate, requestUri, false));

        // then
        assertThatThrownBy(updateOnStaleCopy).isInstanceOf(OptimisticLockingFailureException.class);
        AcmeAccount stored = acmeAccountRepository.findByAccountId(ACME_ACCOUNT_ID_VALID).orElseThrow();
        assertThat(stored.isEnabled()).isFalse();
        assertThat(stored.getContact()).isEqualTo(contactBefore);
    }

    @Test
    void refusesKeyChange_whenAdministratorDisabledTheAccountAfterTheRequestReadIt() throws Exception {
        // given
        String baseUri = BASE_URI + ACME_PROFILE_NAME;
        URI requestUri = new URI(baseUri + "/key-change");
        String accountKeyBefore = acmeAccountRepository
                .findByAccountId(ACME_ACCOUNT_ID_VALID)
                .orElseThrow()
                .getPublicKey();
        String keyChange = buildKeyRolloverRequestJSON(requestUri, baseUri);

        // when
        ThrowingCallable keyChangeOnStaleCopy = () -> callOnCopyReadBeforeAdministratorChange(
                acmeAccountService::disableAccount,
                () -> acmeService.keyRollover(ACME_PROFILE_NAME, keyChange, requestUri, false));

        // then
        assertThatThrownBy(keyChangeOnStaleCopy).isInstanceOf(OptimisticLockingFailureException.class);
        AcmeAccount stored = acmeAccountRepository.findByAccountId(ACME_ACCOUNT_ID_VALID).orElseThrow();
        assertThat(stored.isEnabled()).isFalse();
        assertThat(stored.getPublicKey()).isEqualTo(accountKeyBefore);
    }

    @Test
    void refusesDeactivation_whenAdministratorRevokedTheAccountAfterTheRequestReadIt() throws Exception {
        // given
        String baseUri = BASE_URI + ACME_PROFILE_NAME;
        URI requestUri = new URI(baseUri + "/acct/" + ACME_ACCOUNT_ID_VALID);
        String deactivation = signedWithAccountKey("{\"status\":\"deactivated\"}", requestUri, baseUri);

        // when
        ThrowingCallable deactivateOnStaleCopy = () -> callOnCopyReadBeforeAdministratorChange(
                acmeAccountService::revokeAccount, () -> acmeService
                        .updateAccount(ACME_PROFILE_NAME, ACME_ACCOUNT_ID_VALID, deactivation, requestUri, false));

        // then
        assertThatThrownBy(deactivateOnStaleCopy).isInstanceOf(OptimisticLockingFailureException.class);
        AcmeAccount stored = acmeAccountRepository.findByAccountId(ACME_ACCOUNT_ID_VALID).orElseThrow();
        assertThat(stored.getStatus()).isEqualTo(AccountStatus.REVOKED);
    }

    @Test
    void countsExpiredOrdersWithoutWritingTheAccount_whenListingOrders() throws Exception {
        // given
        URI requestUri = URI.create(BASE_URI + ACME_PROFILE_NAME + "/orders/" + ACME_ACCOUNT_ID_VALID);
        order1.setStatus(OrderStatus.READY);
        order1.setExpires(Date.from(Instant.now().minus(1, ChronoUnit.DAYS)));
        acmeOrderRepository.save(order1);
        long versionBefore = acmeAccountRepository
                .findByAccountId(ACME_ACCOUNT_ID_VALID)
                .orElseThrow()
                .getVersionLock();

        // when
        acmeService.listOrders(ACME_PROFILE_NAME, ACME_ACCOUNT_ID_VALID, postAsGet(requestUri), requestUri, false);

        // then
        AcmeAccount stored = acmeAccountRepository.findByAccountId(ACME_ACCOUNT_ID_VALID).orElseThrow();
        assertThat(stored.getFailedOrders()).isEqualTo(1);
        assertThat(stored.getVersionLock()).isEqualTo(versionBefore);
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private String buildRevokeCertRequestJSON_withAccountKey(URI requestUri, String baseUri, String certificate)
            throws JOSEException {
        JWSObjectJSON jwsObjectJSON = new JWSObjectJSON(
                new Payload("{\"certificate\":\"" + certificate + "\",\"reason\":0}"));
        jwsObjectJSON
                .sign(new JWSHeader.Builder(JWSAlgorithm.RS256)
                        .keyID(baseUri + "/acct/" + ACME_ACCOUNT_ID_VALID)
                        .customParam(NONCE_HEADER_CUSTOM_PARAM, AcmeTestUtil.saveFreshNonce(acmeNonceRepository))
                        .customParam(URL_HEADER_CUSTOM_PARAM, requestUri.toString())
                        .build(), rsa2048Signer);
        return jwsObjectJSON.serializeFlattened();
    }

    private enum SignedEndpoint {
        ORDER,
        ORDERS,
        CERTIFICATE,
        CHALLENGE
    }

    /** Ways for the fixture account to be refused with 401: a status other than valid, or a valid but disabled one. */
    private enum NonValidAccount {
        DEACTIVATED(AccountStatus.DEACTIVATED, true),
        REVOKED(AccountStatus.REVOKED, true),
        DISABLED(AccountStatus.VALID, false);

        private final AccountStatus status;
        private final boolean enabled;

        NonValidAccount(AccountStatus status, boolean enabled) {
            this.status = status;
            this.enabled = enabled;
        }
    }

    private void arrange(NonValidAccount account) {
        setFixtureAccountStatus(account.status);
        setAccountEnabled(account.enabled);
    }

    private static Stream<Arguments> nonValidAccountsOnEverySignedEndpoint() {
        return Stream
                .of(NonValidAccount.values())
                .flatMap(account -> Stream
                        .of(SignedEndpoint.values())
                        .map(endpoint -> Arguments.of(named(account.name(), account), endpoint)));
    }

    /** A POST-as-GET request (RFC 8555 section 6.3): signed with the fixture account's key, payload exactly "". */
    private String postAsGet(URI requestUri) throws JOSEException {
        return signedWithAccountKey("", requestUri, BASE_URI + ACME_PROFILE_NAME);
    }

    private void callWithAccountKey(SignedEndpoint endpoint, AcmeChallenge challenge) throws Exception {
        String baseUri = BASE_URI + ACME_PROFILE_NAME;
        switch (endpoint) {
            case ORDER -> {
                URI requestUri = URI.create(baseUri + "/order/" + ORDER_ID_VALID);
                acmeService.getOrder(ACME_PROFILE_NAME, ORDER_ID_VALID, postAsGet(requestUri), requestUri, false);
            }
            case ORDERS -> {
                URI requestUri = URI.create(baseUri + "/orders/" + ACME_ACCOUNT_ID_VALID);
                acmeService
                        .listOrders(ACME_PROFILE_NAME, ACME_ACCOUNT_ID_VALID, postAsGet(requestUri), requestUri, false);
            }
            case CERTIFICATE -> {
                URI requestUri = URI.create(baseUri + "/cert/" + CERTIFICATE_ID_VALID);
                acmeService
                        .downloadCertificate(ACME_PROFILE_NAME, CERTIFICATE_ID_VALID, postAsGet(requestUri), requestUri,
                                false);
            }
            case CHALLENGE -> validateChallenge(challenge);
        }
    }

    private void callWithInlineKey(SignedEndpoint endpoint, AcmeChallenge challenge) throws Exception {
        String baseUri = BASE_URI + ACME_PROFILE_NAME;
        switch (endpoint) {
            case ORDER -> {
                URI requestUri = URI.create(baseUri + "/order/" + ORDER_ID_VALID);
                acmeService
                        .getOrder(ACME_PROFILE_NAME, ORDER_ID_VALID, signedWithInlineKey("", requestUri), requestUri,
                                false);
            }
            case ORDERS -> {
                URI requestUri = URI.create(baseUri + "/orders/" + ACME_ACCOUNT_ID_VALID);
                acmeService
                        .listOrders(ACME_PROFILE_NAME, ACME_ACCOUNT_ID_VALID, signedWithInlineKey("", requestUri),
                                requestUri, false);
            }
            case CERTIFICATE -> {
                URI requestUri = URI.create(baseUri + "/cert/" + CERTIFICATE_ID_VALID);
                acmeService
                        .downloadCertificate(ACME_PROFILE_NAME, CERTIFICATE_ID_VALID,
                                signedWithInlineKey("", requestUri), requestUri, false);
            }
            case CHALLENGE -> {
                URI requestUri = URI.create(baseUri + "/chall/" + challenge.getChallengeId());
                acmeService
                        .validateChallenge(ACME_PROFILE_NAME, challenge.getChallengeId(),
                                signedWithInlineKey("{}", requestUri), requestUri, false);
            }
        }
    }

    private String signedWithInlineKey(String payload, URI requestUri) throws JOSEException {
        JWSObjectJSON jwsObjectJSON = new JWSObjectJSON(new Payload(payload));
        jwsObjectJSON
                .sign(new JWSHeader.Builder(JWSAlgorithm.RS256)
                        .jwk(rsa2048PublicJWK)
                        .customParam(NONCE_HEADER_CUSTOM_PARAM, AcmeTestUtil.saveFreshNonce(acmeNonceRepository))
                        .customParam(URL_HEADER_CUSTOM_PARAM, requestUri.toString())
                        .build(), rsa2048Signer);
        return jwsObjectJSON.serializeFlattened();
    }

    /**
     * Whether the EntityManager the request bound holds a pooled connection, as a lazy load outside a transaction does.
     */
    private boolean isRequestEntityManagerConnected() {
        var requestEntityManager = (EntityManagerHolder) TransactionSynchronizationManager
                .getResource(entityManagerFactory);
        return requestEntityManager
                .getEntityManager()
                .unwrap(SessionImplementor.class)
                .getJdbcCoordinator()
                .getLogicalConnection()
                .isPhysicallyConnected();
    }

    /**
     * Revokes as one HTTP request does: an EntityManager stays bound to the thread throughout, as open-in-view binds
     * one.
     */
    private ResponseEntity<?> revokeInRequest(String acmeProfileName, String requestJson, URI requestUri,
            boolean isRaProfileBased) throws AcmeProblemDocumentException, ConnectorException, CertificateException {
        EntityManager requestEntityManager = entityManagerFactory.createEntityManager();
        TransactionSynchronizationManager
                .bindResource(entityManagerFactory, new EntityManagerHolder(requestEntityManager));
        try {
            return acmeService.revokeCertificate(acmeProfileName, requestJson, requestUri, isRaProfileBased);
        } finally {
            TransactionSynchronizationManager.unbindResource(entityManagerFactory);
            requestEntityManager.close();
        }
    }

    private static void assertRefusedWith(AcmeProblemDocumentException refused, HttpStatus status, Problem problem) {
        assertThat(refused.getHttpStatusCode()).isEqualTo(status.value());
        assertThat(refused.getProblemDocument().getType()).isEqualTo(problem.getType());
    }

    private static void assertRefusedAsNotOwner(AcmeProblemDocumentException refused) {
        assertRefusedWith(refused, HttpStatus.FORBIDDEN, Problem.UNAUTHORIZED);
        assertThat(refused.getProblemDocument().getDetail())
                .isEqualTo("The requested object belongs to a different account");
    }

    private void disableNewOrders() {
        AcmeProfile acmeProfile = acmeProfileRepository.findByName(ACME_PROFILE_NAME).orElseThrow();
        acmeProfile.setDisableNewOrders(true);
        acmeProfileRepository.save(acmeProfile);
    }

    private void setFixtureAccountStatus(AccountStatus status) {
        AcmeAccount account = acmeAccountRepository.findByAccountId(ACME_ACCOUNT_ID_VALID).orElseThrow();
        account.setStatus(status);
        acmeAccountRepository.save(account);
    }

    private static void assertRefusedAsNonValidAccount(AcmeProblemDocumentException refused) {
        assertThat(refused.getHttpStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED.value());
        assertThat(refused.getProblemDocument().getType()).isEqualTo(Problem.UNAUTHORIZED.getType());
    }

    /**
     * Runs a client request the way open-in-view does, on an EntityManager bound to the thread, after that
     * EntityManager has read the account and an administrator's change has committed on another: the request writes
     * from a copy read before the change.
     */
    private <T> T callOnCopyReadBeforeAdministratorChange(AdministratorChange administratorChange,
            Callable<T> clientRequest) throws Exception {
        EntityManager requestEntityManager = entityManagerFactory.createEntityManager();
        EntityManagerHolder requestHolder = new EntityManagerHolder(requestEntityManager);
        TransactionSynchronizationManager.bindResource(entityManagerFactory, requestHolder);
        try {
            AcmeAccount readByTheRequest = acmeAccountRepository.findByAccountId(ACME_ACCOUNT_ID_VALID).orElseThrow();
            TransactionSynchronizationManager.unbindResource(entityManagerFactory);
            allowAdministratorAccountChanges();
            try {
                administratorChange
                        .apply(SecuredParentUUID.fromUUID(readByTheRequest.getAcmeProfileUuid()),
                                SecuredUUID.fromUUID(readByTheRequest.getUuid()));
            } finally {
                TransactionSynchronizationManager.bindResource(entityManagerFactory, requestHolder);
            }
            return clientRequest.call();
        } finally {
            TransactionSynchronizationManager.unbindResource(entityManagerFactory);
            requestEntityManager.close();
        }
    }

    private void allowAdministratorAccountChanges() {
        when(opaClient
                .checkResourceAccess(any(),
                        argThat(req -> isRequestForResourceAction(req, Resource.ACME_ACCOUNT, ResourceAction.ENABLE)
                                || isRequestForResourceAction(req, Resource.ACME_ACCOUNT, ResourceAction.REVOKE)),
                        any(), any()))
                .thenReturn(new OpaResourceAccessResult(true, List.of("AllResourcesAllowed")));
    }

    /** An administrator's change of an ACME account through the admin API. */
    @FunctionalInterface
    private interface AdministratorChange {
        void apply(SecuredParentUUID acmeProfileUuid, SecuredUUID accountUuid) throws Exception;
    }

    private String buildNewOrderRequestJSON(URI requestUri, String baseUri) throws JOSEException {
        return buildNewOrderRequestJSON(requestUri, baseUri,
                "{\"identifiers\":[{\"type\":\"dns\",\"value\":\"debian10.acme.local\"}]}");
    }

    private String buildNewOrderRequestJSON(URI requestUri, String baseUri, String payload) throws JOSEException {
        JWSObjectJSON jwsObjectJSON = new JWSObjectJSON(new Payload(payload));
        jwsObjectJSON
                .sign(new JWSHeader.Builder(JWSAlgorithm.RS256)
                        .keyID(baseUri + "/acct/" + ACME_ACCOUNT_ID_VALID)
                        .customParam(NONCE_HEADER_CUSTOM_PARAM, AcmeTestUtil.saveFreshNonce(acmeNonceRepository))
                        .customParam(URL_HEADER_CUSTOM_PARAM, requestUri.toString())
                        .build(), rsa2048Signer);
        return jwsObjectJSON.serializeFlattened();
    }

    /**
     * The state an instance without failure propagation leaves behind: the challenge is invalid, nothing else is.
     */
    private AcmeChallenge failedChallengeLeftUnpropagated(String orderId, String authorizationId, String challengeId) {
        AcmeChallenge challenge = pendingDnsChallenge(pendingOrder(orderId), authorizationId, challengeId,
                "token-" + challengeId);
        challenge.setStatus(ChallengeStatus.INVALID);
        acmeChallengeRepository.save(challenge);
        return challenge;
    }

    private AcmeOrder orderLeftOpenBehindFailedAuthorization(String orderId, String authorizationId,
            OrderStatus orderStatus) {
        AcmeOrder order = pendingOrder(orderId);
        order.setStatus(orderStatus);
        acmeOrderRepository.save(order);
        AcmeAuthorization authorization = pendingDnsChallenge(order, authorizationId, "challenge-" + authorizationId,
                "token-" + authorizationId).getAuthorization();
        authorization.setStatus(AuthorizationStatus.INVALID);
        acmeAuthorizationRepository.save(authorization);
        return order;
    }

    private int failedOrders(AcmeChallenge challenge) {
        return failedOrders(challenge.getAuthorization().getOrder());
    }

    private int failedOrders(AcmeOrder order) {
        return acmeAccountRepository.findByUuid(order.getAcmeAccountUuid()).orElseThrow().getFailedOrders();
    }

    private int validOrders(AcmeOrder order) {
        return acmeAccountRepository.findByUuid(order.getAcmeAccountUuid()).orElseThrow().getValidOrders();
    }

    private AcmeOrder pendingOrder(String orderId) {
        AcmeOrder order = new AcmeOrder();
        order.setOrderId(orderId);
        order.setStatus(OrderStatus.PENDING);
        order.setAcmeAccount(order1.getAcmeAccount());
        acmeOrderRepository.save(order);
        return order;
    }

    /** Applies the change to the fixture's ACME profile and saves it. */
    private void changeProfile(Consumer<AcmeProfile> change) {
        AcmeProfile profile = acmeProfileRepository.findByName(ACME_PROFILE_NAME).orElseThrow();
        change.accept(profile);
        acmeProfileRepository.save(profile);
    }

    private AcmeChallenge pendingDnsChallenge(AcmeOrder order, String authorizationId, String challengeId,
            String token) {
        AcmeAuthorization authorization = new AcmeAuthorization();
        authorization.setAuthorizationId(authorizationId);
        authorization.setStatus(AuthorizationStatus.PENDING);
        authorization.setIdentifier("{\"type\":\"dns\",\"value\":\"example.com\"}");
        authorization.setOrderUuid(order.getUuid());
        authorization.setOrder(order);
        acmeAuthorizationRepository.save(authorization);

        AcmeChallenge challenge = new AcmeChallenge();
        challenge.setChallengeId(challengeId);
        challenge.setStatus(ChallengeStatus.PENDING);
        challenge.setType(ChallengeType.DNS01);
        challenge.setToken(token);
        challenge.setAuthorizationUuid(authorization.getUuid());
        challenge.setAuthorization(authorization);
        acmeChallengeRepository.save(challenge);
        return challenge;
    }

    private ResponseEntity<Challenge> validateChallenge(AcmeChallenge challenge) throws NotFoundException,
            NoSuchAlgorithmException, InvalidKeySpecException, AcmeProblemDocumentException, JOSEException {
        URI requestUri = URI.create(BASE_URI + ACME_PROFILE_NAME + "/chall/" + challenge.getChallengeId());
        return acmeService
                .validateChallenge(ACME_PROFILE_NAME, challenge.getChallengeId(),
                        signedWithAccountKey("{}", requestUri, BASE_URI + ACME_PROFILE_NAME), requestUri, false);
    }

    private AcmeChallenge reload(AcmeChallenge challenge) {
        return acmeChallengeRepository.findByChallengeId(challenge.getChallengeId()).orElseThrow();
    }

    private String expectedDnsValidationToken(String token) throws JOSEException, NoSuchAlgorithmException {
        String keyAuthorization = AcmeCommonHelper.createKeyAuthorization(token, rsa2048PublicJWK.toPublicKey());
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(keyAuthorization.getBytes(StandardCharsets.UTF_8));
        return Base64URL.encode(digest).toString();
    }

    /**
     * Stands in for the DNS provider, which returns every TXT record of a name as a separate value of one {@code TXT}
     * attribute.
     */
    private static MockedConstruction<InitialDirContext> mockTxtRecords(String... txtValues) {
        BasicAttribute records = new BasicAttribute(AcmeConstants.DNS_RECORD_TYPE);
        for (String txtValue : txtValues) {
            records.add(txtValue);
        }
        Attributes attributes = new BasicAttributes(true);
        attributes.put(records);
        return mockConstruction(InitialDirContext.class,
                (mock, context) -> when(mock.getAttributes(anyString(), any(String[].class))).thenReturn(attributes));
    }

    private String buildRevokeCertRequestJSON_unknownCertificate(URI requestUri, String baseUri) throws JOSEException {
        JWSObjectJSON jwsObjectJSON = new JWSObjectJSON(new Payload(
                "{\"certificate\":\"MIIFOzCCAyOgAwIBAgITGAAAA4HCMidgplmlrQAAAAADgTANBgkqhkiG9w0BAQ0FADA3MRcwFQYDVQQDDA5EZW1vIE1TIFN1YiBDQTEcMBoGA1UECgwTM0tleSBDb21wYW55IHMuci5vLjAeFw0yNDAzMTIxMTI3MDBaFw0yNjAzMTIxMTI3MDBaMBgxFjAUBgNVBAMTDXRmdC4za2V5LnRlc3QwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDgoHj1WO_sXoqfcr7pm5KUjsAnmdjgzBbFwHCAvlDwsF8Z6B6i77AB-xLIUdcVLPu417mApEbH9Nu9jvcO_b2QEh_tDAczbug6SVMwgl7va3H5qGwg_0qepRHNWAMt1TWgY-rFZbUn1WLSO97armFjVPKK-AeuBVz4EQIqS1vxLLg0MxajR19euvkLBjbjYtjp7pwgHT2jMsccJ06bGN3Ik7wTZMnObfwxhhmwApEjyeDevVywopULc9zarvOSgFTnejlfOmwUBnnHlp8Xpq7P_izt1AhJkij9eElzSXnZUHAFQoQh3fQ6yelXFBxDOEAao8o3FR-R6Ss3kZ3mxkbjAgMBAAGjggFdMIIBWTAnBgNVHREEIDAegg10ZnQuM2tleS50ZXN0gg13d3cuM2tleS50ZXN0MB0GA1UdDgQWBBSA81KtARou26mp921nppmTGjC6BTAfBgNVHSMEGDAWgBSSwrzfVcXBk4VJB_esyR0LaAEHUTBNBgNVHR8ERjBEMEKgQKA-hjxodHRwOi8vbGFiMDIuM2tleS5jb21wYW55L2NybHMvZGVtby9EZW1vJTIwTVMlMjBTdWIlMjBDQS5jcmwwVwYIKwYBBQUHAQEESzBJMEcGCCsGAQUFBzABhjtodHRwOi8vbGFiMDIuM2tleS5jb21wYW55L2Nhcy9kZW1vL0RlbW8lMjBNUyUyMFN1YiUyMENBLmNydDAhBgkrBgEEAYI3FAIEFB4SAFcAZQBiAFMAZQByAHYAZQByMA4GA1UdDwEB_wQEAwIFoDATBgNVHSUEDDAKBggrBgEFBQcDATANBgkqhkiG9w0BAQ0FAAOCAgEAb_N3sf9Kda5t_jsL_VQYW0OPiHD0V1QcwqiyplvclD7NahnV7QiUwS7V-QmHHD1V2_xkYNhlgkinu1SWbpJ8gAcLDbADfnMkaOZNr6dvKiDGw0Xppmfbha1Bbb3JA_DOHFrXBm3795mQDgaRuvPke0qyyL1DP9xAdxubQaYQDZA9WAYNztgVe3V4zngwzI6P6BiDQ7CgZLNv_e8e5ME4_MCeO0cUFxt7mzKIhH54wL4yY8DJ3LHVWXsMPntRMdvYWjYf-1Ivb5x2WvuU_SPcnCSyEj0qdcLlm9BWxbfM-5h4gXWvsCjG2anGLtsl5Ut3Sz1vvoM49N981pZEZDlNFlsBgYCF-MDKZwBOiX8uTgQkv5bqA7_tPvIgQI_JTbSYeqRtb4J6SH1_uRrhyU7w88PlSmZwkf5S5ZxX9eqjSEFENB7ARh4KaiHyYqTfYxAP6-EFs9dxBTQ5eQu2jFXy4xJG4g-r1KZujv6wgPoDZsbbqTfBg27_sQsTyzZqI1vL5UrCqxDSo-Pw9JPITYi8AdOffT0hkgQ7RmLHb6HYV7JqABmhZ3G9QQfuk2W7_o6l6jnpZM7pHEkZ30s54cIHgYG3JifXd2m6uxU6iX48mJy_VUZcVikxSbCg5eLlvq_HWnxk2DE_9PWjA_YxZs2Jtqpi2FtLCli2cykGGumhhJ0\",\"reason\":8}"));
        jwsObjectJSON
                .sign(new JWSHeader.Builder(JWSAlgorithm.RS256)
                        .keyID(baseUri + "/acct/" + ACME_ACCOUNT_ID_VALID)
                        .customParam(NONCE_HEADER_CUSTOM_PARAM, AcmeTestUtil.saveFreshNonce(acmeNonceRepository))
                        .customParam(URL_HEADER_CUSTOM_PARAM, requestUri.toString())
                        .build(), rsa2048Signer);
        return jwsObjectJSON.serializeFlattened();
    }

    private String buildRevokeCertRequestJSON_withPrivateKey(URI requestUri) throws JOSEException {
        return buildRevokeCertRequestJSON(requestUri, b64UrlCertificate, rsa2048PublicJWK, rsa2048Signer);
    }

    /** A revocation request that names no account: it carries a public key as its JWK and the given signature. */
    private String buildRevokeCertRequestJSON(URI requestUri, String certificate, RSAKey publicJWK, JWSSigner signer)
            throws JOSEException {
        return signedWithJwk("{\"certificate\":\"" + certificate + "\",\"reason\":0}", requestUri, publicJWK, signer);
    }

    /** A request that names no account: it carries a public key as its JWK and the signature of the given signer. */
    private String signedWithJwk(String payload, URI requestUri, RSAKey publicJWK, JWSSigner signer)
            throws JOSEException {
        JWSObjectJSON jwsObjectJSON = new JWSObjectJSON(new Payload(payload));
        jwsObjectJSON
                .sign(new JWSHeader.Builder(JWSAlgorithm.RS256)
                        .jwk(publicJWK)
                        .customParam(NONCE_HEADER_CUSTOM_PARAM, AcmeTestUtil.saveFreshNonce(acmeNonceRepository))
                        .customParam(URL_HEADER_CUSTOM_PARAM, requestUri.toString())
                        .build(), signer);
        return jwsObjectJSON.serializeFlattened();
    }

    private String buildKeyRolloverRequestJSON(URI requestUri, String baseUri) throws JOSEException {
        return buildKeyRolloverRequestJSON(requestUri, baseUri, newRsa2048Signer);
    }

    /**
     * A key change of the fixture's account to the new key, whose inner JWS carries the new key as its JWK and the
     * signature of the given signer.
     */
    private String buildKeyRolloverRequestJSON(URI requestUri, String baseUri, JWSSigner innerSigner)
            throws JOSEException {
        String innerJws = buildInnerKeyChangeJws(requestUri, baseUri, newRsa2048PublicJWK, innerSigner);
        return signedWithAccountKey(innerJws, requestUri, baseUri);
    }

    /** The inner JWS of a key change of the fixture's account to the given key, which signs it. */
    private String buildInnerKeyChangeJws(URI requestUri, String baseUri, RSAKey newKey) throws JOSEException {
        return buildInnerKeyChangeJws(requestUri, baseUri, newKey.toPublicJWK(), new RSASSASigner(newKey));
    }

    /**
     * The inner JWS of a key change of the fixture's account: it names the account and its current public key as the
     * old key, and carries the new key as its JWK and the signature of the given signer.
     */
    private String buildInnerKeyChangeJws(URI requestUri, String baseUri, RSAKey newPublicJWK, JWSSigner signer)
            throws JOSEException {
        String account = baseUri + "/acct/" + ACME_ACCOUNT_ID_VALID;
        JWSObjectJSON innerJwsObjectJSON = new JWSObjectJSON(
                new Payload("{\"account\":\"" + account + "\",\"oldKey\":" + rsa2048PublicJWK + "}"));
        innerJwsObjectJSON
                .sign(new JWSHeader.Builder(JWSAlgorithm.RS256)
                        .jwk(newPublicJWK)
                        .customParam(URL_HEADER_CUSTOM_PARAM, requestUri.toString())
                        .build(), signer);
        return innerJwsObjectJSON.serializeFlattened();
    }

    private void setAccountEnabled(boolean enabled) {
        AcmeAccount account = acmeAccountRepository.findByAccountId(ACME_ACCOUNT_ID_VALID).orElseThrow();
        account.setEnabled(enabled);
        acmeAccountRepository.save(account);
    }

    private static void assertRefusedAsDisabled(AcmeProblemDocumentException refused) {
        assertThat(refused.getHttpStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED.value());
        assertThat(refused.getProblemDocument().getType()).isEqualTo(Problem.UNAUTHORIZED.getType());
        assertThat(refused.getProblemDocument().getDetail()).isEqualTo("The requested account is disabled");
    }

    private static void assertRefusedAsNotFound(AcmeProblemDocumentException refused) {
        assertThat(refused.getHttpStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST.value());
        assertThat(refused.getProblemDocument().getType()).isEqualTo(Problem.MALFORMED.getType());
        assertThat(refused.getProblemDocument().getDetail()).contains("not found");
    }

    private static void assertRefusedAsUnauthorized(AcmeProblemDocumentException refused) {
        assertThat(refused.getHttpStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST.value());
        assertThat(refused.getProblemDocument().getType()).isEqualTo(Problem.UNAUTHORIZED.getType());
    }

    /** A key change request whose inner JWS, signed with the new key, carries the given payload. */
    private String buildKeyRolloverRequestJSON(URI requestUri, String baseUri, String innerPayload)
            throws JOSEException {
        JWSObjectJSON innerJwsObjectJSON = new JWSObjectJSON(new Payload(innerPayload));
        innerJwsObjectJSON
                .sign(new JWSHeader.Builder(JWSAlgorithm.RS256)
                        .jwk(newRsa2048PublicJWK)
                        .customParam(URL_HEADER_CUSTOM_PARAM, requestUri.toString())
                        .build(), newRsa2048Signer);
        return signedWithAccountKey(innerJwsObjectJSON.serializeFlattened(), requestUri, baseUri);
    }

    /**
     * A key change of the fixture's account whose inner JWS, signed with the new key, carries the given protected
     * header as written, so a member a header builder would drop, such as a null {@code url}, reaches the server.
     */
    private String buildKeyRolloverRequestJSONWithInnerHeader(URI requestUri, String baseUri, String innerHeaderJson)
            throws Exception {
        String account = baseUri + "/acct/" + ACME_ACCOUNT_ID_VALID;
        JWSObjectJSON innerJwsObjectJSON = new JWSObjectJSON(
                new Payload("{\"account\":\"" + account + "\",\"oldKey\":" + rsa2048PublicJWK + "}"));
        innerJwsObjectJSON.sign(JWSHeader.parse(Base64URL.encode(innerHeaderJson)), newRsa2048Signer);
        return signedWithAccountKey(innerJwsObjectJSON.serializeFlattened(), requestUri, baseUri);
    }

    /** A request signed with the key of the fixture's account, which it names by its URL as {@code kid}. */
    private String signedWithAccountKey(String payload, URI requestUri, String baseUri) throws JOSEException {
        return signedWithAccountKeyAs(baseUri + "/acct/" + ACME_ACCOUNT_ID_VALID, payload, requestUri);
    }

    /**
     * A request signed with the account key whose raw {@code payload} member is the given text, signed as it is written
     * and not as the base64url of a payload: it lets a test send a member that is not valid base64url.
     */
    private String signedWithRawPayloadMember(String rawPayload, URI requestUri, String baseUri) throws JOSEException {
        JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.RS256)
                .keyID(baseUri + "/acct/" + ACME_ACCOUNT_ID_VALID)
                .customParam(NONCE_HEADER_CUSTOM_PARAM, AcmeTestUtil.saveFreshNonce(acmeNonceRepository))
                .customParam(URL_HEADER_CUSTOM_PARAM, requestUri.toString())
                .build();
        String protectedMember = header.toBase64URL().toString();
        byte[] signingInput = (protectedMember + "." + rawPayload).getBytes(StandardCharsets.US_ASCII);
        Base64URL signature = rsa2048Signer.sign(header, signingInput);
        return "{\"protected\":\"" + protectedMember + "\",\"payload\":\"" + rawPayload + "\",\"signature\":\""
                + signature + "\"}";
    }

    private String signedWithAccountKeyAs(String kid, String payload, URI requestUri) throws JOSEException {
        return signedWithAccountKeyAs(kid, AcmeTestUtil.saveFreshNonce(acmeNonceRepository), payload, requestUri);
    }

    private String signedWithAccountKeyAs(String kid, String nonce, String payload, URI requestUri)
            throws JOSEException {
        return signedAs(rsa2048Signer, kid, nonce, payload, requestUri);
    }

    private static String signedAs(JWSSigner signer, String kid, String nonce, String payload, URI requestUri)
            throws JOSEException {
        JWSObjectJSON jwsObjectJSON = new JWSObjectJSON(new Payload(payload));
        jwsObjectJSON
                .sign(new JWSHeader.Builder(JWSAlgorithm.RS256)
                        .keyID(kid)
                        .customParam(NONCE_HEADER_CUSTOM_PARAM, nonce)
                        .customParam(URL_HEADER_CUSTOM_PARAM, requestUri.toString())
                        .build(), signer);
        return jwsObjectJSON.serializeFlattened();
    }

    /**
     * An account registered through an RA profile URL whose RA profile is not the default RA profile of the account's
     * ACME profile.
     *
     * @return the signer of the account's key
     */
    private JWSSigner registerAccountThroughNonDefaultRaProfile() throws JOSEException {
        RaProfile defaultRaProfile = raProfileRepository.findByName(RA_PROFILE_NAME).orElseThrow();
        RaProfile nonDefaultRaProfile = new RaProfile();
        nonDefaultRaProfile.setEnabled(true);
        nonDefaultRaProfile.setName(RA_REGISTERED_RA_PROFILE_NAME);
        nonDefaultRaProfile.setAuthorityInstanceReference(defaultRaProfile.getAuthorityInstanceReference());
        nonDefaultRaProfile.setAcmeProfile(defaultRaProfile.getAcmeProfile());
        raProfileRepository.save(nonDefaultRaProfile);

        RSAKey accountKey = new RSAKeyGenerator(2048).generate();
        AcmeAccount account = new AcmeAccount();
        account.setStatus(AccountStatus.VALID);
        account.setEnabled(true);
        account.setAccountId(RA_REGISTERED_ACCOUNT_ID);
        account.setTermsOfServiceAgreed(true);
        account.setAcmeProfile(defaultRaProfile.getAcmeProfile());
        account.setRaProfile(nonDefaultRaProfile);
        account.setPublicKey(Base64.getEncoder().encodeToString(accountKey.toPublicKey().getEncoded()));
        acmeAccountRepository.save(account);
        return new RSASSASigner(accountKey);
    }

    private String listOrdersOfRaRegisteredAccount(JWSSigner signer, String profileUri, URI requestUri)
            throws JOSEException {
        return signedAs(signer, profileUri + "/acct/" + RA_REGISTERED_ACCOUNT_ID,
                AcmeTestUtil.saveFreshNonce(acmeNonceRepository), "", requestUri);
    }

    private static void assertRefusedAsMalformedPayload(AcmeProblemDocumentException refused) {
        assertThat(refused.getHttpStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST.value());
        assertThat(refused.getProblemDocument().getType()).isEqualTo(Problem.MALFORMED.getType());
        assertThat(refused.getProblemDocument().getDetail()).isEqualTo("Request payload is malformed");
    }

    private static Stream<Arguments> finalizePayloadsWithoutAUsableCsr() {
        String malformedPayload = "Request payload is malformed";
        return Stream
                .of(Arguments.of(named("an object where the CSR is expected", "{\"csr\":{}}"), malformedPayload),
                        Arguments.of(named("a boolean where the CSR is expected", "{\"csr\":false}"), malformedPayload),
                        Arguments.of(named("a JSON array", "[]"), malformedPayload),
                        Arguments.of(named("a payload without a CSR", "{}"), "CSR is missing"),
                        Arguments.of(named("a null CSR", "{\"csr\":null}"), "CSR is missing"),
                        Arguments.of(named("an empty CSR", "{\"csr\":\"\"}"), "CSR is missing"),
                        Arguments
                                .of(named("a CSR in base64 instead of base64url", "{\"csr\":\"MII+/w==\"}"),
                                        "CSR is not base64url-encoded"));
    }

    private static Stream<Named<String>> authorizationPayloadsThatDoNotMap() {
        return Stream
                .of(named("a JSON array of member pairs", "[[\"status\",\"deactivated\"]]"),
                        named("a boolean where the status is expected", "{\"status\":false}"),
                        named("an object where the status is expected", "{\"status\":{}}"));
    }

    private static Stream<Named<String>> orderPayloadsWithAnIncompleteIdentifier() {
        return Stream
                .of(named("an identifier with a null value", "{\"identifiers\":[{\"type\":\"dns\",\"value\":null}]}"),
                        named("an identifier without a value", "{\"identifiers\":[{\"type\":\"dns\"}]}"),
                        named("an identifier without a type", "{\"identifiers\":[{\"value\":\"example.com\"}]}"),
                        named("a null identifier", "{\"identifiers\":[null]}"));
    }

    /** The members of the key as a JSON array of name and value pairs, which Gson would read as an object. */
    private static String convertToJsonArrayOfMemberPairs(RSAKey key) {
        return key
                .toJSONObject()
                .entrySet()
                .stream()
                .map(member -> "[\"" + member.getKey() + "\",\"" + member.getValue() + "\"]")
                .collect(Collectors.joining(",", "[", "]"));
    }

    private static Stream<Named<String>> finalizePayloadsWithoutACsr() {
        return Stream.of(named("a payload that is not a JSON object", "[]"), named("an empty CSR", "{\"csr\":\"\"}"));
    }

    private static Stream<Arguments> payloadsWithoutAUsableCertificate() {
        return Stream
                .of(Arguments.of(named("a payload that is not a JSON object", "revoke"), "malformed"),
                        Arguments.of(named("a payload without a certificate", "{\"reason\":0}"), "missing"),
                        Arguments.of(named("an empty certificate", "{\"certificate\":\"\",\"reason\":0}"), "missing"),
                        Arguments
                                .of(named("a certificate in base64 instead of base64url",
                                        "{\"certificate\":\"MII+/w==\",\"reason\":0}"), "base64url"),
                        Arguments
                                .of(named("a certificate that is a JSON object", "{\"certificate\":{},\"reason\":0}"),
                                        "malformed"));
    }

    private static Stream<Arguments> keyChangesToAnotherKeyType() throws JOSEException {
        return Stream
                .of(Arguments
                        .of(named("an RSA account key", new RSAKeyGenerator(2048).generate()),
                                named("a new EC key", new ECKeyGenerator(Curve.P_256).generate())),
                        Arguments
                                .of(named("an EC account key", new ECKeyGenerator(Curve.P_256).generate()),
                                        named("a new RSA key", new RSAKeyGenerator(2048).generate())));
    }

    /** Makes the given key, which carries its private part, the key of the fixture's account. */
    private void useAsAccountKey(JWK key) throws JOSEException {
        AcmeAccount account = acmeAccountRepository.findByAccountId(ACME_ACCOUNT_ID_VALID).orElseThrow();
        account.setPublicKey(encodePublicKey(key));
        acmeAccountRepository.save(account);
    }

    private static String encodePublicKey(JWK key) throws JOSEException {
        return AcmePublicKeyProcessor.publicKeyPemStringFromObject(((AsymmetricJWK) key).toPublicKey());
    }

    /**
     * A key change of the fixture's account from {@code accountKey}, which signs the outer JWS, to {@code newKey},
     * which signs the inner one. Both keys carry their private part, and each signs with an algorithm of its own type.
     */
    private String buildKeyChangeRequestJSON(URI requestUri, String baseUri, JWK accountKey, JWK newKey)
            throws JOSEException {
        String account = baseUri + "/acct/" + ACME_ACCOUNT_ID_VALID;
        JWSObjectJSON innerJws = new JWSObjectJSON(
                new Payload("{\"account\":\"" + account + "\",\"oldKey\":" + accountKey.toPublicJWK() + "}"));
        innerJws
                .sign(new JWSHeader.Builder(selectSigningAlgorithm(newKey))
                        .jwk(newKey.toPublicJWK())
                        .customParam(URL_HEADER_CUSTOM_PARAM, requestUri.toString())
                        .build(), createSigner(newKey));
        JWSObjectJSON outerJws = new JWSObjectJSON(new Payload(innerJws.serializeFlattened()));
        outerJws
                .sign(new JWSHeader.Builder(selectSigningAlgorithm(accountKey))
                        .keyID(account)
                        .customParam(NONCE_HEADER_CUSTOM_PARAM, AcmeTestUtil.saveFreshNonce(acmeNonceRepository))
                        .customParam(URL_HEADER_CUSTOM_PARAM, requestUri.toString())
                        .build(), createSigner(accountKey));
        return outerJws.serializeFlattened();
    }

    private static JWSAlgorithm selectSigningAlgorithm(JWK key) {
        return key instanceof ECKey ? JWSAlgorithm.ES256 : JWSAlgorithm.RS256;
    }

    private static JWSSigner createSigner(JWK key) throws JOSEException {
        return key instanceof ECKey ecKey ? new ECDSASigner(ecKey) : new RSASSASigner(key.toRSAKey());
    }

    private static Stream<Named<String>> notBeforeValuesThatAreNotTimestampsInRange() {
        return Stream
                .of(named("text that is not a timestamp", "not-a-date"), named("an empty string", ""),
                        named("an instant from before the Gregorian calendar", "1500-03-10T12:00:00Z"),
                        named("hour 24 as the end of the day", "2026-11-05T24:00:00Z"),
                        named("a decimal point without fraction digits", "2026-11-05T10:00:00.Z"),
                        named("an offset with seconds", "2026-11-05T10:00:00+02:00:30"));
    }

    /** A certificate with a key of its own, issued to the fixture's ACME account like the fixture's certificate. */
    private Certificate savedCertificate(X509Certificate x509Certificate) throws Exception {
        CertificateContent content = certificateContentRepository
                .save(aCertificateContent()
                        .withContent(Base64.getEncoder().encodeToString(x509Certificate.getEncoded()))
                        .build());
        Certificate saved = aCertificate().build();
        saved.setCertificateContent(content);
        saved.setFingerprint(CertificateUtil.getThumbprint(x509Certificate));
        saved.setState(CertificateState.ISSUED);
        saved.setValidationStatus(CertificateValidationStatus.VALID);
        saved.setRaProfile(certificate.getRaProfile());
        saved = certificateRepository.save(saved);
        content.setCertificate(saved);
        certificateContentRepository.save(content);
        AcmeAccount account = acmeAccountRepository.findByAccountId(ACME_ACCOUNT_ID_VALID).orElseThrow();
        CertificateProtocolAssociation association = new CertificateProtocolAssociation();
        association.setCertificate(saved);
        association.setProtocol(CertificateProtocol.ACME);
        association.setProtocolProfileUuid(account.getAcmeProfile().getUuid());
        association.setAdditionalProtocolUuid(account.getUuid());
        certificateProtocolAssociationRepository.save(association);
        return saved;
    }

    private static void assertGetOrderList(ResponseEntity<OrderList> orders) {
        assertThat(orders).isNotNull();
        assertThat(orders.getStatusCode()).isEqualTo(HttpStatus.OK);
    }

    private static MockHttpServletRequest currentRequest() {
        return (MockHttpServletRequest) ((ServletRequestAttributes) RequestContextHolder.currentRequestAttributes())
                .getRequest();
    }

}
