package com.otilm.core.integration.service.acme;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.github.tomakehurst.wiremock.WireMockServer;
import com.github.tomakehurst.wiremock.client.WireMock;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.model.client.acme.AcmeProfileRequestDto;
import com.otilm.api.model.client.raprofile.ActivateAcmeForRaProfileRequestDto;
import com.otilm.api.model.client.raprofile.AddRaProfileRequestDto;
import com.otilm.api.model.core.acme.Account;
import com.otilm.api.model.core.acme.AcmeProfileDto;
import com.otilm.api.model.core.acme.Authorization;
import com.otilm.api.model.core.acme.AuthorizationStatus;
import com.otilm.api.model.core.acme.Challenge;
import com.otilm.api.model.core.acme.ChallengeStatus;
import com.otilm.api.model.core.acme.ChallengeType;
import com.otilm.api.model.core.acme.OrderStatus;
import com.otilm.api.model.core.protocol.ProtocolCertificateAssociationsRequestDto;
import com.otilm.api.model.core.raprofile.RaProfileDto;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.entity.acme.AcmeAuthorization;
import com.otilm.core.dao.entity.acme.AcmeChallenge;
import com.otilm.core.dao.entity.acme.AcmeOrder;
import com.otilm.core.dao.entity.acme.AcmeProfile;
import com.otilm.core.dao.repository.AcmeProfileRepository;
import com.otilm.core.dao.repository.AuthorityInstanceReferenceRepository;
import com.otilm.core.dao.repository.CertificateRepository;
import com.otilm.core.dao.repository.Connector2FunctionGroupRepository;
import com.otilm.core.dao.repository.ConnectorInterfaceRepository;
import com.otilm.core.dao.repository.ConnectorRepository;
import com.otilm.core.dao.repository.FunctionGroupRepository;
import com.otilm.core.dao.repository.ProtocolCertificateAssociationsRepository;
import com.otilm.core.dao.repository.RaProfileRepository;
import com.otilm.core.dao.repository.acme.AcmeAuthorizationRepository;
import com.otilm.core.dao.repository.acme.AcmeChallengeRepository;
import com.otilm.core.dao.repository.acme.AcmeNonceRepository;
import com.otilm.core.dao.repository.acme.AcmeOrderRepository;
import com.otilm.core.messaging.jms.producers.ActionProducer;
import com.otilm.core.messaging.model.ActionMessage;
import com.otilm.core.model.auth.ResourceAction;
import com.otilm.core.security.authz.SecuredParentUUID;
import com.otilm.core.security.authz.SecuredUUID;
import com.otilm.core.service.AcmeProfileExternalService;
import com.otilm.core.service.RaProfileExternalService;
import com.otilm.core.service.acme.AcmeExternalService;
import com.otilm.core.service.acme.AcmeTestUtil;
import com.otilm.core.service.v2.ClientOperationInternalService;
import com.otilm.core.util.BaseSpringBootTest;
import com.otilm.core.util.LockContention;
import com.otilm.core.util.LoopbackWireMock;
import com.otilm.core.util.builders.AuthorityFixtures;
import jakarta.persistence.EntityManager;
import jakarta.persistence.EntityManagerFactory;
import java.net.URI;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.cert.X509Certificate;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.regex.Pattern;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.awaitility.Awaitility;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.orm.jpa.EntityManagerHolder;
import org.springframework.security.concurrent.DelegatingSecurityContextCallable;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;
import org.springframework.transaction.support.TransactionSynchronizationManager;

import static com.github.tomakehurst.wiremock.client.WireMock.get;
import static com.github.tomakehurst.wiremock.client.WireMock.okJson;
import static com.github.tomakehurst.wiremock.client.WireMock.post;
import static com.github.tomakehurst.wiremock.client.WireMock.postRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.urlMatching;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * End-to-end integration test for the ACME (RFC 8555) protocol implementation.
 *
 * <p>
 * Exercises the full certificate lifecycle through the service layer:
 * <ol>
 * <li>Infrastructure setup – connector, authority instance, RA profile, ACME profile</li>
 * <li>Account creation ({@code POST /new-account})</li>
 * <li>Order creation ({@code POST /new-order})</li>
 * <li>HTTP-01 challenge authorization ({@code GET /authz/{id}}) – validated via direct DB state update</li>
 * <li>Order finalization ({@code POST /order/{id}/finalize}) with PKCS#10 CSR</li>
 * <li>Order status verification ({@code GET /order/{id}})</li>
 * <li>Certificate download ({@code GET /cert/{id}})</li>
 * </ol>
 *
 * <p>
 * The external Authority Provider connector is stubbed with WireMock. Challenge HTTP validation is simulated by
 * directly setting the entity state in the database, which is appropriate for a service-layer integration test.
 * Certificate issuance via the connector is driven through the real
 * {@link com.otilm.core.service.v2.ClientOperationInternalService} code path: the {@link ActionProducer} is spied on so
 * that each {@code ActionMessage} is dispatched synchronously to {@code issueCertificateAction} instead of being sent
 * over RabbitMQ.
 */
public class AcmeProtocolFlowITest extends BaseSpringBootTest {

    // ── Spring beans ──────────────────────────────────────────────────────────

    @Autowired
    private RaProfileExternalService raProfileService;
    @Autowired
    private AcmeProfileExternalService acmeProfileService;
    @Autowired
    private AcmeExternalService acmeService;
    @Autowired
    private ClientOperationInternalService clientOperationService;

    @MockitoSpyBean
    private ActionProducer actionProducer;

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
    @Autowired
    private AcmeNonceRepository acmeNonceRepository;
    @Autowired
    private AcmeOrderRepository acmeOrderRepository;
    @Autowired
    private AcmeProfileRepository acmeProfileRepository;
    @Autowired
    private AcmeAuthorizationRepository acmeAuthorizationRepository;
    @Autowired
    private AcmeChallengeRepository acmeChallengeRepository;
    @Autowired
    private EntityManagerFactory entityManagerFactory;
    @Autowired
    private ProtocolCertificateAssociationsRepository protocolCertificateAssociationsRepository;
    @Autowired
    private LockContention lockContention;
    @Autowired
    private JdbcTemplate jdbcTemplate;

    // ── Test constants ────────────────────────────────────────────────────────

    private static final String ACME_PROFILE_NAME = "testAcmeProfile";
    private static final String DOMAIN_NAME = "localhost"; // Localhost is required for HTTP-01 challenge simulation.
    private static final String KIND_NAME = "MOCK_EJBCA";
    private static final String RA_PROFILE_NAME_2 = "testRaProfile2";

    // ── Per-test state ────────────────────────────────────────────────────────

    private final ObjectMapper objectMapper = new ObjectMapper();
    private KeyPairGenerator keyPairGenerator;
    private WireMockServer wireMockServer;
    private KeyPair acmeKeyPair;

    // ── Lifecycle ─────────────────────────────────────────────────────────────

    @BeforeEach
    public void setUpAcme() throws NoSuchAlgorithmException {
        wireMockServer = new WireMockServer(LoopbackWireMock.options());
        wireMockServer.start();
        WireMock.configureFor(LoopbackWireMock.HOST, wireMockServer.port());

        // Stubs for raProfileService.addRaProfile (mergeAndValidateAttributes calls v1 RA-profile attribute
        // endpoints to validate and list attributes before saving the RA profile).
        wireMockServer
                .stubFor(get(urlMatching("/v1/authorityProvider/authorities/[^/]+/raProfile/attributes"))
                        .willReturn(okJson("[]")));
        wireMockServer
                .stubFor(post(urlMatching("/v1/authorityProvider/authorities/[^/]+/raProfile/attributes/validate"))
                        .willReturn(okJson("true")));
        // Stubs for raProfileService.activateAcmeForRaProfile (mergeAndValidateIssueAttributes /
        // mergeAndValidateRevokeAttributes call the connector to validate and list certificate attributes).
        wireMockServer
                .stubFor(get(urlMatching("/v2/authorityProvider/authorities/[^/]+/certificates/issue/attributes"))
                        .willReturn(okJson("[]")));
        wireMockServer
                .stubFor(get(urlMatching("/v2/authorityProvider/authorities/[^/]+/certificates/revoke/attributes"))
                        .willReturn(okJson("[]")));
        wireMockServer
                .stubFor(post(
                        urlMatching("/v2/authorityProvider/authorities/[^/]+/certificates/issue/attributes/validate"))
                        .willReturn(okJson("true")));
        wireMockServer
                .stubFor(post(
                        urlMatching("/v2/authorityProvider/authorities/[^/]+/certificates/revoke/attributes/validate"))
                        .willReturn(okJson("true")));

        keyPairGenerator = KeyPairGenerator.getInstance("RSA");
        keyPairGenerator.initialize(2048);
        acmeKeyPair = keyPairGenerator.generateKeyPair();

        // Intercept ActionProducer to drive certificate issuance synchronously, bypassing RabbitMQ. ISSUE messages
        // are forwarded directly to issueCertificateAction; all other action types remain no-ops.
        Mockito.doAnswer(inv -> {
            ActionMessage msg = inv.getArgument(0);
            if (msg.getResourceAction() == ResourceAction.ISSUE) {
                clientOperationService.issueCertificateAction(msg.getResourceUuid(), false);
            }
            return null;
        }).when(actionProducer).produceMessage(Mockito.any());
    }

    @AfterEach
    public void tearDownAcme() {
        wireMockServer.stop();
    }

    // ── Test ──────────────────────────────────────────────────────────────────

    /**
     * Happy-path end-to-end flow: account → order → challenge → finalize → download.
     */
    @Test
    public void downloadsTheIssuedCertificate_whenTheOrderIsFinalized() throws Exception {
        // given
        AuthorityFixtures.Fixture fixture = createAuthorityFixture();
        RaProfileDto raProfile = fixture.raProfile().mapToDtoSimple();
        createAcmeProfile(raProfile, fixture);
        String acmeAccountId = createAcmeAccount();
        OrderAndId order = createAcmeOrder(acmeAccountId);
        validateChallenge(order, acmeAccountId);
        finalizeOrder(order.orderId, acmeAccountId);
        // finalizeOrder hands the issuance to the ActionProducer doAnswer, which calls
        // issueCertificateAction; poll until the order reaches VALID.
        awaitOrderStatus(order.orderId, acmeAccountId, OrderStatus.VALID);

        // when
        String orderPath = "/acme/" + ACME_PROFILE_NAME + "/order/" + order.orderId;
        ResponseEntity<com.otilm.api.model.core.acme.Order> orderResponse = acmeService
                .getOrder(ACME_PROFILE_NAME, order.orderId, createJws(null, orderPath, acmeAccountId),
                        new URI(orderPath), false);
        String certUrl = Objects.requireNonNull(orderResponse.getBody()).getCertificate();
        String certificateId = certUrl.substring(certUrl.lastIndexOf('/') + 1);
        String certificatePath = "/acme/" + ACME_PROFILE_NAME + "/cert/" + certificateId;
        ResponseEntity<org.springframework.core.io.Resource> downloadResponse = acmeService
                .downloadCertificate(ACME_PROFILE_NAME, certificateId, createJws(null, certificatePath, acmeAccountId),
                        new URI(certificatePath), false);

        // then
        // The issue call was routed to the exact authority instance (not just any authority).
        wireMockServer
                .verify(postRequestedFor(urlMatching("/v2/authorityProvider/authorities/"
                        + Pattern.quote(fixture.authority().getAuthorityInstanceUuid()) + "/certificates/issue")));
        assertThat(orderResponse.getBody().getStatus()).isEqualTo(OrderStatus.VALID);
        assertThat(downloadResponse.getStatusCode().value()).isEqualTo(200);
        assertThat(downloadResponse.getBody()).isNotNull();
    }

    /**
     * Ensure a change to the default RA Profile is reflected in existing ACME accounts.
     *
     * <p>
     * When an ACME account is created through the ACME-Profile-based flow it is marked with
     * {@code isDefaultRaProfile = true}. If the ACME Profile is later updated to a different RA Profile via
     * {@link AcmeProfileExternalService#updateRaProfile}, all such accounts must have their RA profiles updated so that
     * subsequent certificate operations are issued under the new RA Profile.
     *
     * <p>
     * This test verifies that after switching the ACME Profile from a second RA profile ({@value #RA_PROFILE_NAME_2}),
     * a new order finalized on the existing account results in a certificate associated with that updated RA profile.
     */
    @Test
    public void issuesCertificateUnderTheNewRaProfile_whenTheAcmeProfileSwitchesRaProfile() throws Exception {
        // given
        AuthorityFixtures.Fixture fixture = createAuthorityFixture();
        RaProfileDto raProfile1 = fixture.raProfile().mapToDtoSimple();
        AcmeProfileDto acmeProfile = createAcmeProfile(raProfile1, fixture);
        String acmeAccountId = createAcmeAccount();
        OrderAndId order1 = createAcmeOrder(acmeAccountId);
        validateChallenge(order1, acmeAccountId);
        finalizeOrder(order1.orderId, acmeAccountId);
        awaitOrderStatus(order1.orderId, acmeAccountId, OrderStatus.VALID);
        RaProfileDto raProfile2 = createSecondRaProfile(fixture);

        // when
        acmeProfileService.updateRaProfile(SecuredUUID.fromString(acmeProfile.getUuid()), raProfile2.getUuid());
        OrderAndId order2 = createAcmeOrder(acmeAccountId);
        validateChallenge(order2, acmeAccountId);
        finalizeOrder(order2.orderId, acmeAccountId);
        awaitOrderStatus(order2.orderId, acmeAccountId, OrderStatus.VALID);

        // then
        AcmeProfile reloadedAcmeProfile = acmeProfileRepository
                .findByUuid(UUID.fromString(acmeProfile.getUuid()))
                .orElseThrow();
        assertThat(reloadedAcmeProfile.getRaProfileUuid())
                .as("ACME Profile ra_profile_uuid must be persisted to the database after updateRaProfile")
                .isEqualTo(UUID.fromString(raProfile2.getUuid()));
        AcmeOrder acmeOrder = acmeOrderRepository.findByOrderId(order2.orderId).orElseThrow();
        assertThat(acmeOrder.getCertificateReferenceUuid()).as("Issued certificate must not be null").isNotNull();
        Certificate certificate = certificateRepository
                .findByUuid(acmeOrder.getCertificateReferenceUuid())
                .orElseThrow();
        assertThat(certificate.getRaProfileUuid())
                .as("Certificate should be issued under the updated RA Profile (" + RA_PROFILE_NAME_2 + ")")
                .isEqualTo(UUID.fromString(raProfile2.getUuid()));
    }

    @Test
    void linksTheCertificateToTheOrder_whenItsIssueIsQueued() throws Exception {
        // given
        AuthorityFixtures.Fixture fixture = createAuthorityFixture();
        createAcmeProfile(fixture.raProfile().mapToDtoSimple(), fixture);
        String acmeAccountId = createAcmeAccount();
        OrderAndId order = createAcmeOrder(acmeAccountId);
        validateChallenge(order, acmeAccountId);
        var queuedCertificate = new AtomicReference<UUID>();
        var linkedCertificateWhenQueued = new AtomicReference<UUID>();
        Mockito.doAnswer(inv -> {
            ActionMessage msg = inv.getArgument(0);
            if (msg.getResourceAction() == ResourceAction.ISSUE) {
                queuedCertificate.set(msg.getResourceUuid());
                linkedCertificateWhenQueued.set(committedCertificateOf(order.orderId));
            }
            return null;
        }).when(actionProducer).produceMessage(Mockito.any());

        // when
        finalizeOrder(order.orderId, acmeAccountId);

        // then
        assertThat(queuedCertificate.get()).isNotNull();
        assertThat(linkedCertificateWhenQueued.get()).isEqualTo(queuedCertificate.get());
    }

    @Test
    void keepsNoCertificateAssociations_whenTheDefaultRaProfileIsDeletedWhileTheCreationWaits() {
        // given
        AuthorityFixtures.Fixture fixture = createAuthorityFixture();
        UUID deletedMeanwhile = fixture.raProfile().getUuid();
        long associationsBefore = protocolCertificateAssociationsRepository.count();
        var associations = new ProtocolCertificateAssociationsRequestDto();
        associations.setOwnerUuid(UUID.randomUUID());
        var request = new AcmeProfileRequestDto();
        request.setName(ACME_PROFILE_NAME);
        request.setRaProfileUuid(deletedMeanwhile.toString());
        request.setDnsResolverIp("8.8.8.8");
        request.setDnsResolverPort("53");
        request.setCertificateAssociations(associations);
        Runnable deleteIt = () -> jdbcTemplate.update("DELETE FROM ra_profile WHERE uuid = ?", deletedMeanwhile);
        Callable<AcmeProfileDto> createTheProfile = DelegatingSecurityContextCallable
                .create(() -> acmeProfileService.createAcmeProfile(request), SecurityContextHolder.getContext());

        // when
        Future<AcmeProfileDto> created = lockContention.callBlockedBy(deleteIt, createTheProfile);
        ThrowingCallable theCreation = () -> created.get(30, TimeUnit.SECONDS);

        // then
        assertThatThrownBy(theCreation).rootCause().isInstanceOf(NotFoundException.class);
        assertThat(protocolCertificateAssociationsRepository.count()).isEqualTo(associationsBefore);
    }

    // ── Infrastructure setup helpers ──────────────────────────────────────────

    /**
     * Creates the authority fixture (connector + authority reference + RA profile) via {@link AuthorityFixtures},
     * bypassing the service layer for faster, stub-free setup.
     */
    private AuthorityFixtures.Fixture createAuthorityFixture() {
        AuthorityFixtures.Repos repos = new AuthorityFixtures.Repos(connectorRepository, functionGroupRepository,
                connector2FunctionGroupRepository, authorityInstanceReferenceRepository, raProfileRepository,
                connectorInterfaceRepository);
        return AuthorityFixtures.v2Authority(repos, wireMockServer, KIND_NAME);
    }

    private AcmeProfileDto createAcmeProfile(RaProfileDto raProfile, AuthorityFixtures.Fixture fixture)
            throws Exception {
        AcmeProfileRequestDto request = new AcmeProfileRequestDto();
        request.setName(ACME_PROFILE_NAME);
        request.setRaProfileUuid(raProfile.getUuid());
        request.setDnsResolverIp("8.8.8.8");
        request.setDnsResolverPort("53");

        AcmeProfileDto acmeProfileDto = acmeProfileService.createAcmeProfile(request);
        acmeProfileService.enableAcmeProfile(SecuredUUID.fromString(acmeProfileDto.getUuid()));

        ActivateAcmeForRaProfileRequestDto activateRequest = new ActivateAcmeForRaProfileRequestDto();
        activateRequest.setIssueCertificateAttributes(List.of());
        activateRequest.setRevokeCertificateAttributes(List.of());
        raProfileService
                .activateAcmeForRaProfile(SecuredParentUUID.fromUUID(fixture.authority().getUuid()),
                        SecuredUUID.fromString(raProfile.getUuid()), SecuredUUID.fromString(acmeProfileDto.getUuid()),
                        activateRequest);

        return acmeProfileDto;
    }

    private RaProfileDto createSecondRaProfile(AuthorityFixtures.Fixture fixture) throws Exception {
        AddRaProfileRequestDto request = new AddRaProfileRequestDto();
        request.setName(RA_PROFILE_NAME_2);
        request.setAttributes(List.of());
        RaProfileDto raProfile = raProfileService
                .addRaProfile(SecuredParentUUID.fromUUID(fixture.authority().getUuid()), request);
        raProfileService
                .enableRaProfile(SecuredParentUUID.fromUUID(fixture.authority().getUuid()),
                        SecuredUUID.fromString(raProfile.getUuid()));
        return raProfile;
    }

    // ── ACME flow helpers ─────────────────────────────────────────────────────

    private record OrderAndId(com.otilm.api.model.core.acme.Order order, String orderId) {
    }

    /**
     * Sends {@code POST /new-account} and returns the assigned account ID.
     */
    private String createAcmeAccount() throws Exception {
        Map<String, Object> payload = new HashMap<>();
        payload.put("termsOfServiceAgreed", true);
        payload.put("contact", List.of("mailto:admin@example.com"));

        String jws = createJws(payload, "/acme/" + ACME_PROFILE_NAME + "/new-account", null);
        ResponseEntity<Account> response = acmeService
                .newAccount(ACME_PROFILE_NAME, jws, new URI("/acme/" + ACME_PROFILE_NAME + "/new-account"), false);
        Assertions.assertEquals(201, response.getStatusCode().value());
        Assertions.assertNotNull(response.getHeaders().getLocation());

        String location = response.getHeaders().getLocation().toString();
        return location.substring(location.lastIndexOf('/') + 1);
    }

    /**
     * Sends {@code POST /new-order} for {@value #DOMAIN_NAME} and returns the response.
     */
    private OrderAndId createAcmeOrder(String accountId) throws Exception {
        Map<String, Object> payload = new HashMap<>();
        Map<String, String> identifier = new HashMap<>();
        identifier.put("type", "dns");
        identifier.put("value", DOMAIN_NAME);
        payload.put("identifiers", List.of(identifier));

        String jws = createJws(payload, "/acme/" + ACME_PROFILE_NAME + "/new-order", accountId);
        ResponseEntity<com.otilm.api.model.core.acme.Order> response = acmeService
                .newOrder(ACME_PROFILE_NAME, jws, new URI("/acme/" + ACME_PROFILE_NAME + "/new-order"), false);
        Assertions.assertEquals(201, response.getStatusCode().value());

        com.otilm.api.model.core.acme.Order order = response.getBody();
        Assertions.assertNotNull(order);
        Assertions.assertNotNull(response.getHeaders().getLocation());
        String orderLocation = response.getHeaders().getLocation().toString();
        String orderId = orderLocation.substring(orderLocation.lastIndexOf('/') + 1);
        return new OrderAndId(order, orderId);
    }

    /**
     * Retrieves the authorization, finds the HTTP-01 challenge, and simulates validation by directly updating entity
     * state in the database.
     */
    private void validateChallenge(OrderAndId order, String accountId) throws Exception {
        assertThat(order.order.getAuthorizations()).isNotNull();
        String authzUrl = order.order.getAuthorizations().getFirst();
        String authzId = authzUrl.substring(authzUrl.lastIndexOf('/') + 1);

        String jws = createJws(null, "/acme/" + ACME_PROFILE_NAME + "/authz/" + authzId, accountId);
        ResponseEntity<Authorization> authzResponse = acmeService
                .getAuthorization(ACME_PROFILE_NAME, authzId, jws,
                        new URI("/acme/" + ACME_PROFILE_NAME + "/authz/" + authzId), false);
        Authorization authz = authzResponse.getBody();
        assertThat(authz).isNotNull();

        Challenge httpChallenge = authz
                .getChallenges()
                .stream()
                .filter(c -> c.getType().equals(ChallengeType.HTTP01))
                .findFirst()
                .orElseThrow();
        String challengeId = httpChallenge.getUrl().substring(httpChallenge.getUrl().lastIndexOf('/') + 1);

        // Simulate successful HTTP-01 validation by directly setting the entity state.
        AcmeChallenge acmeChallenge = acmeChallengeRepository.findByChallengeId(challengeId).orElseThrow();
        AcmeAuthorization acmeAuthorization = acmeAuthorizationRepository
                .findByAuthorizationId(acmeChallenge.getAuthorization().getAuthorizationId())
                .orElseThrow();
        AcmeOrder acmeOrder = acmeOrderRepository.findByUuid(acmeAuthorization.getOrderUuid()).orElseThrow();

        acmeChallenge.setStatus(ChallengeStatus.VALID);
        acmeChallenge.setValidated(OffsetDateTime.now(ZoneOffset.UTC));
        acmeAuthorization.setStatus(AuthorizationStatus.VALID);
        acmeOrder.setStatus(OrderStatus.READY);

        acmeChallengeRepository.save(acmeChallenge);
        acmeAuthorizationRepository.save(acmeAuthorization);
        acmeOrderRepository.save(acmeOrder);

        String orderPath = "/acme/" + ACME_PROFILE_NAME + "/order/" + order.orderId;
        ResponseEntity<com.otilm.api.model.core.acme.Order> updatedOrder = acmeService
                .getOrder(ACME_PROFILE_NAME, order.orderId, createJws(null, orderPath, accountId), new URI(orderPath),
                        false);
        assertThat(updatedOrder.getBody()).isNotNull();
        assertThat(updatedOrder.getBody().getStatus()).isEqualTo(OrderStatus.READY);
    }

    /**
     * Builds a CSR and sends {@code POST /order/{id}/finalize}, with an EntityManager bound to the thread throughout,
     * as open-in-view binds one.
     */
    private void finalizeOrder(String orderId, String accountId) throws Exception {
        KeyPair csrKeyPair = keyPairGenerator.generateKeyPair();
        X509Certificate testCert = AcmeTestUtil.createTestCertificate(csrKeyPair, DOMAIN_NAME);
        String certData = Base64.getEncoder().encodeToString(testCert.getEncoded());
        // Mock the actual certificate issuance.
        wireMockServer
                .stubFor(post(urlMatching("/v2/authorityProvider/authorities/[^/]+/certificates/issue"))
                        .willReturn(okJson("{ \"certificateData\": \"" + certData + "\" }")));

        PKCS10CertificationRequest csr = AcmeTestUtil.createCsr(csrKeyPair, DOMAIN_NAME);
        String base64Csr = Base64.getUrlEncoder().withoutPadding().encodeToString(csr.getEncoded());

        Map<String, Object> payload = new HashMap<>();
        payload.put("csr", base64Csr);

        String jws = createJws(payload, "/acme/" + ACME_PROFILE_NAME + "/order/" + orderId + "/finalize", accountId);
        EntityManager requestEntityManager = entityManagerFactory.createEntityManager();
        TransactionSynchronizationManager
                .bindResource(entityManagerFactory, new EntityManagerHolder(requestEntityManager));
        ResponseEntity<com.otilm.api.model.core.acme.Order> response;
        try {
            response = acmeService
                    .finalizeOrder(ACME_PROFILE_NAME, orderId, jws,
                            new URI("/acme/" + ACME_PROFILE_NAME + "/order/" + orderId + "/finalize"), false);
        } finally {
            TransactionSynchronizationManager.unbindResource(entityManagerFactory);
            requestEntityManager.close();
        }
        Assertions.assertEquals(200, response.getStatusCode().value());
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

    /**
     * Polls via {@link AcmeExternalService#getOrder} (which recomputes order status from the certificate state on each
     * call) until the expected status is reached or a terminal failure state is detected, failing the test if the
     * timeout (10 s) is exceeded.
     */
    private void awaitOrderStatus(String orderId, String accountId, OrderStatus expected) throws Exception {
        URI orderUri = new URI("/acme/" + ACME_PROFILE_NAME + "/order/" + orderId);
        Awaitility
                .await("Order " + orderId + " reaches " + expected)
                .atMost(10, TimeUnit.SECONDS)
                .pollInterval(200, TimeUnit.MILLISECONDS)
                .pollInSameThread()
                .failFast("Order reached INVALID status", () -> {
                    ResponseEntity<com.otilm.api.model.core.acme.Order> r = acmeService
                            .getOrder(ACME_PROFILE_NAME, orderId, createJws(null, orderUri.getPath(), accountId),
                                    orderUri, false);
                    return r.getBody() != null && r.getBody().getStatus() == OrderStatus.INVALID;
                })
                .until(() -> {
                    ResponseEntity<com.otilm.api.model.core.acme.Order> r = acmeService
                            .getOrder(ACME_PROFILE_NAME, orderId, createJws(null, orderUri.getPath(), accountId),
                                    orderUri, false);
                    return r.getBody() != null && r.getBody().getStatus() == expected;
                });
    }

    // ── JWS helper ────────────────────────────────────────────────────────────

    /**
     * Delegates to {@link AcmeTestUtil#createJwsRequest} with the shared key pair and nonce repository.
     */
    private String createJws(Object payload, String url, String accountId) throws Exception {
        return AcmeTestUtil
                .createJwsRequest(objectMapper, acmeKeyPair, acmeNonceRepository, payload, url, accountId,
                        ACME_PROFILE_NAME);
    }
}
