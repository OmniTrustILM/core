package com.otilm.core.integration.api.acme;

import com.github.tomakehurst.wiremock.WireMockServer;
import com.jayway.jsonpath.JsonPath;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSObjectJSON;
import com.nimbusds.jose.Payload;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.otilm.api.model.core.acme.AccountStatus;
import com.otilm.api.model.core.acme.OrderStatus;
import com.otilm.api.model.core.acme.Problem;
import com.otilm.core.dao.entity.RaProfile;
import com.otilm.core.dao.entity.acme.AcmeAccount;
import com.otilm.core.dao.entity.acme.AcmeNonce;
import com.otilm.core.dao.entity.acme.AcmeOrder;
import com.otilm.core.dao.entity.acme.AcmeProfile;
import com.otilm.core.dao.repository.AcmeProfileRepository;
import com.otilm.core.dao.repository.RaProfileRepository;
import com.otilm.core.dao.repository.acme.AcmeAccountRepository;
import com.otilm.core.dao.repository.acme.AcmeNonceRepository;
import com.otilm.core.dao.repository.acme.AcmeOrderRepository;
import com.otilm.core.security.authn.client.AuthenticationCache;
import com.otilm.core.service.acme.AcmeConstants;
import com.otilm.core.service.acme.AcmeTestUtil;
import com.otilm.core.service.writer.AcmeNonceWriter;
import com.otilm.core.util.AuthHelper;
import com.otilm.core.util.AuthServiceWireMockStubs;
import com.otilm.core.util.BaseSpringBootTest;
import com.otilm.core.util.LockContention;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

/**
 * How the nonce of a signed ACME request (RFC 8555, section 6.5) is used up over HTTP: through the real filter chain,
 * before the endpoint runs and whatever the endpoint then does.
 */
@AutoConfigureMockMvc
class AcmeNonceHttpITest extends BaseSpringBootTest {

    private static final String CONTEXT_PATH = "/api";
    private static final String PROFILE_NAME = "nonceProfile";
    private static final String ACCOUNT_ID = "nonceAccount";
    private static final String ORDER_ID = "nonceOrder";
    private static final String ORDER_PATH = "/v1/protocols/acme/" + PROFILE_NAME + "/order/" + ORDER_ID;
    private static final String PROBLEM_JSON = "application/problem+json";

    private static RSAKey accountKey;

    @Autowired
    private MockMvc mockMvc;
    @Autowired
    private AcmeNonceRepository acmeNonceRepository;
    @Autowired
    private AcmeNonceWriter acmeNonceWriter;
    @Autowired
    private AcmeProfileRepository acmeProfileRepository;
    @Autowired
    private RaProfileRepository raProfileRepository;
    @Autowired
    private AcmeAccountRepository acmeAccountRepository;
    @Autowired
    private AcmeOrderRepository acmeOrderRepository;
    @Autowired
    private AuthenticationCache authenticationCache;
    @Autowired
    private LockContention lockContention;

    private WireMockServer authService;

    @BeforeAll
    static void generateAccountKey() throws JOSEException {
        accountKey = new RSAKeyGenerator(2048).generate();
    }

    @BeforeEach
    void startAuthServiceAndSeedAccountWithPendingOrder() throws JOSEException {
        startAuthService();
        seedAccountWithPendingOrder();
    }

    @AfterEach
    void stopAuthService() {
        authService.stop();
    }

    @Test
    void returnsTheOrder_whenTheNonceIsFresh() throws Exception {
        // given
        String freshNonce = AcmeTestUtil.saveFreshNonce(acmeNonceRepository);

        // when
        MockHttpServletResponse response = postSigned(ORDER_PATH, freshNonce);

        // then
        assertThat(response.getStatus()).isEqualTo(200);
        assertThat(jsonField(response, "$.status")).isEqualTo(OrderStatus.PENDING.getCode());
        assertThat(acmeNonceRepository.findByNonce(freshNonce)).isEmpty();
    }

    @Test
    void refusesWithBadNonceAndAFreshNonce_whenANonceIsReplayed() throws Exception {
        // given
        String usedNonce = AcmeTestUtil.saveFreshNonce(acmeNonceRepository);
        postSigned(ORDER_PATH, usedNonce);

        // when
        MockHttpServletResponse replay = postSigned(ORDER_PATH, usedNonce);

        // then
        assertRefusedAsBadNonce(replay);
    }

    @Test
    void refusesWithBadNonce_whenTheNonceHasExpired() throws Exception {
        // given
        String expiredNonce = saveNonceExpiredAMinuteAgo();

        // when
        MockHttpServletResponse response = postSigned(ORDER_PATH, expiredNonce);

        // then
        assertRefusedAsBadNonce(response);
    }

    @Test
    void refusesWithBadNonce_whenTheRequestHasNoNonce() throws Exception {
        // given — a signed request whose protected header carries no nonce

        // when
        MockHttpServletResponse response = postSigned(ORDER_PATH, null);

        // then
        assertRefusedAsBadNonce(response);
    }

    @Test
    void refusesAsMalformed_whenTheNonceIsNotAString() throws Exception {
        // given
        var booleanNonce = Boolean.TRUE;

        // when
        MockHttpServletResponse response = postSigned(ORDER_PATH, booleanNonce);

        // then
        assertRefusedAsMalformed(response);
    }

    @Test
    void refusesAsMalformed_whenTheNonceIsNotBase64Url() throws Exception {
        // given
        var nonceWithNul = "abc\u0000def";

        // when
        MockHttpServletResponse response = postSigned(ORDER_PATH, nonceWithNul);

        // then
        assertRefusedAsMalformed(response);
    }

    @Test
    void answersMalformed_whenTheBodyIsNotAJws() throws Exception {
        // given
        var notAJws = "{}";

        // when
        MockHttpServletResponse response = send(ORDER_PATH, notAJws);

        // then
        assertRefusedAsMalformed(response);
    }

    @Test
    void returnsTheOrderOnce_whenTwoRequestsUseOneNonceAtTheSameTime() throws Exception {
        // given
        String sharedNonce = AcmeTestUtil.saveFreshNonce(acmeNonceRepository);
        MockHttpServletRequestBuilder firstRequest = signedRequest(ORDER_PATH, sharedNonce);
        MockHttpServletRequestBuilder secondRequest = signedRequest(ORDER_PATH, sharedNonce);
        CountDownLatch release = new CountDownLatch(1);
        ExecutorService executor = Executors.newFixedThreadPool(2);

        // when
        List<MockHttpServletResponse> responses;
        try {
            Future<MockHttpServletResponse> first = executor.submit(dispatchOnRelease(firstRequest, release));
            Future<MockHttpServletResponse> second = executor.submit(dispatchOnRelease(secondRequest, release));
            release.countDown();
            responses = List.of(first.get(30, TimeUnit.SECONDS), second.get(30, TimeUnit.SECONDS));
        } finally {
            executor.shutdownNow();
        }

        // then
        assertThat(responses).extracting(MockHttpServletResponse::getStatus).containsExactlyInAnyOrder(200, 400);
        assertRefusedAsBadNonce(
                responses.stream().filter(response -> response.getStatus() == 400).findFirst().orElseThrow());
    }

    @Test
    void refusesWithBadNonce_whenTheNonceIsUsedUpWhileTheRequestWaitsForIt() throws Exception {
        // given
        String sharedNonce = AcmeTestUtil.saveFreshNonce(acmeNonceRepository);
        MockHttpServletRequestBuilder request = signedRequest(ORDER_PATH, sharedNonce);
        AtomicBoolean lockHolderConsumed = new AtomicBoolean();

        // when
        Future<MockHttpServletResponse> blocked = lockContention
                .callBlockedBy(() -> lockHolderConsumed.set(acmeNonceWriter.consume(sharedNonce)),
                        () -> mockMvc.perform(request).andReturn().getResponse());

        // then
        assertThat(lockHolderConsumed).isTrue();
        assertRefusedAsBadNonce(blocked.get(30, TimeUnit.SECONDS));
    }

    @Test
    void keepsTheNonceUsed_whenTheEndpointFailsAfterTakingIt() throws Exception {
        // given
        String failingPath = "/v1/protocols/acme/raProfile/%s/order/%s"
                .formatted(saveRaProfileThatFailsTheEndpoint(), ORDER_ID);
        String nonce = AcmeTestUtil.saveFreshNonce(acmeNonceRepository);
        MockHttpServletResponse failed = postSigned(failingPath, nonce);
        assertThat(jsonField(failed, "$.type")).isEqualTo(Problem.SERVER_INTERNAL.getType());

        // when
        MockHttpServletResponse replay = postSigned(failingPath, nonce);

        // then
        assertRefusedAsBadNonce(replay);
    }

    @Test
    void returnsTheOrder_whenRetriedWithTheNonceOfABadNonceRefusal() throws Exception {
        // given
        MockHttpServletResponse refused = postSigned(ORDER_PATH, "neverIssued");
        String replacementNonce = refused.getHeader(AcmeConstants.NONCE_HEADER_NAME);

        // when
        MockHttpServletResponse retried = postSigned(ORDER_PATH, replacementNonce);

        // then
        assertThat(retried.getStatus()).isEqualTo(200);
        assertThat(retried.getContentType()).isNotEqualTo(PROBLEM_JSON);
        assertThat(jsonField(retried, "$.status")).isEqualTo(OrderStatus.PENDING.getCode());
    }

    @Test
    void refusesWithBadNonce_whenAChallengeRequestIsReplayed() throws Exception {
        // given
        String challengePath = "/v1/protocols/acme/" + PROFILE_NAME + "/chall/unknownChallenge";
        String usedNonce = AcmeTestUtil.saveFreshNonce(acmeNonceRepository);
        MockHttpServletResponse first = postSigned(challengePath, usedNonce);
        assertThat(jsonField(first, "$.type")).isNotEqualTo(Problem.BAD_NONCE.getType());

        // when
        MockHttpServletResponse replay = postSigned(challengePath, usedNonce);

        // then
        assertRefusedAsBadNonce(replay);
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private void startAuthService() {
        authenticationCache.evictAll();
        authService = AuthServiceWireMockStubs.startImpersonating(UUID.randomUUID(), AuthHelper.ACME_USERNAME);
    }

    private void seedAccountWithPendingOrder() throws JOSEException {
        RaProfile raProfile = new RaProfile();
        raProfile.setName("nonceRaProfile");
        raProfile.setEnabled(true);
        raProfileRepository.save(raProfile);

        AcmeProfile acmeProfile = new AcmeProfile();
        acmeProfile.setName(PROFILE_NAME);
        acmeProfile.setEnabled(true);
        acmeProfile.setDisableNewOrders(false);
        acmeProfile.setRaProfile(raProfile);
        acmeProfileRepository.save(acmeProfile);
        raProfile.setAcmeProfile(acmeProfile);
        raProfileRepository.save(raProfile);

        AcmeAccount account = new AcmeAccount();
        account.setAccountId(ACCOUNT_ID);
        account.setStatus(AccountStatus.VALID);
        account.setEnabled(true);
        account.setTermsOfServiceAgreed(true);
        account.setAcmeProfile(acmeProfile);
        account.setRaProfile(raProfile);
        account.setPublicKey(Base64.getEncoder().encodeToString(accountKey.toPublicKey().getEncoded()));
        acmeAccountRepository.save(account);

        AcmeOrder order = new AcmeOrder();
        order.setOrderId(ORDER_ID);
        order.setStatus(OrderStatus.PENDING);
        order.setAcmeAccount(account);
        acmeOrderRepository.save(order);
    }

    private MockHttpServletResponse postSigned(String path, Object nonce) throws Exception {
        return mockMvc.perform(signedRequest(path, nonce)).andReturn().getResponse();
    }

    private MockHttpServletResponse send(String path, String body) throws Exception {
        return mockMvc.perform(request(path, body)).andReturn().getResponse();
    }

    private Callable<MockHttpServletResponse> dispatchOnRelease(MockHttpServletRequestBuilder request,
            CountDownLatch release) {
        return () -> {
            release.await(10, TimeUnit.SECONDS);
            return mockMvc.perform(request).andReturn().getResponse();
        };
    }

    private static MockHttpServletRequestBuilder signedRequest(String path, Object nonce) throws JOSEException {
        return request(path, signedPostAsGet(path, nonce));
    }

    private static MockHttpServletRequestBuilder request(String path, String body) {
        return post(CONTEXT_PATH + path).contextPath(CONTEXT_PATH).contentType("application/jose+json").content(body);
    }

    /** A POST-as-GET request signed with the account's key, for the URL the service sees for the path. */
    private static String signedPostAsGet(String path, Object nonce) throws JOSEException {
        JWSHeader.Builder header = new JWSHeader.Builder(JWSAlgorithm.RS256)
                .keyID("http://localhost" + CONTEXT_PATH + "/v1/protocols/acme/" + PROFILE_NAME + "/acct/" + ACCOUNT_ID)
                .customParam("url", "http://localhost" + CONTEXT_PATH + path);
        if (nonce != null) {
            header.customParam("nonce", nonce);
        }
        JWSObjectJSON jws = new JWSObjectJSON(new Payload(""));
        jws.sign(header.build(), new RSASSASigner(accountKey));
        return jws.serializeFlattened();
    }

    private String saveNonceExpiredAMinuteAgo() {
        AcmeNonce expired = new AcmeNonce();
        expired.setNonce("expired-nonce-" + UUID.randomUUID());
        expired.setCreated(Date.from(Instant.now().minus(61, ChronoUnit.MINUTES)));
        expired.setExpires(Date.from(Instant.now().minus(1, ChronoUnit.MINUTES)));
        acmeNonceRepository.save(expired);
        return expired.getNonce();
    }

    /**
     * An RA profile whose enabled flag was never set: the endpoint fails with a runtime error when it checks the RA
     * profile, after the nonce was taken and inside the endpoint's transaction.
     *
     * @return the name of the RA profile
     */
    private String saveRaProfileThatFailsTheEndpoint() {
        AcmeProfile acmeProfile = new AcmeProfile();
        acmeProfile.setName("failingAcmeProfile");
        acmeProfile.setEnabled(true);
        acmeProfileRepository.save(acmeProfile);
        RaProfile raProfile = new RaProfile();
        raProfile.setName("failingRaProfile");
        raProfile.setAcmeProfile(acmeProfile);
        raProfileRepository.save(raProfile);
        return raProfile.getName();
    }

    private void assertRefusedAsBadNonce(MockHttpServletResponse response) throws Exception {
        assertThat(response.getStatus()).isEqualTo(400);
        assertThat(response.getContentType()).isEqualTo(PROBLEM_JSON);
        assertThat(jsonField(response, "$.type")).isEqualTo(Problem.BAD_NONCE.getType());
        String freshNonce = response.getHeader(AcmeConstants.NONCE_HEADER_NAME);
        assertThat(freshNonce).isNotBlank();
        assertThat(acmeNonceRepository.findByNonce(freshNonce)).isPresent();
    }

    private static void assertRefusedAsMalformed(MockHttpServletResponse response) throws Exception {
        assertThat(response.getStatus()).isEqualTo(400);
        assertThat(response.getContentType()).isEqualTo(PROBLEM_JSON);
        assertThat(jsonField(response, "$.type")).isEqualTo(Problem.MALFORMED.getType());
    }

    private static String jsonField(MockHttpServletResponse response, String path) throws Exception {
        return JsonPath.read(response.getContentAsString(), path);
    }
}
