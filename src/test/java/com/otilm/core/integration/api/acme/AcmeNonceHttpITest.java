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
import com.otilm.api.model.core.acme.Problem;
import com.otilm.core.dao.entity.RaProfile;
import com.otilm.core.dao.entity.acme.AcmeNonce;
import com.otilm.core.dao.entity.acme.AcmeProfile;
import com.otilm.core.dao.repository.AcmeProfileRepository;
import com.otilm.core.dao.repository.RaProfileRepository;
import com.otilm.core.dao.repository.acme.AcmeNonceRepository;
import com.otilm.core.security.authn.client.AuthenticationCache;
import com.otilm.core.service.acme.AcmeConstants;
import com.otilm.core.service.acme.AcmeTestUtil;
import com.otilm.core.util.AuthHelper;
import com.otilm.core.util.AuthServiceWireMockStubs;
import com.otilm.core.util.BaseSpringBootTest;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Date;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.web.servlet.MockMvc;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

/**
 * How the nonce of a signed ACME request (RFC 8555, section 6.5) is used up over HTTP: through the real filter chain,
 * before the endpoint runs and whatever the endpoint then does.
 */
@AutoConfigureMockMvc
class AcmeNonceHttpITest extends BaseSpringBootTest {

    private static final String CONTEXT_PATH = "/api";
    private static final String ORDER_PATH = "/v1/protocols/acme/nonceProfile/order/nonceOrder";
    private static final String PROBLEM_JSON = "application/problem+json";

    private static RSAKey accountKey;

    @Autowired
    private MockMvc mockMvc;
    @Autowired
    private AcmeNonceRepository acmeNonceRepository;
    @Autowired
    private AcmeProfileRepository acmeProfileRepository;
    @Autowired
    private RaProfileRepository raProfileRepository;
    @Autowired
    private AuthenticationCache authenticationCache;

    private WireMockServer authService;

    @BeforeAll
    static void generateAccountKey() throws JOSEException {
        accountKey = new RSAKeyGenerator(2048).generate();
    }

    @BeforeEach
    void startAuthService() {
        authenticationCache.evictAll();
        authService = AuthServiceWireMockStubs.startImpersonating(UUID.randomUUID(), AuthHelper.ACME_USERNAME);
    }

    @AfterEach
    void stopAuthService() {
        authService.stop();
    }

    @Test
    void passesTheRequestToTheEndpoint_whenTheNonceIsFresh() throws Exception {
        // given
        String freshNonce = AcmeTestUtil.saveFreshNonce(acmeNonceRepository);

        // when
        MockHttpServletResponse response = postSigned(ORDER_PATH, freshNonce);

        // then
        assertThat(problemType(response)).isNotEqualTo(Problem.BAD_NONCE.getType());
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
    void answersMalformed_whenTheBodyIsNotAJws() throws Exception {
        // given
        var notAJws = "{}";

        // when
        MockHttpServletResponse response = send(ORDER_PATH, notAJws);

        // then
        assertThat(response.getStatus()).isEqualTo(400);
        assertThat(problemType(response)).isEqualTo(Problem.MALFORMED.getType());
    }

    @Test
    void acceptsANonceOnce_whenTwoRequestsUseItAtTheSameTime() throws Exception {
        // given
        String sharedNonce = AcmeTestUtil.saveFreshNonce(acmeNonceRepository);
        CountDownLatch start = new CountDownLatch(1);
        Callable<String> request = () -> {
            start.await(10, TimeUnit.SECONDS);
            return problemType(postSigned(ORDER_PATH, sharedNonce));
        };
        ExecutorService executor = Executors.newFixedThreadPool(2);

        // when
        List<String> problemTypes;
        try {
            Future<String> first = executor.submit(request);
            Future<String> second = executor.submit(request);
            start.countDown();
            problemTypes = List.of(first.get(30, TimeUnit.SECONDS), second.get(30, TimeUnit.SECONDS));
        } finally {
            executor.shutdownNow();
        }

        // then
        assertThat(problemTypes).filteredOn(Problem.BAD_NONCE.getType()::equals).hasSize(1);
    }

    @Test
    void keepsTheNonceUsed_whenTheEndpointFailsAfterTakingIt() throws Exception {
        // given
        String failingPath = "/v1/protocols/acme/raProfile/%s/order/nonceOrder"
                .formatted(saveRaProfileThatFailsTheEndpoint());
        String nonce = AcmeTestUtil.saveFreshNonce(acmeNonceRepository);
        MockHttpServletResponse failed = postSigned(failingPath, nonce);
        assertThat(problemType(failed)).isEqualTo(Problem.SERVER_INTERNAL.getType());

        // when
        MockHttpServletResponse replay = postSigned(failingPath, nonce);

        // then
        assertRefusedAsBadNonce(replay);
    }

    @Test
    void acceptsTheFreshNonce_whenItCameWithABadNonceRefusal() throws Exception {
        // given
        MockHttpServletResponse refused = postSigned(ORDER_PATH, "never-issued");
        String freshNonce = refused.getHeader(AcmeConstants.NONCE_HEADER_NAME);

        // when
        MockHttpServletResponse retried = postSigned(ORDER_PATH, freshNonce);

        // then
        assertThat(problemType(retried)).isNotEqualTo(Problem.BAD_NONCE.getType());
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private MockHttpServletResponse postSigned(String path, String nonce) throws Exception {
        return send(path, signedPostAsGet(path, nonce));
    }

    private MockHttpServletResponse send(String path, String body) throws Exception {
        return mockMvc
                .perform(post(CONTEXT_PATH + path)
                        .contextPath(CONTEXT_PATH)
                        .contentType("application/jose+json")
                        .content(body))
                .andReturn()
                .getResponse();
    }

    /** A POST-as-GET request signed with a key given inline, for the URL the service sees for the path. */
    private static String signedPostAsGet(String path, String nonce) throws JOSEException {
        JWSHeader.Builder header = new JWSHeader.Builder(JWSAlgorithm.RS256)
                .jwk(accountKey.toPublicJWK())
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
        acmeProfile.setName("nonceAcmeProfile");
        acmeProfile.setEnabled(true);
        acmeProfileRepository.save(acmeProfile);
        RaProfile raProfile = new RaProfile();
        raProfile.setName("nonceRaProfile");
        raProfile.setAcmeProfile(acmeProfile);
        raProfileRepository.save(raProfile);
        return raProfile.getName();
    }

    private void assertRefusedAsBadNonce(MockHttpServletResponse response) throws Exception {
        assertThat(response.getStatus()).isEqualTo(400);
        assertThat(response.getContentType()).isEqualTo(PROBLEM_JSON);
        assertThat(problemType(response)).isEqualTo(Problem.BAD_NONCE.getType());
        String freshNonce = response.getHeader(AcmeConstants.NONCE_HEADER_NAME);
        assertThat(freshNonce).isNotBlank();
        assertThat(acmeNonceRepository.findByNonce(freshNonce)).isPresent();
    }

    private static String problemType(MockHttpServletResponse response) throws Exception {
        if (!PROBLEM_JSON.equals(response.getContentType())) {
            return null;
        }
        return JsonPath.read(response.getContentAsString(), "$.type");
    }
}
