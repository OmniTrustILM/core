package com.otilm.core.messaging.jms.configuration;

import com.azure.core.credential.AccessToken;
import com.azure.core.credential.TokenCredential;
import com.azure.core.credential.TokenRequestContext;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.retry.backoff.Sleeper;
import reactor.core.publisher.Mono;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class AadTokenProviderTest {

    private static final int REFRESH_BUFFER_SECONDS = 60;
    private static final int GETTING_TIMEOUT_SECONDS = 5;
    private static final Duration EARLY_REFRESH_TIMEOUT = Duration.ofMillis(200);
    private static final Sleeper NO_WAIT = backOffPeriod -> {
    };

    @Mock
    private TokenCredential credential;

    private final MutableClock clock = new MutableClock(Instant.parse("2026-12-01T10:00:00Z"));

    private AadTokenProvider provider;

    @BeforeEach
    void createProvider() {
        provider = new AadTokenProvider(() -> credential, REFRESH_BUFFER_SECONDS, GETTING_TIMEOUT_SECONDS,
                EARLY_REFRESH_TIMEOUT, Clock.systemUTC(), NO_WAIT);
    }

    @Test
    void returnsNewToken_whenTheCachedOneIsPastHalfItsLifetime() {
        // given
        var entra = new FakeEntra(clock);
        entra.willIssue(new AccessToken("first", clock.offsetNow().plusMinutes(60)));
        var tokenProvider = createProviderFor(entra);
        tokenProvider.getToken();
        clock.advanceMinutes(31);
        entra.willIssue(new AccessToken("second", clock.offsetNow().plusMinutes(60)));

        // when
        String token = tokenProvider.getToken();

        // then
        assertThat(token).isEqualTo("second");
    }

    @Test
    void reusesCachedToken_whenItIsInTheFirstHalfOfItsLifetime() {
        // given
        var entra = new FakeEntra(clock);
        entra.willIssue(new AccessToken("first", clock.offsetNow().plusMinutes(60)));
        var tokenProvider = createProviderFor(entra);
        tokenProvider.getToken();
        clock.advanceMinutes(29);

        // when
        String token = tokenProvider.getToken();

        // then
        assertThat(token).isEqualTo("first");
        assertThat(entra.requests()).isEqualTo(1);
    }

    @Test
    void keepsCachedToken_whenEarlyRefreshFails() {
        // given
        var entra = new FakeEntra(clock);
        entra.willIssue(new AccessToken("first", clock.offsetNow().plusMinutes(60)));
        var tokenProvider = createProviderFor(entra);
        tokenProvider.getToken();
        clock.advanceMinutes(31);
        entra.willFail(new IllegalStateException("Entra unreachable"));

        // when
        String token = tokenProvider.getToken();

        // then
        assertThat(token).isEqualTo("first");
    }

    @Test
    @Timeout(2)
    void keepsCachedToken_whenEarlyRefreshHangs() {
        // given
        var entra = new FakeEntra(clock);
        entra.willIssue(new AccessToken("first", clock.offsetNow().plusMinutes(60)));
        var tokenProvider = createProviderFor(entra);
        tokenProvider.getToken();
        clock.advanceMinutes(31);
        entra.willHang();

        // when
        String token = tokenProvider.getToken();

        // then
        assertThat(token).isEqualTo("first");
    }

    @Test
    void skipsEarlyRefresh_whenTheLastOneFailedLessThanAMinuteAgo() {
        // given
        var entra = new FakeEntra(clock);
        entra.willIssue(new AccessToken("first", clock.offsetNow().plusMinutes(60)));
        var tokenProvider = createProviderFor(entra);
        tokenProvider.getToken();
        clock.advanceMinutes(31);
        entra.willFail(new IllegalStateException("Entra unreachable"));
        tokenProvider.getToken();

        // when
        String token = tokenProvider.getToken();

        // then
        assertThat(token).isEqualTo("first");
        assertThat(entra.requests()).isEqualTo(2);
    }

    @Test
    void retriesEarlyRefresh_whenAMinuteHasPassedSinceItFailed() {
        // given
        var entra = new FakeEntra(clock);
        entra.willIssue(new AccessToken("first", clock.offsetNow().plusMinutes(60)));
        var tokenProvider = createProviderFor(entra);
        tokenProvider.getToken();
        clock.advanceMinutes(31);
        entra.willFail(new IllegalStateException("Entra unreachable"));
        tokenProvider.getToken();
        clock.advanceMinutes(1);
        entra.willIssue(new AccessToken("second", clock.offsetNow().plusMinutes(60)));

        // when
        String token = tokenProvider.getToken();

        // then
        assertThat(token).isEqualTo("second");
    }

    @Test
    void skipsEarlyRefresh_whenASlowRefreshFailedLessThanAMinuteAgo() {
        // given
        var entra = new FakeEntra(clock);
        entra.willIssue(new AccessToken("first", clock.offsetNow().plusMinutes(60)));
        var tokenProvider = createProviderFor(entra);
        tokenProvider.getToken();
        clock.advanceMinutes(31);
        var slowFailure = Duration.ofSeconds(5);
        entra.willFailAfter(slowFailure, new IllegalStateException("Entra unreachable"));
        tokenProvider.getToken();
        clock.advance(Duration.ofMinutes(1).minus(slowFailure));

        // when
        String token = tokenProvider.getToken();

        // then
        assertThat(token).isEqualTo("first");
        assertThat(entra.requests()).isEqualTo(2);
    }

    @ParameterizedTest(name = "fetch timeout {0} s")
    @CsvSource({"30, 5", "5, 5", "2, 2"})
    void limitsEarlyRefreshToFiveSeconds_whenTheFetchTimeoutIsLonger(int tokenGettingTimeoutSeconds,
            int expectedSeconds) {
        // given — a configured token fetch timeout

        // when
        Duration earlyRefreshTimeout = AadTokenProvider.earlyRefreshTimeout(tokenGettingTimeoutSeconds);

        // then
        assertThat(earlyRefreshTimeout).isEqualTo(Duration.ofSeconds(expectedSeconds));
    }

    @Test
    void stopsWithTheInterruptAsCause_whenInterruptedDuringBackOff() {
        // given
        var entra = new FakeEntra(clock);
        var entraFailure = new IllegalStateException("Entra unreachable");
        entra.willFail(entraFailure);
        Sleeper interruptedSleep = backOffPeriod -> {
            throw new InterruptedException("shutting down");
        };
        var tokenProvider = new AadTokenProvider(entra::newCredential, REFRESH_BUFFER_SECONDS, GETTING_TIMEOUT_SECONDS,
                EARLY_REFRESH_TIMEOUT, clock, interruptedSleep);

        // when
        ThrowingCallable getToken = tokenProvider::getToken;

        // then
        assertThatThrownBy(getToken)
                .hasCauseInstanceOf(InterruptedException.class)
                .satisfies(stopped -> assertThat(stopped.getSuppressed()).containsExactly(entraFailure));
        assertThat(entra.requests()).isEqualTo(1);
        assertThat(Thread.interrupted()).isTrue();
    }

    @Test
    void retriesWithBackOff_whenNoTokenIsCachedAndEntraFailsTransiently() {
        // given
        var entra = new FakeEntra(clock);
        entra.willFail(new IllegalStateException("Entra unreachable"));
        entra.willFail(new IllegalStateException("Entra unreachable"));
        entra.willIssue(new AccessToken("first", clock.offsetNow().plusMinutes(60)));
        List<Long> backOffs = new ArrayList<>();
        var tokenProvider = new AadTokenProvider(entra::newCredential, REFRESH_BUFFER_SECONDS, GETTING_TIMEOUT_SECONDS,
                EARLY_REFRESH_TIMEOUT, clock, backOffs::add);

        // when
        String token = tokenProvider.getToken();

        // then
        assertThat(token).isEqualTo("first");
        assertThat(backOffs).containsExactly(1000L, 2000L);
    }

    @Test
    void throwsAfterThreeAttempts_whenEntraKeepsFailing() {
        // given
        var entra = new FakeEntra(clock);
        int moreFailuresThanAttempts = 4;
        for (int i = 0; i < moreFailuresThanAttempts; i++) {
            entra.willFail(new IllegalStateException("Entra unreachable"));
        }
        var tokenProvider = createProviderFor(entra);

        // when
        ThrowingCallable getToken = tokenProvider::getToken;

        // then
        assertThatThrownBy(getToken).hasMessageContaining("Failed to acquire AAD token");
        assertThat(entra.requests()).isEqualTo(3);
    }

    @Test
    void stopsRetrying_whenTheNextAttemptWouldStartPastTheRetryBudget() {
        // given
        var entra = new FakeEntra(clock);
        var failureAfterAzureIdentityRetries = Duration.ofSeconds(6);
        for (int i = 0; i < 3; i++) {
            entra.willFailAfter(failureAfterAzureIdentityRetries, new IllegalStateException("Entra unreachable"));
        }
        var tokenProvider = new AadTokenProvider(entra::newCredential, REFRESH_BUFFER_SECONDS, GETTING_TIMEOUT_SECONDS,
                EARLY_REFRESH_TIMEOUT, clock, clock::advanceMillis);

        // when
        ThrowingCallable getToken = tokenProvider::getToken;

        // then
        assertThatThrownBy(getToken).hasMessageContaining("Failed to acquire AAD token");
        assertThat(entra.requests()).isEqualTo(2);
    }

    @Test
    void getToken_firstCall_invokesCredentialAndCachesResult() {
        AccessToken token = new AccessToken("token-1", OffsetDateTime.now().plusHours(1));
        when(credential.getToken(any(TokenRequestContext.class))).thenReturn(Mono.just(token));

        String result = provider.getToken();

        assertThat(result).isEqualTo("token-1");
        verify(credential, times(1)).getToken(any(TokenRequestContext.class));
    }

    @Test
    void getToken_secondCallWithinValidity_reusesCachedTokenWithoutInvokingCredentialAgain() {
        AccessToken token = new AccessToken("token-1", OffsetDateTime.now().plusHours(1));
        when(credential.getToken(any(TokenRequestContext.class))).thenReturn(Mono.just(token));

        provider.getToken();
        String second = provider.getToken();

        assertThat(second).isEqualTo("token-1");
        verify(credential, times(1)).getToken(any(TokenRequestContext.class));
    }

    @Test
    void returnsNewToken_whenTheCachedOneExpiresInsideTheRefreshBuffer() {
        // given
        AccessToken nearExpiry = new AccessToken("old-token",
                OffsetDateTime.now().plusSeconds(REFRESH_BUFFER_SECONDS - 1));
        AccessToken fresh = new AccessToken("new-token", OffsetDateTime.now().plusHours(1));
        when(credential.getToken(any(TokenRequestContext.class)))
                .thenReturn(Mono.just(nearExpiry))
                .thenReturn(Mono.just(fresh));
        String first = provider.getToken();

        // when
        String second = provider.getToken();

        // then
        assertThat(first).isEqualTo("old-token");
        assertThat(second).isEqualTo("new-token");
        verify(credential, times(2)).getToken(any(TokenRequestContext.class));
    }

    @Test
    void apply_returnsSameTokenAsGetToken() {
        AccessToken token = new AccessToken("apply-token", OffsetDateTime.now().plusHours(1));
        when(credential.getToken(any(TokenRequestContext.class))).thenReturn(Mono.just(token));

        Object applied = provider.apply(null, null);

        assertThat(applied).isEqualTo("apply-token");
    }

    @Test
    void getToken_whenCredentialReturnsEmptyMono_throwsRuntimeException() {
        when(credential.getToken(any(TokenRequestContext.class))).thenReturn(Mono.empty());

        assertThatThrownBy(() -> provider.getToken())
                .isInstanceOf(RuntimeException.class)
                .hasMessageContaining("Failed to acquire AAD token");
    }

    @Test
    void getToken_whenCredentialErrors_wrapsInRuntimeExceptionPreservingCause() {
        IllegalStateException underlying = new IllegalStateException("network down");
        when(credential.getToken(any(TokenRequestContext.class))).thenReturn(Mono.error(underlying));

        assertThatThrownBy(() -> provider.getToken())
                .isInstanceOf(RuntimeException.class)
                .hasMessageContaining("Failed to acquire AAD token")
                .hasRootCauseMessage("network down");
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private AadTokenProvider createProviderFor(FakeEntra entra) {
        return new AadTokenProvider(entra::newCredential, REFRESH_BUFFER_SECONDS, GETTING_TIMEOUT_SECONDS,
                EARLY_REFRESH_TIMEOUT, clock, NO_WAIT);
    }

    /**
     * Answers token requests in order. Each credential it hands out keeps its own cache and returns the cached token
     * until 5 minutes before it expires, as azure-identity's credentials do.
     */
    private static final class FakeEntra {

        private final MutableClock clock;
        private final Deque<Mono<AccessToken>> answers = new ArrayDeque<>();
        private int requests;

        private FakeEntra(MutableClock clock) {
            this.clock = clock;
        }

        void willIssue(AccessToken token) {
            answers.add(Mono.just(token));
        }

        void willFail(RuntimeException failure) {
            answers.add(Mono.error(failure));
        }

        void willFailAfter(Duration took, RuntimeException failure) {
            answers.add(Mono.defer(() -> {
                clock.advance(took);
                return Mono.error(failure);
            }));
        }

        void willHang() {
            answers.add(Mono.never());
        }

        int requests() {
            return requests;
        }

        TokenCredential newCredential() {
            AtomicReference<AccessToken> cache = new AtomicReference<>();
            return context -> Mono.defer(() -> {
                AccessToken cached = cache.get();
                if (cached != null && clock.offsetNow().isBefore(cached.getExpiresAt().minusMinutes(5))) {
                    return Mono.just(cached);
                }
                requests++;
                return answers.remove().doOnNext(cache::set);
            });
        }
    }

    private static final class MutableClock extends Clock {

        private Instant now;

        private MutableClock(Instant now) {
            this.now = now;
        }

        void advance(Duration duration) {
            now = now.plus(duration);
        }

        void advanceMinutes(long minutes) {
            advance(Duration.ofMinutes(minutes));
        }

        void advanceMillis(long millis) {
            advance(Duration.ofMillis(millis));
        }

        OffsetDateTime offsetNow() {
            return OffsetDateTime.ofInstant(now, ZoneOffset.UTC);
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return now;
        }
    }
}
