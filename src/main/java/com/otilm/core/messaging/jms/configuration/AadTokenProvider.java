package com.otilm.core.messaging.jms.configuration;

import com.azure.core.credential.AccessToken;
import com.azure.core.credential.TokenCredential;
import com.azure.core.credential.TokenRequestContext;
import jakarta.jms.Connection;
import java.net.URI;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.function.BiFunction;
import java.util.function.Supplier;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.retry.backoff.Sleeper;
import org.springframework.retry.backoff.ThreadWaitSleeper;

/**
 * Supplies the Entra ID access token that Qpid JMS sends as the SASL password through its {@code PASSWORD_OVERRIDE}
 * extension, on every connection attempt including failover reconnects.
 * <p>
 * Service Bus closes a connection when the token it was opened with expires, so a new connection requests another token
 * once the cached one is past half of its lifetime. Each refresh asks a new credential, because a credential returns
 * its own cached token until shortly before expiry; a managed identity credential can still answer with the current
 * token, because MSAL shares its managed identity cache across credentials. A token that expires within
 * {@code tokenRefreshBufferSeconds} is requested again before a new connection gets it.
 * <p>
 * Qpid failover treats an exception from this provider as a SASL failure and stops reconnecting, so a required fetch is
 * retried and a failed early refresh keeps the current token. An early refresh holds up a connection attempt, so it
 * gets a short timeout and, once it fails, waits a minute before the next try.
 */
public class AadTokenProvider implements BiFunction<Connection, URI, Object> {

    private static final Logger logger = LoggerFactory.getLogger(AadTokenProvider.class);

    private static final String SERVICEBUS_SCOPE = "https://servicebus.azure.net/.default";
    private static final int MAX_ATTEMPTS = 3;
    private static final long INITIAL_BACK_OFF_MILLIS = 1000;
    /**
     * azure-identity already retries a failing request for about six seconds. The budget bounds when another attempt
     * starts, not how long it waits: a fetch that outlasts Qpid's 15-second connect timeout fails that connect attempt,
     * which failover retries, and a fetch that succeeded late has cached its token for the retry.
     */
    private static final Duration RETRY_BUDGET = Duration.ofSeconds(10);
    private static final int EARLY_REFRESH_TIMEOUT_SECONDS = 5;
    private static final Duration EARLY_REFRESH_RETRY_DELAY = Duration.ofMinutes(1);

    private final Supplier<TokenCredential> credentialFactory;
    private final int tokenRefreshBufferSeconds;
    private final int tokenGettingTimeout;
    private final Duration earlyRefreshTimeout;
    private final Clock clock;
    private final Sleeper sleeper;
    private String cachedToken;
    private OffsetDateTime tokenExpiry;
    private OffsetDateTime refreshAfter;

    public AadTokenProvider(Supplier<TokenCredential> credentialFactory, int tokenRefreshBufferSeconds,
            int tokenGettingTimeoutSeconds) {
        this(credentialFactory, tokenRefreshBufferSeconds, tokenGettingTimeoutSeconds,
                earlyRefreshTimeout(tokenGettingTimeoutSeconds), Clock.systemUTC(), new ThreadWaitSleeper());
    }

    AadTokenProvider(Supplier<TokenCredential> credentialFactory, int tokenRefreshBufferSeconds,
            int tokenGettingTimeoutSeconds, Duration earlyRefreshTimeout, Clock clock, Sleeper sleeper) {
        this.credentialFactory = credentialFactory;
        this.tokenRefreshBufferSeconds = tokenRefreshBufferSeconds;
        this.tokenGettingTimeout = tokenGettingTimeoutSeconds;
        this.earlyRefreshTimeout = earlyRefreshTimeout;
        this.clock = clock;
        this.sleeper = sleeper;
    }

    static Duration earlyRefreshTimeout(int tokenGettingTimeoutSeconds) {
        return Duration.ofSeconds(Math.min(tokenGettingTimeoutSeconds, EARLY_REFRESH_TIMEOUT_SECONDS));
    }

    @Override
    public Object apply(Connection connection, URI uri) {
        return getToken();
    }

    /**
     * @return a token valid for longer than the refresh buffer
     * @throws RuntimeException if no such token is cached and none could be acquired
     */
    public synchronized String getToken() {
        OffsetDateTime now = OffsetDateTime.now(clock);
        if (!isUsable(now)) {
            store(acquireWithRetry(), now);
        } else if (!now.isBefore(refreshAfter)) {
            refreshEarly(now);
        }
        return cachedToken;
    }

    private boolean isUsable(OffsetDateTime now) {
        return cachedToken != null && now.plusSeconds(tokenRefreshBufferSeconds).isBefore(tokenExpiry);
    }

    private void refreshEarly(OffsetDateTime now) {
        try {
            store(acquire(earlyRefreshTimeout), now);
        } catch (RuntimeException e) {
            refreshAfter = OffsetDateTime.now(clock).plus(EARLY_REFRESH_RETRY_DELAY);
            logger
                    .warn("Could not refresh the AAD token for ServiceBus; new connections use the current one, valid until {}",
                            tokenExpiry, e);
        }
    }

    private AccessToken acquireWithRetry() {
        Instant retryBudgetEnd = clock.instant().plus(RETRY_BUDGET);
        long backOffMillis = INITIAL_BACK_OFF_MILLIS;
        for (int attempt = 1;; attempt++) {
            try {
                return acquire(Duration.ofSeconds(tokenGettingTimeout));
            } catch (RuntimeException e) {
                boolean nextAttemptWithinBudget = clock.instant().plusMillis(backOffMillis).isBefore(retryBudgetEnd);
                if (attempt == MAX_ATTEMPTS || !nextAttemptWithinBudget) {
                    logger.error("Failed to acquire AAD token for ServiceBus after {} attempts", attempt, e);
                    throw new RuntimeException("Failed to acquire AAD token for ServiceBus authentication", e);
                }
                logger
                        .warn("Failed to acquire AAD token for ServiceBus (attempt {} of {}), retrying in {} ms: {}",
                                attempt, MAX_ATTEMPTS, backOffMillis, e.getMessage());
                backOff(backOffMillis, e);
                backOffMillis *= 2;
            }
        }
    }

    private void backOff(long millis, RuntimeException lastFailure) {
        try {
            sleeper.sleep(millis);
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            RuntimeException stopped = new RuntimeException("Failed to acquire AAD token for ServiceBus authentication",
                    interrupted);
            stopped.addSuppressed(lastFailure);
            throw stopped;
        }
    }

    private AccessToken acquire(Duration timeout) {
        TokenRequestContext context = new TokenRequestContext().addScopes(SERVICEBUS_SCOPE);
        AccessToken accessToken = credentialFactory.get().getToken(context).block(timeout);
        if (accessToken == null) {
            throw new IllegalStateException("Entra ID returned no token");
        }
        return accessToken;
    }

    private void store(AccessToken accessToken, OffsetDateTime acquiredAt) {
        cachedToken = accessToken.getToken();
        tokenExpiry = accessToken.getExpiresAt();
        Duration lifetime = Duration.between(acquiredAt, tokenExpiry);
        refreshAfter = acquiredAt.plus(lifetime.dividedBy(2));
        logger.debug("AAD token for ServiceBus acquired, expires at {}, refreshed after {}", tokenExpiry, refreshAfter);
    }
}
