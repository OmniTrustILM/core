package com.otilm.core.messaging.jms.configuration;

import com.azure.core.credential.AccessToken;
import com.azure.core.credential.TokenCredential;
import com.azure.core.credential.TokenRequestContext;
import jakarta.jms.Connection;
import java.net.URI;
import java.time.Clock;
import java.time.Duration;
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
 * Service Bus closes a connection when the token it was opened with expires, so a new connection gets a token with at
 * least half of its lifetime left. Each refresh asks a new credential, because a credential returns its own cached
 * token until shortly before expiry. A token is no longer handed out once it expires within
 * {@code tokenRefreshBufferSeconds}.
 * <p>
 * Qpid failover treats an exception from this provider as a SASL failure and stops reconnecting, so a fetch that a
 * connection cannot do without is retried, and a failed early refresh keeps the current token.
 */
public class AadTokenProvider implements BiFunction<Connection, URI, Object> {

    private static final Logger logger = LoggerFactory.getLogger(AadTokenProvider.class);

    private static final String SERVICEBUS_SCOPE = "https://servicebus.azure.net/.default";
    private static final int MAX_ATTEMPTS = 3;
    private static final long INITIAL_BACK_OFF_MILLIS = 1000;

    private final Supplier<TokenCredential> credentialFactory;
    private final int tokenRefreshBufferSeconds;
    private final int tokenGettingTimeout;
    private final Clock clock;
    private final Sleeper sleeper;
    private String cachedToken;
    private OffsetDateTime tokenExpiry;
    private OffsetDateTime refreshAfter;

    public AadTokenProvider(Supplier<TokenCredential> credentialFactory, int tokenRefreshBufferSeconds,
            int tokenGettingTimeoutSeconds) {
        this(credentialFactory, tokenRefreshBufferSeconds, tokenGettingTimeoutSeconds, Clock.systemUTC(),
                new ThreadWaitSleeper());
    }

    AadTokenProvider(Supplier<TokenCredential> credentialFactory, int tokenRefreshBufferSeconds,
            int tokenGettingTimeoutSeconds, Clock clock, Sleeper sleeper) {
        this.credentialFactory = credentialFactory;
        this.tokenRefreshBufferSeconds = tokenRefreshBufferSeconds;
        this.tokenGettingTimeout = tokenGettingTimeoutSeconds;
        this.clock = clock;
        this.sleeper = sleeper;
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
            store(acquire(), now);
        } catch (RuntimeException e) {
            logger
                    .warn("Could not refresh the AAD token for ServiceBus; new connections use the current one, valid until {}",
                            tokenExpiry, e);
        }
    }

    private AccessToken acquireWithRetry() {
        long backOffMillis = INITIAL_BACK_OFF_MILLIS;
        for (int attempt = 1;; attempt++) {
            try {
                return acquire();
            } catch (RuntimeException e) {
                if (attempt == MAX_ATTEMPTS) {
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
            throw new RuntimeException("Failed to acquire AAD token for ServiceBus authentication", lastFailure);
        }
    }

    private AccessToken acquire() {
        TokenRequestContext context = new TokenRequestContext().addScopes(SERVICEBUS_SCOPE);
        AccessToken accessToken = credentialFactory
                .get()
                .getToken(context)
                .block(Duration.ofSeconds(tokenGettingTimeout));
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
