package com.otilm.core.service.handler.discovery;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.otilm.api.model.connector.discovery.v2.DiscoveredKeyDto;
import com.otilm.core.attribute.engine.AttributeEngine;
import com.otilm.core.dao.entity.Discovery;
import com.otilm.core.dao.entity.DiscoveryItem;
import com.otilm.core.events.transaction.TransactionHandler;
import com.otilm.core.security.authz.AuthorizationEnforcer;
import com.otilm.core.service.writer.discovery.DiscoveredKeyWriter;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.dao.CannotAcquireLockException;

import static com.otilm.core.util.TestPublicKeys.rsaPublicKey;
import static com.otilm.core.util.TestPublicKeys.spkiBase64;
import static com.otilm.core.util.builders.DiscoveredKeyDtoBuilder.aPublicKey;
import static com.otilm.core.util.builders.DiscoveredKeyDtoBuilder.aSecretKey;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.startsWith;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

/**
 * Which failures belong to the item and which to the attempt. A reason on a staged row is final, so only the key itself
 * earns one; a database that was briefly unavailable leaves the row for the next tick.
 */
class KeyDiscoveredHandlerTest {

    private static final String SPKI = spkiBase64(rsaPublicKey());

    private final DiscoveredKeyWriter writer = mock(DiscoveredKeyWriter.class);
    private final AuthorizationEnforcer enforcer = mock(AuthorizationEnforcer.class);
    private KeyDiscoveredHandler handler;
    private Discovery run;

    @BeforeEach
    void setUp() {
        handler = new KeyDiscoveredHandler(writer, enforcer, new ObjectMapper(), new TransactionHandler(),
                mock(AttributeEngine.class));
        run = new Discovery();
        run.setUuid(UUID.randomUUID());
    }

    @Test
    void marksTheItemFailed_whenItsKeyHasNoPublicPart() {
        // given
        DiscoveryItem item = keyItem(null);

        // when
        KeyDiscoveredHandler.KeyImportOutcome outcome = handler.importBatch(run, List.of(item));

        // then
        assertThat(outcome.failed()).isEqualTo(1);
        verify(writer).markFailed(eq(item.getUuid()), startsWith("Listed, not added to the inventory"));
        verify(writer, never()).importKey(any(), any(), any(), any());
    }

    @Test
    void leavesTheItemForTheNextTick_whenTheDatabaseCannotBeReached() {
        // given
        doThrow(new CannotAcquireLockException("lock timeout")).when(writer).importKey(any(), any(), any(), any());
        DiscoveryItem item = keyItem(SPKI);

        // when
        KeyDiscoveredHandler.KeyImportOutcome outcome = handler.importBatch(run, List.of(item));

        // then
        assertThat(outcome.deferred()).isEqualTo(1);
        assertThat(outcome.failed()).isZero();
        verify(writer, never()).markFailed(any(), any());
    }

    @Test
    void importsTheNextKey_whenOneFailsTheAttempt() {
        // given
        DiscoveryItem unreachable = keyItem(SPKI);
        DiscoveryItem next = keyItem(SPKI);
        doThrow(new CannotAcquireLockException("lock timeout"))
                .when(writer)
                .importKey(eq(unreachable), any(), any(), any());

        // when
        KeyDiscoveredHandler.KeyImportOutcome outcome = handler.importBatch(run, List.of(unreachable, next));

        // then
        // Stopping at the first failure would leave one key that always fails in front of the whole backlog.
        assertThat(outcome.deferred()).isEqualTo(1);
        assertThat(outcome.imported()).isEqualTo(1);
        verify(writer).importKey(eq(next), any(), any(), any());
    }

    @Test
    void countsTheRefusal_whenATransientFailureFollowsIt() {
        // given
        DiscoveryItem refused = keyItem(null);
        DiscoveryItem unreachable = keyItem(SPKI);
        doThrow(new CannotAcquireLockException("lock timeout"))
                .when(writer)
                .importKey(eq(unreachable), any(), any(), any());

        // when
        KeyDiscoveredHandler.KeyImportOutcome outcome = handler.importBatch(run, List.of(refused, unreachable));

        // then
        assertThat(outcome.failed()).isEqualTo(1);
        assertThat(outcome.deferred()).isEqualTo(1);
        verify(writer).markFailed(eq(refused.getUuid()), any());
    }

    private DiscoveryItem keyItem(String publicKey) {
        DiscoveryItem item = new DiscoveryItem();
        item.setUuid(UUID.randomUUID());
        item.setDiscoveryUuid(run.getUuid());
        item.setUniqueRef("ssh://host-a:22");
        DiscoveredKeyDto key = (publicKey == null ? aSecretKey() : aPublicKey().withSpki(publicKey))
                .withFingerprint("whatever-the-connector-computed")
                .build();
        item.setPayload(new ObjectMapper().convertValue(key, new TypeReference<Map<String, Object>>() {
        }));
        return item;
    }

}
