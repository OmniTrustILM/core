package com.otilm.core.integration.cbom;

import com.otilm.api.model.common.events.data.CryptoAssetPqcNotReadyEventData;
import com.otilm.api.model.core.other.ResourceEvent;
import com.otilm.core.cbom.ingest.CbomAssetIngestService;
import com.otilm.core.cbom.ingest.CbomAssetIngestService.IngestOutcome;
import com.otilm.core.cbom.ingest.CbomIngestTestFixtures;
import com.otilm.core.cbom.sync.CbomSyncPolicy;
import com.otilm.core.dao.entity.Cbom;
import com.otilm.core.dao.repository.CbomRepository;
import com.otilm.core.messaging.model.EventMessage;
import com.otilm.core.util.AuthHelper;
import com.otilm.core.util.BaseSpringBootTest;
import com.otilm.core.util.RefusedCommits;
import com.otilm.core.util.SentEvents;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jms.core.JmsTemplate;
import org.springframework.jms.core.MessagePostProcessor;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.nullable;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doThrow;

/** The events a CBOM's ingest sends, against real commits. */
class CbomIngestEventsITest extends BaseSpringBootTest {

    private static final String NOT_READY_ALGORITHM = "RSA-2048";

    @Autowired
    private CbomAssetIngestService ingestService;

    @Autowired
    private CbomRepository cbomRepository;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Autowired
    private JmsTemplate jmsTemplate;

    private UUID cbomUuid;

    @BeforeEach
    void createCbom() {
        Cbom cbom = new Cbom();
        cbom.setSerialNumber("urn:uuid:" + UUID.randomUUID());
        cbom.setVersion(1);
        cbom.setSpecVersion("1.6");
        cbomUuid = cbomRepository.save(cbom).getUuid();
    }

    // ── CbomSynced ────────────────────────────────────────────────────────────

    @Nested
    class CbomSynced {

        @AfterEach
        void allowCommits() {
            RefusedCommits.remove(jdbcTemplate, "cbom");
        }

        @Test
        void isSentForTheActingUser_whenTheCbomSyncsForTheFirstTime() {
            // given
            UUID actingUser = AuthHelper.getActingUserUuidOrNull();

            // when
            IngestOutcome outcome = ingest();

            // then
            assertThat(outcome).isEqualTo(IngestOutcome.INGESTED);
            assertThat(SentEvents.of(ResourceEvent.CBOM_SYNCED, jmsTemplate)).singleElement().satisfies(message -> {
                assertThat(message.getObjectUuid()).isEqualTo(cbomUuid);
                assertThat(message.getUserUuid()).isEqualTo(actingUser);
            });
        }

        @Test
        void isSentAfterTheSyncedStateIsCommitted() {
            // given
            var stateWhenSent = new AtomicReference<String>();
            onSend(ResourceEvent.CBOM_SYNCED,
                    () -> stateWhenSent.set(committedValue("SELECT asset_sync_state FROM cbom")));

            // when
            ingest();

            // then
            assertThat(stateWhenSent).hasValue("SYNCED");
        }

        @Test
        void isNotSent_whenTheSyncedStateRollsBack() {
            // given
            RefusedCommits.install(jdbcTemplate, "cbom", "NEW.asset_sync_state = 'SYNCED'");

            // when
            IngestOutcome outcome = ingest();

            // then
            assertThat(outcome).isEqualTo(IngestOutcome.FAILED);
            assertThat(SentEvents.of(ResourceEvent.CBOM_SYNCED, jmsTemplate)).isEmpty();
        }

        /** The verdict commits with its batch, before the CBOM is marked as synced. */
        @Test
        void leavesTheAssetsOwnEventSent_whenTheSyncedStateRollsBack() {
            // given
            RefusedCommits.install(jdbcTemplate, "cbom", "NEW.asset_sync_state = 'SYNCED'");

            // when
            IngestOutcome outcome = ingest();

            // then
            assertThat(outcome).isEqualTo(IngestOutcome.FAILED);
            assertThat(committedValue("SELECT pqc_verdict FROM crypto_asset")).isEqualTo("NOT_READY");
            assertThat(SentEvents.of(ResourceEvent.CRYPTO_ASSET_PQC_NOT_READY, jmsTemplate)).hasSize(1);
        }

        @Test
        void leavesTheCbomIngested_whenTheBrokerIsDown() {
            // given
            doThrow(new IllegalStateException("broker is down"))
                    .when(jmsTemplate)
                    .convertAndSend(nullable(String.class), any(EventMessage.class), any(MessagePostProcessor.class));

            // when
            IngestOutcome outcome = ingest();

            // then
            assertThat(outcome).isEqualTo(IngestOutcome.INGESTED);
            assertThat(committedValue("SELECT asset_sync_state FROM cbom")).isEqualTo("SYNCED");
        }
    }

    // ── AssetNotReady ─────────────────────────────────────────────────────────

    @Nested
    class AssetNotReady {

        @AfterEach
        void allowCommits() {
            RefusedCommits.remove(jdbcTemplate, "crypto_asset");
        }

        @Test
        void isSentWithTheVerdict_whenTheIngestFindsAnAssetNotReady() {
            // given — a CBOM that has never synced

            // when
            ingest();

            // then
            List<EventMessage> sent = SentEvents.of(ResourceEvent.CRYPTO_ASSET_PQC_NOT_READY, jmsTemplate);
            assertThat(sent).singleElement().satisfies(message -> {
                var data = (CryptoAssetPqcNotReadyEventData) message.getData();
                assertThat(data.getCryptoAssetUuid()).isEqualTo(message.getObjectUuid());
                assertThat(data.getPqcRuleId()).isNotBlank();
                assertThat(message.getUserUuid()).isNull();
            });
        }

        @Test
        void isSentAfterTheVerdictIsCommitted() {
            // given
            var verdictWhenSent = new AtomicReference<String>();
            onSend(ResourceEvent.CRYPTO_ASSET_PQC_NOT_READY,
                    () -> verdictWhenSent.set(committedValue("SELECT pqc_verdict FROM crypto_asset")));

            // when
            ingest();

            // then
            assertThat(verdictWhenSent).hasValue("NOT_READY");
        }

        @Test
        void isNotSent_whenTheBatchRollsBack() {
            // given
            RefusedCommits.install(jdbcTemplate, "crypto_asset", "NEW.pqc_verdict = 'NOT_READY'");

            // when
            IngestOutcome outcome = ingest();

            // then
            assertThat(outcome).isEqualTo(IngestOutcome.FAILED);
            assertThat(SentEvents.of(ResourceEvent.CRYPTO_ASSET_PQC_NOT_READY, jmsTemplate)).isEmpty();
        }
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private IngestOutcome ingest() {
        return ingestService
                .ingest(cbomUuid, CbomIngestTestFixtures.algorithmDocument(NOT_READY_ALGORITHM), OffsetDateTime.now(),
                        CbomSyncPolicy.DEFAULTS);
    }

    /** Runs {@code observation} at the moment the event reaches the broker client. */
    private void onSend(ResourceEvent event, Runnable observation) {
        doAnswer(call -> {
            EventMessage message = call.getArgument(1);
            if (message.getEvent() == event) {
                observation.run();
            }
            return null;
        })
                .when(jmsTemplate)
                .convertAndSend(nullable(String.class), any(EventMessage.class), any(MessagePostProcessor.class));
    }

    /** Follow-up runs with no transaction bound, so this read takes its own connection and sees committed rows only. */
    private String committedValue(String query) {
        return jdbcTemplate.queryForObject(query, String.class);
    }
}
