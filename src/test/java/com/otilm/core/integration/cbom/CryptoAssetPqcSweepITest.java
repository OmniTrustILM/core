package com.otilm.core.integration.cbom;

import com.otilm.api.model.common.events.data.CryptoAssetPqcNotReadyEventData;
import com.otilm.api.model.core.cryptoasset.CryptographicAssetType;
import com.otilm.api.model.core.cryptoasset.PqcVerdict;
import com.otilm.api.model.core.other.ResourceEvent;
import com.otilm.core.cbom.asset.AssetRowKeys;
import com.otilm.core.cbom.asset.CryptoAssetIdentityFields;
import com.otilm.core.cbom.pqc.PqcDecision;
import com.otilm.core.cbom.pqc.PqcVerdictSweeper;
import com.otilm.core.cbom.pqc.PqcVerdictWrite;
import com.otilm.core.cbom.pqc.PqcVerdictWriteResult;
import com.otilm.core.cluster.ClusterOperation;
import com.otilm.core.cluster.ClusterOperationSynchronizer;
import com.otilm.core.dao.entity.Cbom;
import com.otilm.core.dao.entity.cbom.CryptoAsset;
import com.otilm.core.dao.repository.CbomRepository;
import com.otilm.core.dao.repository.cbom.CryptoAssetRepository;
import com.otilm.core.messaging.model.EventMessage;
import com.otilm.core.model.cbom.PqcStaleVerdictRow;
import com.otilm.core.service.writer.cbom.CryptoAssetPqcVerdictWriter;
import com.otilm.core.service.writer.cbom.CryptoAssetSourceWriter;
import com.otilm.core.service.writer.cbom.CryptoAssetWriter;
import com.otilm.core.util.BaseSpringBootTest;
import com.otilm.core.util.RefusedCommits;
import com.otilm.core.util.SentEvents;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DataAccessResourceFailureException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jms.core.JmsTemplate;
import org.springframework.jms.core.MessagePostProcessor;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.nullable;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doThrow;

/**
 * The re-evaluation sweep against real PostgreSQL.
 *
 * <p>
 * What it proves is the orchestration, not the SQL: the two-timestamp semantics are already pinned by
 * {@link CryptoAssetInventoryITest#aReEvaluationAdvancesEvaluatedAtButNotDecidedAt} and re-proving them here would only
 * assert that the same statement still does what that test says. What is new is the parts that can only be wrong in a
 * database -- the keyset cursor advancing across batches, the per-sweep cap, what the work list calls stale, the guard
 * refusing a row that moved between the sweep's read and its write, and the advisory lock admitting one sweeper.
 */
class CryptoAssetPqcSweepITest extends BaseSpringBootTest {

    private static final int AWAIT_TIMEOUT_SECONDS = 10;

    private static final UUID BEFORE_FIRST = new UUID(0L, 0L);

    private static final Map<String, Object> SECRET_KEY_64 = Map
            .of("relatedCryptoMaterialProperties", Map.of("type", "secret-key", "size", 64));

    @Autowired
    private CryptoAssetRepository assetRepository;

    @Autowired
    private CryptoAssetWriter assetWriter;

    @Autowired
    private PqcVerdictSweeper sweeper;

    @Autowired
    private CryptoAssetSourceWriter sourceWriter;

    @Autowired
    private CbomRepository cbomRepository;

    @Autowired
    private CryptoAssetPqcVerdictWriter verdictWriter;

    @Autowired
    private ClusterOperationSynchronizer synchronizer;

    @Autowired
    private PlatformTransactionManager transactionManager;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Autowired
    private JmsTemplate jmsTemplate;

    private final ExecutorService lockHolderThread = Executors.newSingleThreadExecutor();

    @AfterEach
    void stopLockHolder() {
        lockHolderThread.shutdownNow();
    }

    @AfterEach
    void removeDatabaseFaults() {
        RefusedCommits.remove(jdbcTemplate, "crypto_asset");
        LostLockHolder.remove(jdbcTemplate);
    }

    @Test
    void reportsTheTransitionOnce_whenAnUnknownVerdictInterruptsNotReady() {
        // given
        UUID uuid = upsert("RSA event", "rsa", "2048");

        // when
        Optional<PqcVerdictWriteResult> firstNotReady = assetWriter
                .applyPqcVerdict(uuid, PqcVerdict.NOT_READY, "classical", "RSA is not quantum resistant", null);
        Optional<PqcVerdictWriteResult> unknown = assetWriter
                .applyPqcVerdict(uuid, PqcVerdict.UNKNOWN, "unresolved", "References unresolved", null);
        Optional<PqcVerdictWriteResult> secondNotReady = assetWriter
                .applyPqcVerdict(uuid, PqcVerdict.NOT_READY, "classical", "RSA is not quantum resistant", null);

        // then
        assertThat(firstNotReady).hasValueSatisfying(stored -> assertThat(stored.notReadyEventData()).isPresent());
        assertThat(unknown).hasValueSatisfying(stored -> assertThat(stored.notReadyEventData()).isEmpty());
        assertThat(secondNotReady).hasValueSatisfying(stored -> assertThat(stored.notReadyEventData()).isEmpty());
    }

    @Test
    void returnsTheEventData_whenADecisionFindsAnAssetNotReady() {
        // given
        UUID uuid = upsert("RSA decided", "rsa", "2048");
        var notReady = new PqcDecision(PqcVerdict.NOT_READY, "classical", "RSA is not quantum resistant", Map.of());

        // when
        Optional<PqcVerdictWriteResult> written = assetWriter.applyPqcVerdict(uuid, notReady, null);

        // then
        assertThat(written.flatMap(PqcVerdictWriteResult::notReadyEventData))
                .hasValueSatisfying(data -> assertThat(data.getCryptoAssetUuid()).isEqualTo(uuid));
    }

    @Test
    void returnsNothing_whenTheDecidedAssetIsGone() {
        // given
        var unknownAsset = UUID.randomUUID();
        var notReady = new PqcDecision(PqcVerdict.NOT_READY, "classical", "RSA is not quantum resistant", Map.of());

        // when
        Optional<PqcVerdictWriteResult> written = assetWriter.applyPqcVerdict(unknownAsset, notReady, null);

        // then
        assertThat(written).isEmpty();
    }

    @Test
    void sendsOnlyTheRetriedRowsEvent_whenTheBatchRollsBack() {
        // given
        UUID accepted = upsert("RSA accepted", "rsa", "2048");
        UUID refused = upsert("RSA refused", "rsa", "3072");
        RefusedCommits.install(jdbcTemplate, "crypto_asset", "NEW.uuid = '%s'".formatted(refused));

        // when
        PqcVerdictSweeper.SweepOutcome outcome = sweeper.sweep();

        // then
        assertThat(outcome.writeFailures()).isEqualTo(1);
        assertThat(verdictOf(accepted)).isEqualTo(PqcVerdict.NOT_READY);
        assertThat(verdictOf(refused)).isNull();
        assertThat(sentNotReadyEvents()).extracting(EventMessage::getObjectUuid).containsExactly(accepted);
    }

    /** The committed verdict stays on its row, so no later sweep would send the event that this one lost. */
    @Test
    void sendsTheEventsOfCommittedBatches_whenTheSweepsOwnTransactionRollsBack() {
        // given
        UUID uuid = upsert("RSA swept", "rsa", "2048");
        LostLockHolder.install(jdbcTemplate);

        // when
        ThrowingCallable sweepWithoutItsLock = () -> sweeper.sweep();

        // then
        assertThatThrownBy(sweepWithoutItsLock).isInstanceOf(DataAccessResourceFailureException.class);
        assertThat(verdictOf(uuid)).isEqualTo(PqcVerdict.NOT_READY);
        assertThat(sentNotReadyEvents()).extracting(EventMessage::getObjectUuid).containsExactly(uuid);
    }

    @Test
    void sendsTheEventAfterTheVerdictIsCommitted() {
        // given
        UUID uuid = upsert("RSA committed", "rsa", "2048");
        var verdictWhenSent = new AtomicReference<PqcVerdict>();
        doAnswer(call -> {
            verdictWhenSent.set(committedVerdictOf(uuid));
            return null;
        })
                .when(jmsTemplate)
                .convertAndSend(nullable(String.class), any(EventMessage.class), any(MessagePostProcessor.class));

        // when
        sweeper.sweep();

        // then
        assertThat(verdictWhenSent).hasValue(PqcVerdict.NOT_READY);
    }

    @Test
    void keepsSweeping_whenTheBrokerIsDown() {
        // given
        UUID uuid = upsert("RSA unannounced", "rsa", "2048");
        doThrow(new IllegalStateException("broker is down"))
                .when(jmsTemplate)
                .convertAndSend(nullable(String.class), any(EventMessage.class), any(MessagePostProcessor.class));

        // when
        PqcVerdictSweeper.SweepOutcome outcome = sweeper.sweep();

        // then
        assertThat(outcome.aborted()).isFalse();
        assertThat(verdictOf(uuid)).isEqualTo(PqcVerdict.NOT_READY);
    }

    @Test
    void sendsNothing_whenARowWasNotReadyBeforeItsHistoryWasKept() {
        // given
        UUID uuid = upsert("Legacy RSA", "rsa", "2048");
        jdbcTemplate
                .update("UPDATE " + dbSchema + ".crypto_asset SET pqc_verdict = 'NOT_READY', "
                        + "pqc_last_decided_verdict = NULL WHERE uuid = ?", uuid);

        // when
        sweeper.sweep();

        // then
        assertThat(asset(uuid).getPqcLastDecidedVerdict()).isEqualTo(PqcVerdict.NOT_READY);
        assertThat(sentNotReadyEvents()).isEmpty();
    }

    @Test
    void keepsTheNotReadyHistoryOfALegacyRow_whenItsNextVerdictIsUnknown() {
        // given
        UUID uuid = upsert("Legacy RSA", "rsa", "2048");
        jdbcTemplate
                .update("UPDATE " + dbSchema + ".crypto_asset SET pqc_verdict = 'NOT_READY', "
                        + "pqc_last_decided_verdict = NULL WHERE uuid = ?", uuid);
        assetWriter.applyPqcVerdict(uuid, PqcVerdict.UNKNOWN, "unresolved", "References unresolved", null);
        assertThat(verdictOf(uuid)).isEqualTo(PqcVerdict.UNKNOWN);

        // when
        Optional<PqcVerdictWriteResult> notReadyAgain = assetWriter
                .applyPqcVerdict(uuid, PqcVerdict.NOT_READY, "classical", "RSA is not quantum resistant", null);

        // then
        assertThat(notReadyAgain).hasValueSatisfying(stored -> assertThat(stored.notReadyEventData()).isEmpty());
    }

    @Test
    void sendsTheEventOnce_whenRepeatedSweepsFindAnUnknownAssetNotReady() {
        // given
        UUID uuid = upsert("unresolved rsa", "rsa", "2048");
        assetWriter.applyPqcVerdict(uuid, PqcVerdict.UNKNOWN, "unresolved", "References unresolved", null);
        jdbcTemplate
                .update("UPDATE " + dbSchema + ".crypto_asset SET input_revision = input_revision + 1 WHERE uuid = ?",
                        uuid);

        // when
        sweeper.sweep();
        sweeper.sweep();

        // then
        assertThat(verdictOf(uuid)).isEqualTo(PqcVerdict.NOT_READY);
        assertThat(sentNotReadyEvents()).singleElement().satisfies(message -> {
            assertThat(message.getObjectUuid()).isEqualTo(uuid);
            assertThat(message.getUserUuid()).isNull();
            var data = (CryptoAssetPqcNotReadyEventData) message.getData();
            assertThat(data.getPreviousVerdict()).isNull();
            assertThat(data.getName()).isEqualTo("unresolved rsa");
            assertThat(data.getPqcRuleId()).isNotBlank();
            assertThat(data.getPqcReason()).isNotBlank();
        });
    }

    @Test
    void aSweepRestampsEveryRowThatCarriesNoVerdictYet() {
        UUID rsa = upsert("RSA", "rsa", "2048");
        UUID aes = upsert("AES", "aes", "256");

        PqcVerdictSweeper.SweepOutcome outcome = sweeper.sweep();

        assertThat(outcome.ran()).isTrue();
        assertThat(outcome.written()).isGreaterThanOrEqualTo(2);
        assertThat(verdictOf(rsa)).isEqualTo(PqcVerdict.NOT_READY);
        assertThat(verdictOf(aes)).isEqualTo(PqcVerdict.READY);
        assertThat(asset(rsa).getPqcEvaluatedAt()).isNotNull();
        assertThat(asset(rsa).getPqcDecidedAt()).isNotNull();
    }

    @Test
    void aSweepLeavesNoStaleRowBehind() {
        for (int i = 0; i < 12; i++) {
            upsert("RSA-" + i, "rsa", String.valueOf(2048 + i));
        }

        sweeper.sweep();

        assertThat(workList()).describedAs("after a successful sweep, no row may still be on the work list").isEmpty();
    }

    /**
     * A verdict is not an identity: the sweep must leave the keying columns and their generation exactly as it found
     * them, or a re-evaluation would look like a re-keying to every consumer of {@code ruleset_version}.
     */
    @Test
    void aSweepTouchesNoIdentityColumn() {
        UUID uuid = upsert("RSA", "rsa", "2048");
        CryptoAsset before = asset(uuid);

        sweeper.sweep();

        CryptoAsset after = asset(uuid);
        assertThat(after.getIdentityKey()).isEqualTo(before.getIdentityKey());
        assertThat(after.getRulesetVersion()).isEqualTo(before.getRulesetVersion());
        assertThat(after.getAlgorithmFamily()).isEqualTo(before.getAlgorithmFamily());
    }

    /**
     * The window between the sweep's read and its write. Ingest can land a current verdict in it, and the guard is what
     * stops the sweep overwriting that with one computed from the columns it read earlier -- a row that would then look
     * freshly evaluated and be wrong until its inputs next moved, which is the shape of failure nothing would find.
     */
    @Test
    void afresherVerdictIsNotOverwritten() {
        UUID uuid = upsert("RSA", "rsa", "2048");
        assetWriter.applyPqcVerdict(uuid, PqcVerdict.READY, "INGEST-WON", "written by ingest", null);

        sweeper.sweep();

        assertThat(asset(uuid).getPqcRuleId())
                .describedAs("the sweep must not overwrite a verdict newer than the row it read")
                .isEqualTo("INGEST-WON");
        assertThat(verdictOf(uuid)).isEqualTo(PqcVerdict.READY);
    }

    /**
     * The staleness half of the guard, alone. {@link #afresherVerdictIsNotOverwritten} writes the fresh verdict before
     * the sweep runs, so the work list never offers the row and no clause of the guard is reached. This one hands the
     * writer the row version as it stands <em>after</em> ingest's write, so the {@code xmin} clause matches and only
     * the staleness clause can refuse -- which is the one thing no other test here can fail on.
     */
    @Test
    void theGuardedWriteRefusesARowThatIsNoLongerStale() {
        UUID uuid = upsert("RSA", "rsa", "2048");
        assetWriter.applyPqcVerdict(uuid, PqcVerdict.READY, "INGEST-WON", "written by ingest", null);
        PqcVerdictWrite afterIngest = new PqcVerdictWrite(verdictRow(uuid), new PqcDecision(PqcVerdict.NOT_READY,
                "SWEEP-STALE", "computed from the columns read earlier", Map.of()));

        assertThat(verdictWriter.applyStaleBatch(List.of(afterIngest)))
                .describedAs("the row is no longer stale, so the guarded update must write nothing")
                .isEmpty();
        assertThat(asset(uuid).getPqcRuleId()).isEqualTo("INGEST-WON");
    }

    /**
     * The other ordering: what lands in the window is a payload, not a verdict. A guard on whether the row was ever
     * evaluated alone would write the verdict computed without it and stamp the row current.
     */
    @Test
    void keepsAssetStale_whenPayloadChangesBeforeStamp() {
        UUID uuid = upsertMaterial("vault-key-2024");
        PqcStaleVerdictRow read = staleRow(uuid);
        assertThat(read.mergedCryptoPropertiesJson()).describedAs("read before any payload landed").isNull();
        PqcVerdictWrite fromRead = new PqcVerdictWrite(read, new PqcDecision(PqcVerdict.UNKNOWN, "SWEEP-NO-PAYLOAD",
                "computed before the payload landed", Map.of()));

        sourceWriter.upsertSource(uuid, cbom().getUuid(), SECRET_KEY_64, List.of(), OffsetDateTime.now());

        assertThat(verdictWriter.applyStaleBatch(List.of(fromRead)))
                .describedAs(
                        "the row's inputs moved after the read, so the verdict computed from that read must not land")
                .isEmpty();
        assertThat(asset(uuid).getPqcEvaluatedAt()).describedAs("still on the work list").isNull();

        sweeper.sweep();

        assertThat(asset(uuid).getPqcRuleId()).isEqualTo("KEY-NO-ALGORITHM");
        assertThat(workList()).isEmpty();
    }

    /**
     * The same window, with the payload landing from a transaction that shares the {@code CURRENT_TIMESTAMP} the sweep
     * read -- which happens, measured, in 2.0 % of transaction pairs that begin together, because
     * {@code CURRENT_TIMESTAMP} is {@code transaction_timestamp()}: microsecond resolution and non-monotonic. A guard
     * comparing {@code i_upd} is then a value check and lets the write land.
     *
     * <p>
     * The collision is staged rather than raced: the payload is written with {@code i_upd} left at exactly the value
     * the sweep read, which is the state such a pair produces, and is deterministic. What must refuse the write is the
     * row version, and only the row version -- the row is still stale, and its timestamp still says untouched.
     */
    @Test
    void aPayloadLandingWithoutMovingTheTimestampKeepsTheRowOnTheWorkList() {
        UUID uuid = upsertMaterial("vault-key-2024");
        PqcStaleVerdictRow read = staleRow(uuid);
        OffsetDateTime updatedAsRead = asset(uuid).getUpdated();
        PqcVerdictWrite fromRead = new PqcVerdictWrite(read, new PqcDecision(PqcVerdict.UNKNOWN, "SWEEP-NO-PAYLOAD",
                "computed before the payload landed", Map.of()));

        landPayloadKeepingTheTimestamp(uuid, updatedAsRead);

        assertThat(asset(uuid).getUpdated())
                .describedAs("the premise: the payload landed and left i_upd exactly as the sweep read it")
                .isEqualTo(updatedAsRead);
        assertThat(rowVersionOf(uuid))
                .describedAs("the row version, unlike the timestamp, cannot be shared by two transactions")
                .isNotEqualTo(read.rowVersion());

        assertThat(verdictWriter.applyStaleBatch(List.of(fromRead)))
                .describedAs("the row was rewritten after the read, so the verdict computed from that read must not "
                        + "land")
                .isEmpty();
        assertThat(asset(uuid).getPqcEvaluatedAt()).describedAs("still on the work list").isNull();
    }

    /**
     * A payload that lands <em>after</em> a row was stamped current leaves the stored verdict describing inputs the row
     * no longer has, and a work list of never-evaluated rows alone would never offer it again.
     */
    @Test
    void reoffersAsset_whenPayloadChangesAfterStamp() {
        UUID uuid = upsertMaterial("vault-key-2024");
        sweeper.sweep();
        assertThat(asset(uuid).getPqcEvaluatedAt()).isNotNull();
        assertThat(workList()).describedAs("a freshly stamped row does not re-offer itself").isEmpty();

        sourceWriter.upsertSource(uuid, cbom().getUuid(), SECRET_KEY_64, List.of(), OffsetDateTime.now());

        assertThat(workList().stream().map(PqcStaleVerdictRow::uuid))
                .describedAs("the verdict is now older than the row it describes")
                .containsExactly(uuid);

        sweeper.sweep();

        assertThat(asset(uuid).getPqcRuleId()).isEqualTo("KEY-NO-ALGORITHM");
        assertThat(workList()).isEmpty();
    }

    /**
     * The column holds a hybrid's curves split, one per element; the work list has to hand the sweep the joined
     * spelling the identity and the rules were written against, and the row must be swept like any other.
     */
    @Test
    void aRowWithAHybridCurveIsReadBackJoinedAndSwept() {
        UUID hybrid = upsertHybridCurve();

        assertThat(staleRow(hybrid).curve()).isEqualTo("other/curve25519+other/curve448");

        PqcVerdictSweeper.SweepOutcome outcome = sweeper.sweep();

        assertThat(outcome.ran()).isTrue();
        assertThat(asset(hybrid).getPqcEvaluatedAt()).isNotNull();
        assertThat(asset(hybrid).getPqcEvaluatedAt()).isNotNull();
    }

    /** The advisory lock admits one sweeper; a contended run skips rather than blocking or double-writing. */
    @Test
    void aContendedSweepSkipsRatherThanWaiting() throws Exception {
        upsert("RSA", "rsa", "2048");

        CountDownLatch release = new CountDownLatch(1);
        CompletableFuture<Boolean> acquired = new CompletableFuture<>();
        Future<?> holder = lockHolderThread.submit(() -> new TransactionTemplate(transactionManager).execute(status -> {
            acquired.complete(synchronizer.tryLock(ClusterOperation.CRYPTO_ASSET_PQC_SWEEP));
            try {
                release.await(AWAIT_TIMEOUT_SECONDS, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            return null;
        }));
        assertThat(acquired.get(AWAIT_TIMEOUT_SECONDS, TimeUnit.SECONDS)).isTrue();

        try {
            PqcVerdictSweeper.SweepOutcome contended = sweeper.sweep();
            assertThat(contended.ran()).describedAs("contended sweep must skip, not block").isFalse();
            assertThat(contended.written()).isZero();
        } finally {
            release.countDown();
        }
        holder.get(AWAIT_TIMEOUT_SECONDS, TimeUnit.SECONDS);

        assertThat(sweeper.sweep().ran()).describedAs("the released lock frees the next sweep").isTrue();
    }

    /**
     * The cursor, not an offset. A written row leaves the work list, so an offset would skip exactly as many unread
     * rows as the previous batch wrote -- this seeds more rows than one batch holds and asserts none was missed.
     */
    @Test
    void theSweepAdvancesAcrossBatchesWithoutSkippingARow() {
        for (int i = 0; i < 25; i++) {
            upsert("RSA-batch-" + i, "rsa", String.valueOf(1024 + i));
        }

        PqcVerdictSweeper.SweepOutcome outcome = sweeper.sweep();

        assertThat(outcome.batches())
                .describedAs("with the test batch size of 5 this must cross several boundaries; a single batch would "
                        + "let offset paging or a broken cursor pass")
                .isGreaterThan(1);
        assertThat(outcome.written()).isGreaterThanOrEqualTo(25);
        assertThat(workList()).isEmpty();
    }

    private UUID upsert(String name, String family, String parameterSet) {
        CryptoAssetIdentityFields fields = new CryptoAssetIdentityFields(CryptographicAssetType.ALGORITHM, name, null,
                family, "signature", parameterSet, null, null, null, null);
        return assetWriter.upsertIdentity(AssetRowKeys.forFields(fields), fields, null);
    }

    private UUID upsertMaterial(String name) {
        CryptoAssetIdentityFields fields = new CryptoAssetIdentityFields(CryptographicAssetType.RELATED_CRYPTO_MATERIAL,
                name, null, null, null, null, null, null, null, null);
        return assetWriter.upsertIdentity(AssetRowKeys.forFields(fields), fields, null);
    }

    private UUID upsertHybridCurve() {
        CryptoAssetIdentityFields fields = new CryptoAssetIdentityFields(CryptographicAssetType.ALGORITHM,
                "X25519/X448", "1.3.101.110", "ecdh", "key-agree", null, "other/curve25519+other/curve448", null, null,
                null);
        return assetWriter.upsertIdentity(AssetRowKeys.forFields(fields), fields, null);
    }

    private Cbom cbom() {
        Cbom cbom = new Cbom();
        cbom.setSerialNumber("urn:uuid:" + UUID.randomUUID());
        cbom.setVersion(1);
        cbom.setSpecVersion("1.7");
        return cbomRepository.save(cbom);
    }

    /**
     * A payload landing while {@code i_upd} stays put -- what a writer whose transaction began in the same microsecond
     * as the one the sweep read produces. Written here rather than through {@code CryptoAssetSourceWriter} because no
     * caller can choose its own {@code transaction_timestamp()}; the state is what the guard has to survive.
     */
    private void landPayloadKeepingTheTimestamp(UUID uuid, OffsetDateTime keptUpdated) {
        jdbcTemplate
                .update("UPDATE " + dbSchema + ".crypto_asset SET merged_crypto_properties = CAST(? AS jsonb), "
                        + "properties_hash = ?, properties_leaf_count = ?, source_count = ?, i_upd = ? WHERE uuid = ?",
                        "{\"relatedCryptoMaterialProperties\": {\"type\": \"secret-key\", \"size\": 64}}",
                        "staged-payload", 2, 1, keptUpdated, uuid);
    }

    private List<EventMessage> sentNotReadyEvents() {
        return SentEvents.of(ResourceEvent.CRYPTO_ASSET_PQC_NOT_READY, jmsTemplate);
    }

    private PqcStaleVerdictRow verdictRow(UUID uuid) {
        return assetRepository.verdictRowsByUuids(List.of(uuid)).getFirst();
    }

    private long rowVersionOf(UUID uuid) {
        return jdbcTemplate
                .queryForObject("SELECT xmin::text::bigint FROM " + dbSchema + ".crypto_asset WHERE uuid = ?",
                        Long.class, uuid);
    }

    private List<PqcStaleVerdictRow> workList() {
        return assetRepository.staleVerdictRows(BEFORE_FIRST, 100);
    }

    private PqcStaleVerdictRow staleRow(UUID uuid) {
        return workList().stream().filter(row -> row.uuid().equals(uuid)).findFirst().orElseThrow();
    }

    private CryptoAsset asset(UUID uuid) {
        return assetRepository.findById(uuid).orElseThrow();
    }

    /** Reads in a transaction of its own, because the sweep sends while its lock transaction is still open. */
    private PqcVerdict committedVerdictOf(UUID uuid) {
        var separateTransaction = new TransactionTemplate(transactionManager);
        separateTransaction.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
        return separateTransaction.execute(status -> verdictOf(uuid));
    }

    private PqcVerdict verdictOf(UUID uuid) {
        return asset(uuid).getPqcVerdict();
    }

    /**
     * Ends the database session that holds the sweep's lock as soon as a verdict is written, as a dropped connection
     * would. The verdict's own transaction runs on another connection and still commits.
     */
    private static final class LostLockHolder {

        static void install(JdbcTemplate jdbc) {
            jdbc.execute("""
                    CREATE OR REPLACE FUNCTION end_lock_holder() RETURNS TRIGGER AS $$
                    BEGIN
                        PERFORM pg_terminate_backend(pid) FROM pg_locks
                        WHERE locktype = 'advisory' AND granted AND pid <> pg_backend_pid();
                        RETURN NULL;
                    END
                    $$ LANGUAGE plpgsql""");
            jdbc.execute("""
                    CREATE TRIGGER end_lock_holder AFTER UPDATE OF pqc_verdict ON crypto_asset
                    FOR EACH ROW EXECUTE FUNCTION end_lock_holder()""");
        }

        static void remove(JdbcTemplate jdbc) {
            jdbc.execute("DROP TRIGGER IF EXISTS end_lock_holder ON crypto_asset");
            jdbc.execute("DROP FUNCTION IF EXISTS end_lock_holder()");
        }
    }
}
