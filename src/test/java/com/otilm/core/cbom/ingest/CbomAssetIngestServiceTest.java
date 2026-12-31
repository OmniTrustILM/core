package com.otilm.core.cbom.ingest;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.otilm.api.exception.ValidationError;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.core.cbom.CbomAssetSyncState;
import com.otilm.api.model.core.cryptoasset.CryptographicAssetType;
import com.otilm.api.model.core.other.ResourceEvent;
import com.otilm.core.cbom.asset.identity.AssetNormalizer;
import com.otilm.core.cbom.asset.identity.CbomAssetExtractor;
import com.otilm.core.cbom.asset.identity.CryptoAssetIdentity;
import com.otilm.core.cbom.asset.identity.IdentityTables;
import com.otilm.core.cbom.pqc.PqcDecision;
import com.otilm.core.cbom.pqc.PqcEvaluator;
import com.otilm.core.cbom.pqc.PqcReferenceReader;
import com.otilm.core.cbom.sync.CbomSyncPolicy;
import com.otilm.core.cluster.ClusterOperationSynchronizer;
import com.otilm.core.dao.repository.CbomRepository;
import com.otilm.core.dao.repository.cbom.CryptoAssetReferenceRepository;
import com.otilm.core.dao.repository.cbom.CryptoAssetRepository;
import com.otilm.core.events.transaction.AfterCommitFixtures;
import com.otilm.core.events.transaction.TransactionHandler;
import com.otilm.core.messaging.jms.producers.EventProducer;
import com.otilm.core.model.cbom.AssetSyncTransition;
import com.otilm.core.model.cbom.CbomHeaderCounts;
import com.otilm.core.model.cbom.CertificateFactFields;
import com.otilm.core.model.cbom.CryptoAssetReferenceKind;
import com.otilm.core.model.cbom.PqcStaleVerdictRow;
import com.otilm.core.model.cbom.ResolvedAssetReference;
import com.otilm.core.service.store.CbomLockKeys;
import com.otilm.core.service.writer.cbom.CbomAssetSyncStateWriter;
import com.otilm.core.service.writer.cbom.CbomHeaderCountsWriter;
import com.otilm.core.service.writer.cbom.CbomIngestFindingWriter;
import com.otilm.core.service.writer.cbom.CryptoAssetReferenceWriter;
import com.otilm.core.service.writer.cbom.CryptoAssetSourceWriter;
import com.otilm.core.service.writer.cbom.CryptoAssetSourceWriter.SourceObservation;
import com.otilm.core.service.writer.cbom.CryptoAssetWriter;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.mockito.InOrder;
import org.springframework.dao.DataIntegrityViolationException;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anySet;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * The unit of work's control flow, without a database.
 *
 * <p>
 * What is asserted here is what a CBOM row says after each way an ingest can end, and the one ordering that a database
 * would only reveal as an intermittent deadlock: the alias advisory lock is taken before the first asset row lock. The
 * extractor is the real one over the ratified tables, because a mocked extraction would only prove that the
 * orchestrator passes through whatever it is handed.
 */
class CbomAssetIngestServiceTest {

    private static final UUID CBOM = UUID.randomUUID();
    private static final OffsetDateTime SEEN_AT = OffsetDateTime.parse("2026-09-14T10:00:00Z");
    private static final String LOCK_KEY = CbomLockKeys.assetSync(CBOM);

    /** What a run hands the ingest: the production tunables, whose batch size these tests do not vary. */
    private static final CbomSyncPolicy POLICY = CbomIngestTestFixtures.policy(100);

    private final CryptoAssetWriter assetWriter = mock(CryptoAssetWriter.class);
    private final CryptoAssetSourceWriter sourceWriter = mock(CryptoAssetSourceWriter.class);
    private final CryptoAssetReferenceWriter referenceWriter = mock(CryptoAssetReferenceWriter.class);
    private final CbomAssetSyncStateWriter stateWriter = mock(CbomAssetSyncStateWriter.class);
    private final CbomRepository cbomRepository = mock(CbomRepository.class);
    private final CryptoAssetRepository assetRepository = mock(CryptoAssetRepository.class);
    private final ClusterOperationSynchronizer synchronizer = mock(ClusterOperationSynchronizer.class);
    private final CbomAssetDetachService detachService = mock(CbomAssetDetachService.class);
    private final CbomIngestFindingWriter findingWriter = mock(CbomIngestFindingWriter.class);
    private final CbomHeaderCountsWriter headerCountsWriter = mock(CbomHeaderCountsWriter.class);
    private final EventProducer eventProducer = mock(EventProducer.class);

    @Test
    void storesAssetSources_whenCbomSyncSucceeds() {
        // given
        when(synchronizer.tryLock(LOCK_KEY)).thenReturn(true);
        UUID firstAsset = UUID.randomUUID();
        UUID secondAsset = UUID.randomUUID();
        when(assetWriter.upsertIdentity(anyString(), any(), any())).thenReturn(firstAsset, secondAsset);

        // when
        CbomAssetIngestService.IngestOutcome outcome = ingest(twoAlgorithms(), 1);

        // then
        assertThat(outcome).isEqualTo(CbomAssetIngestService.IngestOutcome.INGESTED);
        verify(assetWriter, times(2)).upsertIdentity(anyString(), any(), any());
        verify(sourceWriter, times(2)).upsertSource(any(), eq(CBOM), any(), any(), any(), eq(SEEN_AT));
        verify(stateWriter).markInProgress(CBOM);
        verify(stateWriter).markSynced(CBOM, SEEN_AT, Set.of(firstAsset, secondAsset));
        verify(stateWriter, never()).markFailed(any(), anyString());
        verify(headerCountsWriter).replace(CBOM, new CbomHeaderCounts(2, 0, 0, 0, 2));
    }

    @Test
    void aCompletedVersionKeepsItsSyncWhenAnotherVersionLaterSucceeds() {
        when(synchronizer.tryLock(LOCK_KEY)).thenReturn(true);
        whenUpsertReturnsAFreshUuid();
        when(cbomRepository.hasIngestedLaterVersion(CBOM)).thenReturn(false, false, false, true);

        assertThat(ingest(oneAlgorithm(), 100)).isEqualTo(CbomAssetIngestService.IngestOutcome.INGESTED);

        verify(stateWriter).markSynced(eq(CBOM), eq(SEEN_AT), argThat(written -> written.size() == 1));
        verify(stateWriter, never()).markSuperseded(CBOM);
    }

    @Test
    void anAlreadySyncedCbomDoesNotWriteAgain() {
        when(cbomRepository.findAssetSyncState(CBOM)).thenReturn(Optional.of(CbomAssetSyncState.SYNCED));

        assertThat(ingest(oneAlgorithm(), 100)).isEqualTo(CbomAssetIngestService.IngestOutcome.INGESTED);

        verify(stateWriter, never()).markInProgress(any());
        verify(stateWriter, never()).markSynced(any(), any(), any());
        verify(assetWriter, never()).upsertIdentity(anyString(), any(), any());
    }

    @Test
    void aCbomSyncedBeforeItsClaimIsReportedAsIngested() {
        when(cbomRepository.findAssetSyncState(CBOM))
                .thenReturn(Optional.of(CbomAssetSyncState.PENDING), Optional.of(CbomAssetSyncState.PENDING),
                        Optional.of(CbomAssetSyncState.SYNCED));
        CbomAssetIngestService service = service(realExtractor());
        when(stateWriter.markInProgress(CBOM)).thenReturn(0);

        assertThat(service.ingest(CBOM, oneAlgorithm(), SEEN_AT, POLICY))
                .isEqualTo(CbomAssetIngestService.IngestOutcome.INGESTED);
        verify(stateWriter, never()).markSynced(any(), any(), any());
        verify(assetWriter, never()).upsertIdentity(anyString(), any(), any());
    }

    @Test
    void aCbomDeletedBeforeItsClaimIsReportedAsDeleted() {
        when(cbomRepository.findAssetSyncState(CBOM))
                .thenReturn(Optional.of(CbomAssetSyncState.PENDING), Optional.of(CbomAssetSyncState.PENDING),
                        Optional.empty());
        CbomAssetIngestService service = service(realExtractor());
        when(stateWriter.markInProgress(CBOM)).thenReturn(0);

        assertThat(service.ingest(CBOM, oneAlgorithm(), SEEN_AT, POLICY))
                .isEqualTo(CbomAssetIngestService.IngestOutcome.DELETED);
        verify(stateWriter, never()).markSynced(any(), any(), any());
        verify(assetWriter, never()).upsertIdentity(anyString(), any(), any());
    }

    @Test
    void anUnsettledCbomWhoseClaimWasRefusedIsReportedAsContended() {
        when(cbomRepository.findAssetSyncState(CBOM)).thenReturn(Optional.of(CbomAssetSyncState.IN_PROGRESS));
        CbomAssetIngestService service = service(realExtractor());
        when(stateWriter.markInProgress(CBOM)).thenReturn(0);

        assertThat(service.ingest(CBOM, oneAlgorithm(), SEEN_AT, POLICY))
                .isEqualTo(CbomAssetIngestService.IngestOutcome.LOCKED_ELSEWHERE);
        verify(stateWriter, never()).markSynced(any(), any(), any());
        verify(assetWriter, never()).upsertIdentity(anyString(), any(), any());
    }

    @Test
    void aDeletedCbomIsNotReportedAsIngestedAfterTheStateTransitionIsLost() {
        when(synchronizer.tryLock(LOCK_KEY)).thenReturn(true);
        whenUpsertReturnsAFreshUuid();
        CbomAssetIngestService service = service(realExtractor());
        when(stateWriter.markSynced(eq(CBOM), eq(SEEN_AT), any())).thenReturn(AssetSyncTransition.UNCHANGED);

        assertThat(service.ingest(CBOM, oneAlgorithm(), SEEN_AT, POLICY))
                .isEqualTo(CbomAssetIngestService.IngestOutcome.DELETED);
        verify(stateWriter).markSynced(eq(CBOM), eq(SEEN_AT), argThat(written -> written.size() == 1));
    }

    @Test
    void sendsTheSyncEvent_whenTheCbomSyncsForTheFirstTime() {
        // given
        when(synchronizer.tryLock(LOCK_KEY)).thenReturn(true);
        whenUpsertReturnsAFreshUuid();
        CbomAssetIngestService service = service(realExtractor());
        when(stateWriter.markSynced(eq(CBOM), eq(SEEN_AT), any())).thenReturn(AssetSyncTransition.FIRST_SYNC);

        // when
        service.ingest(CBOM, oneAlgorithm(), SEEN_AT, POLICY);

        // then
        verify(eventProducer)
                .produceOrLogLoss(argThat(message -> message.getEvent() == ResourceEvent.CBOM_SYNCED
                        && message.getObjectUuid().equals(CBOM)));
    }

    @Test
    void sendsNoSyncEvent_whenTheCbomOnlyRecoversAnEarlierSync() {
        // given
        when(synchronizer.tryLock(LOCK_KEY)).thenReturn(true);
        whenUpsertReturnsAFreshUuid();
        CbomAssetIngestService service = service(realExtractor());
        when(stateWriter.markSynced(eq(CBOM), eq(SEEN_AT), any())).thenReturn(AssetSyncTransition.REPEATED_SYNC);

        // when
        CbomAssetIngestService.IngestOutcome outcome = service.ingest(CBOM, oneAlgorithm(), SEEN_AT, POLICY);

        // then
        assertThat(outcome).isEqualTo(CbomAssetIngestService.IngestOutcome.INGESTED);
        verifyNoInteractions(eventProducer);
    }

    @Test
    void aWithdrawnCbomIsNotReportedAsAnIngestedCbom() {
        when(synchronizer.tryLock(LOCK_KEY)).thenReturn(true);
        whenUpsertReturnsAFreshUuid();
        when(cbomRepository.findAssetSyncState(CBOM))
                .thenReturn(Optional.of(CbomAssetSyncState.PENDING), Optional.of(CbomAssetSyncState.PENDING),
                        Optional.of(CbomAssetSyncState.FAILED));
        CbomAssetIngestService service = service(realExtractor());
        when(stateWriter.markSynced(eq(CBOM), eq(SEEN_AT), any())).thenReturn(AssetSyncTransition.UNCHANGED);

        assertThat(service.ingest(CBOM, oneAlgorithm(), SEEN_AT, POLICY))
                .isEqualTo(CbomAssetIngestService.IngestOutcome.FAILED);
        verify(stateWriter).markSynced(eq(CBOM), eq(SEEN_AT), argThat(written -> written.size() == 1));
    }

    @Test
    void aFailedLaterBatchDoesNotMarkTheDocumentSynced() {
        when(synchronizer.tryLock(LOCK_KEY)).thenReturn(true);
        AtomicInteger writes = new AtomicInteger();
        when(assetWriter.upsertIdentity(anyString(), any(), any())).thenAnswer(call -> {
            if (writes.incrementAndGet() == 2) {
                throw new IllegalStateException("second batch failed");
            }
            return UUID.randomUUID();
        });

        assertThat(ingest(twoAlgorithms(), 1)).isEqualTo(CbomAssetIngestService.IngestOutcome.FAILED);

        verify(stateWriter).markFailed(eq(CBOM), anyString());
        verify(stateWriter, never()).markSynced(any(), any(), any());
    }

    @Test
    void reextractsOnceWithAllKnownRefutations_whenCertificateConflictsSpanBatches() {
        // given
        String firstDigest = "ab".repeat(32);
        String secondDigest = "cd".repeat(32);
        String beforeConflict = "AES-256";
        String betweenConflicts = "RSA-2048";
        JsonNode document = CbomIngestTestFixtures
                .documentOf(CbomIngestTestFixtures.algorithmWithRef(beforeConflict, "before"),
                        createCertificateWithDigest("first", firstDigest),
                        CbomIngestTestFixtures.algorithmWithRef(betweenConflicts, "between"),
                        createCertificateWithDigest("second", secondDigest));
        stubRetainedCertificateConflict(document, "first");
        stubRetainedCertificateConflict(document, "second");
        when(synchronizer.tryLock(LOCK_KEY)).thenReturn(true);
        List<String> written = new ArrayList<>();
        when(assetWriter.upsertIdentity(anyString(), any(), any())).thenAnswer(call -> {
            written.add(call.getArgument(0));
            return UUID.randomUUID();
        });
        List<Set<String>> retries = new ArrayList<>();
        List<List<String>> writesBeforeRetry = new ArrayList<>();
        CbomAssetExtractor extractor = spy(realExtractor());
        doAnswer(call -> {
            Set<String> refuted = call.getArgument(1);
            if (!refuted.isEmpty()) {
                retries.add(Set.copyOf(refuted));
                writesBeforeRetry.add(List.copyOf(written));
            }
            return call.callRealMethod();
        }).when(extractor).extract(eq(document), anySet());
        String beforeKey = keyOfComponentNamed(document, beforeConflict);
        String betweenKey = keyOfComponentNamed(document, betweenConflicts);

        // when
        CbomAssetIngestService.IngestOutcome outcome = service(extractor)
                .ingest(CBOM, document, SEEN_AT, CbomIngestTestFixtures.policy(1));

        // then
        assertThat(outcome).isEqualTo(CbomAssetIngestService.IngestOutcome.INGESTED);
        assertThat(retries).containsExactly(Set.of("sha-256:" + firstDigest, "sha-256:" + secondDigest));
        assertThat(writesBeforeRetry).containsExactly(List.of(beforeKey));
        verify(assetRepository).findUuidByIdentityKey(betweenKey);
    }

    @Test
    void usesBoundedBatches_whenRepairingCompleteAlgorithmDocument() {
        // given
        when(cbomRepository.hasPendingAssetIdentityRepair(CBOM)).thenReturn(true);
        when(synchronizer.tryLock(LOCK_KEY)).thenReturn(true);
        whenUpsertReturnsAFreshUuid();

        // when
        CbomAssetIngestService.IngestOutcome outcome = ingest(twoAlgorithms(), 1);

        // then
        assertThat(outcome).isEqualTo(CbomAssetIngestService.IngestOutcome.INGESTED);
        InOrder writes = inOrder(synchronizer, assetWriter);
        writes.verify(synchronizer).tryLock(LOCK_KEY);
        writes.verify(assetWriter).upsertIdentity(anyString(), any(), any());
        writes.verify(synchronizer).tryLock(LOCK_KEY);
        writes.verify(assetWriter).upsertIdentity(anyString(), any(), any());
    }

    @Test
    void refusesSourceWrites_whenRefutationLeavesAnUnaccountedSource() {
        // given
        String digest = "ab".repeat(32);
        JsonNode document = CbomIngestTestFixtures
                .documentOf(CbomIngestTestFixtures.algorithmWithRef("AES-256", "first"),
                        createCertificateWithDigest("certificate", digest));
        CbomAssetExtractor extractor = spy(realExtractor());
        doAnswer(call -> {
            CbomAssetExtractor.Extraction reextracted = (CbomAssetExtractor.Extraction) call.callRealMethod();
            return new CbomAssetExtractor.Extraction(reextracted.assets().subList(0, 1),
                    List.of(new CbomAssetExtractor.Skip("certificate", "cannot extract the fallback")), false, false,
                    List.of(), reextracted.headerCounts());
        }).when(extractor).extract(document, Set.of("sha-256:" + digest));
        stubRetainedCertificateConflict(document, "certificate");
        when(cbomRepository.hasPendingAssetIdentityRepair(CBOM)).thenReturn(true);
        when(synchronizer.tryLock(LOCK_KEY)).thenReturn(true);

        // when
        CbomAssetIngestService.IngestOutcome outcome = service(extractor)
                .ingest(CBOM, document, SEEN_AT, CbomIngestTestFixtures.policy(1));

        // then
        assertThat(outcome).isEqualTo(CbomAssetIngestService.IngestOutcome.FAILED);
        verify(detachService).canReconcilePartialRekey(CBOM, Set.of());
        verify(assetWriter, never()).upsertIdentity(anyString(), any(), any());
        verify(stateWriter).markFailed(eq(CBOM), anyString());
        verify(stateWriter, never()).markRefusedForContent(any(), anyString());
    }

    @Test
    void stopsWithoutReextracting_whenALaterValidationBatchCannotTakeTheCbomLock() {
        // given
        JsonNode document = CbomIngestTestFixtures
                .documentOf(createCertificateWithDigest("first", "ab".repeat(32)),
                        createCertificateWithDigest("second", "cd".repeat(32)));
        stubRetainedCertificateConflict(document, "first");
        when(synchronizer.tryLock(LOCK_KEY)).thenReturn(true, false);
        CbomAssetExtractor extractor = spy(realExtractor());

        // when
        CbomAssetIngestService.IngestOutcome outcome = service(extractor)
                .ingest(CBOM, document, SEEN_AT, CbomIngestTestFixtures.policy(1));

        // then
        assertThat(outcome).isEqualTo(CbomAssetIngestService.IngestOutcome.LOCKED_ELSEWHERE);
        verify(extractor, never()).extract(eq(document), argThat(refuted -> !refuted.isEmpty()));
        verify(assetWriter, never()).upsertIdentity(anyString(), any(), any());
        verify(stateWriter, never()).markSynced(any(), any(), any());
    }

    @Test
    void marksIngestFailed_whenEvidenceAssessmentThrows() {
        // given
        when(synchronizer.tryLock(LOCK_KEY)).thenReturn(true);
        whenUpsertReturnsAFreshUuid();
        doThrow(new IllegalStateException("assessment failed"))
                .when(detachService)
                .assessRevisionEvidence(CBOM, List.of(), POLICY.assetBatchSize());

        // when
        CbomAssetIngestService.IngestOutcome outcome = ingest(oneAlgorithm(), POLICY.assetBatchSize());

        // then
        assertThat(outcome).isEqualTo(CbomAssetIngestService.IngestOutcome.FAILED);
        verify(stateWriter).markFailed(eq(CBOM), anyString());
    }

    @Test
    void withholdsCompleteCoverage_whenExtractionSkipsAnAsset() {
        // given
        String location = "tcp://127.0.0.1:50051";
        ObjectNode document = documentDeclaringCompleteCoverage(location);
        document.withArray("components").addObject().put("type", "cryptographic-asset").put("name", "unroutable");
        when(synchronizer.tryLock(LOCK_KEY)).thenReturn(true);
        whenUpsertReturnsAFreshUuid();

        // when
        CbomAssetIngestService.IngestOutcome outcome = ingest(document, POLICY.assetBatchSize());

        // then
        assertThat(outcome).isEqualTo(CbomAssetIngestService.IngestOutcome.INGESTED);
        verify(detachService).assessRevisionEvidence(CBOM, List.of(), POLICY.assetBatchSize());
    }

    @Test
    void withholdsCompleteCoverage_whenExtractionReachesItsDepthLimit() {
        // given
        String location = "tcp://127.0.0.1:50051";
        ObjectNode document = documentDeclaringCompleteCoverage(location);
        ObjectNode parent = document;
        int nestedComponentCount = 1_100;
        for (int depth = 0; depth < nestedComponentCount; depth++) {
            parent = parent.withArray("components").addObject().put("type", "library");
        }
        when(synchronizer.tryLock(LOCK_KEY)).thenReturn(true);
        whenUpsertReturnsAFreshUuid();

        // when
        CbomAssetIngestService.IngestOutcome outcome = ingest(document, POLICY.assetBatchSize());

        // then
        assertThat(outcome).isEqualTo(CbomAssetIngestService.IngestOutcome.INGESTED);
        verify(detachService).assessRevisionEvidence(CBOM, List.of(), POLICY.assetBatchSize());
    }

    @Test
    void passesCompleteCoverageToAssessment_whenExtractionIsComplete() {
        // given
        String location = "tcp://127.0.0.1:50051";
        ObjectNode document = documentDeclaringCompleteCoverage(location);
        when(synchronizer.tryLock(LOCK_KEY)).thenReturn(true);
        whenUpsertReturnsAFreshUuid();

        // when
        CbomAssetIngestService.IngestOutcome outcome = ingest(document, POLICY.assetBatchSize());

        // then
        assertThat(outcome).isEqualTo(CbomAssetIngestService.IngestOutcome.INGESTED);
        verify(detachService).assessRevisionEvidence(CBOM, List.of(location), POLICY.assetBatchSize());
    }

    @Test
    void aNewerVersionFinishingAtTheFinalStateWriteSuppressesCbomSynced() {
        when(synchronizer.tryLock(LOCK_KEY)).thenReturn(true);
        whenUpsertReturnsAFreshUuid();
        when(cbomRepository.hasIngestedLaterVersion(CBOM)).thenReturn(false, false, false, true);
        when(detachService.withdraw(CBOM, POLICY.assetBatchSize()))
                .thenReturn(new CbomAssetDetachService.Withdrawal(1, 1, 0, true));
        CbomAssetIngestService service = service(realExtractor());
        when(stateWriter.markSynced(eq(CBOM), eq(SEEN_AT), any())).thenReturn(AssetSyncTransition.UNCHANGED);

        assertThat(service.ingest(CBOM, oneAlgorithm(), SEEN_AT, POLICY))
                .isEqualTo(CbomAssetIngestService.IngestOutcome.SUPERSEDED);

        verify(stateWriter).markSuperseded(CBOM);
    }

    /**
     * The lock is keyed on the document, not on the operation. A single key would serialize every node's ingest onto
     * one worker and throw away the document read and the extraction each loser had already paid for -- which is
     * exactly what the backlog pass's row claim exists to avoid.
     */
    @Test
    void theClusterLockIsKeyedOnTheCbomRatherThanOnTheOperation() {
        when(synchronizer.tryLock(anyString())).thenReturn(true);
        whenUpsertReturnsAFreshUuid();

        ingest(twoAlgorithms(), 100);

        verify(synchronizer).tryLock(LOCK_KEY);
        assertThat(LOCK_KEY).contains(CBOM.toString());
    }

    @Test
    void skipsSourceWrites_whenNewerRevisionCommitsDuringAliasLockWait() {
        // given
        when(synchronizer.tryLock(LOCK_KEY)).thenReturn(true);
        whenUpsertReturnsAFreshUuid();
        doAnswer(invocation -> {
            when(cbomRepository.hasIngestedLaterVersion(CBOM)).thenReturn(true);
            return null;
        }).when(synchronizer).lock(CbomLockKeys.ALIAS_DECISIONS);
        when(detachService.withdraw(CBOM, POLICY.assetBatchSize()))
                .thenReturn(new CbomAssetDetachService.Withdrawal(0, 0, 0, true));

        // when
        CbomAssetIngestService.IngestOutcome outcome = ingest(oneAlgorithm(), POLICY.assetBatchSize());

        // then
        assertThat(outcome).isEqualTo(CbomAssetIngestService.IngestOutcome.SUPERSEDED);
        verify(assetWriter, never()).upsertIdentity(anyString(), any(), any());
    }

    /**
     * The ordering the writers document and no single-threaded run can violate visibly: the advisory lock outranks
     * every {@code crypto_asset} row lock, so an ingest that took a row lock first could deadlock against a concurrent
     * alias decision. Asserted here because a database would show it only as an intermittent failure.
     */
    @Test
    void theAliasLockIsTakenBeforeTheFirstAssetRowLock() {
        when(synchronizer.tryLock(anyString())).thenReturn(true);
        whenUpsertReturnsAFreshUuid();

        ingest(twoAlgorithms(), 100);

        InOrder order = inOrder(synchronizer, assetWriter);
        order.verify(synchronizer).lock(CbomLockKeys.ALIAS_DECISIONS);
        order.verify(assetWriter, atLeastOnce()).upsertIdentity(anyString(), any(), any());
    }

    /**
     * The counts describe the document's components, which a repeated {@code bom-ref} does not change. Two components
     * that fold into one asset are still two.
     */
    @Test
    void theRecountedHeaderIsWrittenEvenForADocumentRefusedForItsContent() {
        CbomAssetIngestService.IngestOutcome outcome = ingest(twoAlgorithmsSharingARef(), 100);

        assertThat(outcome).isEqualTo(CbomAssetIngestService.IngestOutcome.REFUSED);
        verify(headerCountsWriter).replace(CBOM, new CbomHeaderCounts(2, 0, 0, 0, 2));
    }

    /**
     * A recount that could not be stored fails the unit rather than being survived: a row that went on to read
     * {@code SYNCED} is never ingested again, so the shallow feed count would stand for ever.
     */
    @Test
    void aRecountThatCannotBeStoredFailsTheDocumentBeforeAnyAssetIsWritten() {
        doThrow(new IllegalStateException("connection lost")).when(headerCountsWriter).replace(any(), any());

        CbomAssetIngestService.IngestOutcome outcome = ingest(twoAlgorithms(), 100);

        assertThat(outcome).isEqualTo(CbomAssetIngestService.IngestOutcome.FAILED);
        verify(stateWriter).markFailed(eq(CBOM), contains("recounted CBOM asset counts"));
        verify(assetWriter, never()).upsertIdentity(anyString(), any(), any());
        verify(stateWriter, never()).markSynced(any(), any(), any());
    }

    /**
     * The reference pass is a batch of its own and takes the same lock: another node taking it in the gap after the
     * last asset batch leaves the unit owed, exactly as a batch that found the lock taken does.
     */
    @Test
    void theReferencePassFindingTheLockTakenLeavesTheUnitOwed() {
        when(cbomRepository.findAssetSyncState(CBOM)).thenReturn(Optional.of(CbomAssetSyncState.PENDING));
        when(synchronizer.tryLock(anyString())).thenReturn(true, false);
        whenUpsertReturnsAFreshUuid();

        CbomAssetIngestService.IngestOutcome outcome = ingest(oneCertificate(), 100);

        assertThat(outcome).isEqualTo(CbomAssetIngestService.IngestOutcome.LOCKED_ELSEWHERE);
        verify(synchronizer, times(2)).tryLock(LOCK_KEY);
        verify(stateWriter).releaseClaim(CBOM, CbomAssetSyncState.PENDING);
        verify(stateWriter, never()).markSynced(any(), any(), any());
    }

    @Test
    void theReferencePassFindingTheCbomDeletedStopsTheUnit() {
        when(synchronizer.tryLock(anyString())).thenReturn(true);
        whenUpsertReturnsAFreshUuid();
        CbomAssetIngestService service = service(realExtractor());
        when(cbomRepository.existsById(CBOM)).thenReturn(true, false);

        CbomAssetIngestService.IngestOutcome outcome = service.ingest(CBOM, oneCertificate(), SEEN_AT, POLICY);

        assertThat(outcome).isEqualTo(CbomAssetIngestService.IngestOutcome.DELETED);
        verify(referenceWriter, never()).replaceReferences(any(), any(), any(), any());
        verify(stateWriter, never()).markSynced(any(), any(), any());
    }

    @Test
    void assetsAreCommittedInBatchesOfTheConfiguredSize() {
        when(synchronizer.tryLock(anyString())).thenReturn(true);
        whenUpsertReturnsAFreshUuid();

        ingest(twoAlgorithms(), 1);

        // One lock acquisition per batch transaction, so two assets at a batch size of one is two transactions.
        verify(synchronizer, times(2)).tryLock(LOCK_KEY);
    }

    /**
     * The claim goes back. Left {@code IN_PROGRESS}, the row drops out of the pending list and into the retry list,
     * where it waits out {@code cbomSyncIngestRetryAfterSeconds} -- a whole run skipped over work no node is doing.
     */
    @Test
    void aContendedClusterLockGivesTheClaimBackAndLeavesTheCbomOwingAnIngest() {
        when(cbomRepository.findAssetSyncState(CBOM)).thenReturn(Optional.of(CbomAssetSyncState.PENDING));
        when(synchronizer.tryLock(anyString())).thenReturn(false);

        CbomAssetIngestService.IngestOutcome outcome = ingest(twoAlgorithms(), 100);

        assertThat(outcome).isEqualTo(CbomAssetIngestService.IngestOutcome.LOCKED_ELSEWHERE);
        verify(stateWriter).releaseClaim(CBOM, CbomAssetSyncState.PENDING);
        verify(assetWriter, never()).upsertIdentity(anyString(), any(), any());
        verify(stateWriter, never()).markSynced(any(), any(), any());
        verify(stateWriter, never()).markFailed(any(), anyString());
    }

    /**
     * A document with no usable scope is refused rather than ingested: with nothing refuted a fabricated digest is
     * trusted and every certificate's public-key slot empties, and both merge rows that are not the same asset. An
     * over-merge needs a re-key to undo; a refusal is retried.
     */
    @Test
    void aDocumentWhoseScopeCouldNotBeBuiltIsRefusedWithoutWritingAnything() {
        CbomAssetExtractor extractor = mock(CbomAssetExtractor.class);
        when(extractor.extract(any(JsonNode.class)))
                .thenReturn(new CbomAssetExtractor.Extraction(List.of(), List.of(), false, true, List.of(),
                        CbomHeaderCounts.ZERO));

        CbomAssetIngestService.IngestOutcome outcome = service(extractor)
                .ingest(CBOM, twoAlgorithms(), SEEN_AT, POLICY);

        assertThat(outcome).isEqualTo(CbomAssetIngestService.IngestOutcome.REFUSED);
        verify(assetWriter, never()).upsertIdentity(anyString(), any(), any());
        ArgumentCaptor<String> reason = ArgumentCaptor.forClass(String.class);
        verify(stateWriter).markRefusedForContent(eq(CBOM), reason.capture());
        assertThat(reason.getValue()).contains("cross-component scope");
    }

    /**
     * The failure is recorded even though the transaction carrying the write rolled back, and what it records is text
     * this platform shaped -- never the driver's, whose DETAIL line carries the failing row and with it the identity
     * key. The exception carries no {@code ConstraintViolationException} cause, so this pins the fallback rather than
     * the constraint mapping.
     */
    @Test
    void aRefusedWriteLeavesTheCbomFailedWithTextNoDriverWrote() {
        when(synchronizer.tryLock(anyString())).thenReturn(true);
        when(assetWriter.upsertIdentity(anyString(), any(), any()))
                .thenThrow(new DataIntegrityViolationException(
                        "ERROR: duplicate key value violates unique constraint \"crypto_asset_identity_key_key\" "
                                + "DETAIL: Key (identity_key)=(ALG|AES|256||||) already exists."));

        CbomAssetIngestService.IngestOutcome outcome = ingest(twoAlgorithms(), 100);

        assertThat(outcome).isEqualTo(CbomAssetIngestService.IngestOutcome.FAILED);
        ArgumentCaptor<String> reason = ArgumentCaptor.forClass(String.class);
        verify(stateWriter).markFailed(eq(CBOM), reason.capture());
        assertThat(reason.getValue()).doesNotContain("identity_key").doesNotContain("DETAIL");
        verify(stateWriter, never()).markSynced(any(), any(), any());
    }

    /**
     * Most of what the write phase throws is not a constraint violation, and reporting it as one tells the operator
     * something false about a failure several of them could act on -- an alias already merging the asset above all. The
     * inventory's own writers shape that text for an operator, so it is passed through as they wrote it.
     */
    @Test
    void aWriterRefusalKeepsTheSentenceTheWriterShaped() {
        when(synchronizer.tryLock(anyString())).thenReturn(true);
        when(assetWriter.upsertIdentity(anyString(), any(), any()))
                .thenThrow(new ValidationException(
                        ValidationError.create("An alias already merges this cryptographic asset into another one.")));

        ingest(twoAlgorithms(), 100);

        ArgumentCaptor<String> reason = ArgumentCaptor.forClass(String.class);
        verify(stateWriter).markFailed(eq(CBOM), reason.capture());
        assertThat(reason.getValue()).contains("An alias already merges this cryptographic asset");
        assertThat(reason.getValue()).doesNotContain("would violate a database constraint");
    }

    /**
     * The verdict is evaluated against the row the merge elected, not against the document being ingested: an asset
     * several CBOMs report has one payload, and it is not whichever document arrived last. Read through a native
     * projection, so a persistence context spanning two of the ingest's batch transactions -- which is what
     * {@code open-in-view} produces on the REST sync path -- cannot serve the row from before the merge.
     */
    @Test
    void theVerdictIsStampedFromTheMergedRowRatherThanTheDocument() {
        when(synchronizer.tryLock(anyString())).thenReturn(true);
        UUID assetUuid = UUID.randomUUID();
        when(assetWriter.upsertIdentity(anyString(), any(), any())).thenReturn(assetUuid);
        when(assetRepository.verdictRowsByUuids(any())).thenReturn(List.of(mergedRsaRow(assetUuid)));

        ingest(oneAlgorithm(), 100);

        verify(assetRepository, never()).findById(any());
        verify(assetWriter, times(1)).applyPqcVerdict(eq(mergedRsaRow(assetUuid)), any(PqcDecision.class), any());
    }

    /**
     * A verdict write failure must not fail the asset batch. The row stays stale for the sweep, while the CBOM can
     * finish ingesting.
     */
    @Test
    void anUnevaluableAssetDoesNotFailTheDocument() {
        when(synchronizer.tryLock(anyString())).thenReturn(true);
        UUID assetUuid = UUID.randomUUID();
        when(assetWriter.upsertIdentity(anyString(), any(), any())).thenReturn(assetUuid);
        when(assetRepository.verdictRowsByUuids(any())).thenReturn(List.of(mergedRsaRow(assetUuid)));
        doThrowFromVerdictStamp();

        CbomAssetIngestService.IngestOutcome outcome = ingest(oneAlgorithm(), 100);

        assertThat(outcome).isEqualTo(CbomAssetIngestService.IngestOutcome.INGESTED);
        verify(stateWriter).markSynced(eq(CBOM), eq(SEEN_AT), argThat(written -> written.size() == 1));
        verify(stateWriter, never()).markFailed(any(), anyString());
    }

    @Test
    void anEvaluationFailureRecordsAnUnknownVerdictForTheNewAsset() {
        when(synchronizer.tryLock(anyString())).thenReturn(true);
        UUID assetUuid = UUID.randomUUID();
        when(assetWriter.upsertIdentity(anyString(), any(), any())).thenReturn(assetUuid);
        when(assetRepository.verdictRowsByUuids(any())).thenReturn(List.of(mergedRsaRow(assetUuid)));
        PqcEvaluator failingEvaluator = mock(PqcEvaluator.class);
        when(failingEvaluator.fromStoredRow(any(), any())).thenThrow(new IllegalStateException("evaluation failed"));

        CbomAssetIngestService.IngestOutcome outcome = service(realExtractor(), failingEvaluator)
                .ingest(CBOM, oneAlgorithm(), SEEN_AT, POLICY);

        assertThat(outcome).isEqualTo(CbomAssetIngestService.IngestOutcome.INGESTED);
        verify(assetWriter).applyPqcVerdict(eq(mergedRsaRow(assetUuid)), eq(PqcDecision.evaluationFailed()), any());
    }

    /**
     * Supersede is what makes the inventory say what the newest version of each URN says. Every version keeps its own
     * {@code cbom} row, so the earlier one has to be withdrawn explicitly -- and after the new version's sources are
     * written, so that a run dying in between overstates a count rather than losing the asset.
     */
    @Test
    void withdrawsEarlierVersionsAfterWritingSources_whenNewRevisionSupersedesThem() {
        // given
        when(synchronizer.tryLock(anyString())).thenReturn(true);
        whenUpsertReturnsAFreshUuid();
        UUID earlier = UUID.randomUUID();
        when(cbomRepository.findSupersededVersionUuids(CBOM)).thenReturn(List.of(earlier));
        when(detachService.withdrawSuperseded(earlier, CBOM, POLICY.assetBatchSize()))
                .thenReturn(new CbomAssetDetachService.Withdrawal(2, 1, 0, true));

        // when
        CbomAssetIngestService.IngestOutcome outcome = ingest(twoAlgorithms(), 100);

        // then
        assertThat(outcome).isEqualTo(CbomAssetIngestService.IngestOutcome.INGESTED);
        InOrder order = inOrder(sourceWriter, detachService, stateWriter);
        order.verify(sourceWriter, atLeastOnce()).upsertSource(any(), eq(CBOM), any(), any(), any(), any());
        order.verify(detachService).withdrawSuperseded(earlier, CBOM, POLICY.assetBatchSize());
        order.verify(stateWriter).markSynced(eq(CBOM), eq(SEEN_AT), argThat(written -> written.size() == 2));
    }

    /**
     * The ordinary supersession path, which is the one that actually runs: v1 was ingested and reads SYNCED, so it is
     * on neither work list and {@code supersede(v1)} never runs for it. Nothing else would ever clear its report, and a
     * report left beside a revision that now sources nothing describes assets it no longer contributes.
     */
    @Test
    void clearsEarlierRevisionReport_whenWithdrawalCompletes() {
        // given
        when(synchronizer.tryLock(anyString())).thenReturn(true);
        whenUpsertReturnsAFreshUuid();
        UUID earlier = UUID.randomUUID();
        when(cbomRepository.findSupersededVersionUuids(CBOM)).thenReturn(List.of(earlier));
        when(detachService.withdrawSuperseded(earlier, CBOM, POLICY.assetBatchSize()))
                .thenReturn(new CbomAssetDetachService.Withdrawal(2, 1, 0, true));

        // when
        CbomAssetIngestService.IngestOutcome outcome = ingest(twoAlgorithms(), 100);

        // then
        assertThat(outcome).isEqualTo(CbomAssetIngestService.IngestOutcome.INGESTED);
        verify(findingWriter).clear(earlier);
    }

    /**
     * And not before the withdrawal is complete: a withdrawal another node took the lock for leaves the earlier
     * revision's links in place, so its report still describes them.
     */
    @Test
    void keepsEarlierRevisionReport_whenWithdrawalIsContended() {
        // given
        when(cbomRepository.findAssetSyncState(CBOM)).thenReturn(Optional.of(CbomAssetSyncState.PENDING));
        when(synchronizer.tryLock(anyString())).thenReturn(true);
        whenUpsertReturnsAFreshUuid();
        UUID earlier = UUID.randomUUID();
        when(cbomRepository.findSupersededVersionUuids(CBOM)).thenReturn(List.of(earlier));
        when(detachService.withdrawSuperseded(earlier, CBOM, POLICY.assetBatchSize()))
                .thenReturn(new CbomAssetDetachService.Withdrawal(0, 0, 0, false));

        // when
        ingest(twoAlgorithms(), 100);

        // then
        verify(findingWriter, never()).clear(earlier);
    }

    /**
     * A withdrawal another node took the lock for leaves the whole unit owed: the CBOM is not marked synced, so the
     * next run redoes it -- upserts included, which are idempotent -- rather than leaving one asset sourced by two
     * revisions of the same document.
     */
    @Test
    void releasesSyncClaim_whenWithdrawalIsContended() {
        // given
        when(cbomRepository.findAssetSyncState(CBOM)).thenReturn(Optional.of(CbomAssetSyncState.PENDING));
        when(synchronizer.tryLock(anyString())).thenReturn(true);
        whenUpsertReturnsAFreshUuid();
        UUID earlier = UUID.randomUUID();
        when(cbomRepository.findSupersededVersionUuids(CBOM)).thenReturn(List.of(earlier));
        when(detachService.withdrawSuperseded(earlier, CBOM, POLICY.assetBatchSize()))
                .thenReturn(new CbomAssetDetachService.Withdrawal(0, 0, 0, false));

        // when
        CbomAssetIngestService.IngestOutcome outcome = ingest(twoAlgorithms(), 100);

        // then
        assertThat(outcome).isEqualTo(CbomAssetIngestService.IngestOutcome.LOCKED_ELSEWHERE);
        verify(stateWriter, never()).markSynced(any(), any(), any());
        verify(stateWriter, never()).markFailed(any(), anyString());
        // The claim goes back, as it does when a batch finds the lock taken: the whole unit is owed again.
        verify(stateWriter).releaseClaim(CBOM, CbomAssetSyncState.PENDING);
    }

    /**
     * Two components reporting the same algorithm are one source row, and the arbiter's {@code DO UPDATE} assigns
     * rather than accumulates on a {@code last_seen_at} tie -- which every component of one document is. Written one at
     * a time the last component would replace the first's payload and count; folded here they add up.
     */
    @Test
    void writesOneSource_whenComponentsShareAnAsset() {
        // given
        when(synchronizer.tryLock(anyString())).thenReturn(true);
        whenUpsertReturnsAFreshUuid();

        // when
        ingest(theSameAlgorithmTwice(), 100);

        // then
        ArgumentCaptor<SourceObservation> observation = ArgumentCaptor.forClass(SourceObservation.class);
        verify(sourceWriter, times(1)).upsertSource(any(), eq(CBOM), any(), observation.capture(), any(), eq(SEEN_AT));
        verify(assetWriter, times(1)).upsertIdentity(anyString(), any(), any());
        assertThat(observation.getValue().reportedOccurrences()).isEqualTo(2);
        assertThat(observation.getValue().occurrences()).hasSize(2);
    }

    /** The refs travel with the asset to its source row, folded per asset: they are what the CBOM page links by. */
    @Test
    @SuppressWarnings("unchecked")
    void writesFoldedBomRefs_whenComponentsShareAnAsset() {
        // given
        when(synchronizer.tryLock(LOCK_KEY)).thenReturn(true);
        whenUpsertReturnsAFreshUuid();

        // when
        ingest(CbomIngestTestFixtures
                .documentOf(CbomIngestTestFixtures.algorithmWithRef("AES-256", "crypto/aes"),
                        CbomIngestTestFixtures.algorithmWithRef("RSA-2048", "crypto/rsa"),
                        CbomIngestTestFixtures.algorithmWithRef("AES-256", "crypto/aes-again")),
                100);

        // then
        ArgumentCaptor<List<String>> refs = ArgumentCaptor.forClass(List.class);
        verify(sourceWriter, times(2)).upsertSource(any(), eq(CBOM), any(), any(), refs.capture(), eq(SEEN_AT));
        assertThat(refs.getAllValues())
                .containsExactlyInAnyOrder(List.of("crypto/aes", "crypto/aes-again"), List.of("crypto/rsa"));
    }

    /**
     * The row keeps only the refs it can store, and a reference still resolves through every ref the document defines:
     * a certificate naming its signature algorithm by a ref too long to store finds that algorithm all the same. Each
     * asset gets its own uuid, so a reference resolved to any other asset fails here.
     */
    @Test
    @SuppressWarnings("unchecked")
    void resolvesReference_whenBomRefExceedsStorageLimit() {
        // given
        when(synchronizer.tryLock(anyString())).thenReturn(true);
        final Map<String, UUID> uuidByKey = new HashMap<>();
        when(assetWriter.upsertIdentity(anyString(), any(), any()))
                .thenAnswer(call -> uuidByKey.computeIfAbsent(call.getArgument(0), key -> UUID.randomUUID()));
        when(assetRepository.findUuidByIdentityKey(anyString()))
                .thenAnswer(call -> Optional.ofNullable(uuidByKey.get(call.<String>getArgument(0))));
        final String tooLong = "a".repeat(CbomAssetExtractor.ExtractedAsset.MAX_BOM_REF_LENGTH + 1);
        final JsonNode document = CbomIngestTestFixtures
                .documentOf(CbomIngestTestFixtures.algorithmWithRef("SHA256withRSA", tooLong),
                        certificateSignedWith(tooLong));

        // when
        ingest(document, 100);

        // then
        final UUID algorithm = uuidByKey.get(keyOfComponentNamed(document, "SHA256withRSA"));
        final UUID certificate = uuidByKey.get(keyOfComponentNamed(document, "example.com"));
        assertThat(algorithm).isNotNull().isNotEqualTo(certificate);
        ArgumentCaptor<List<String>> refs = ArgumentCaptor.forClass(List.class);
        verify(sourceWriter, times(2)).upsertSource(any(), eq(CBOM), any(), any(), refs.capture(), eq(SEEN_AT));
        assertThat(refs.getAllValues()).containsExactlyInAnyOrder(List.of(), List.of("cert"));
        ArgumentCaptor<List<ResolvedAssetReference>> resolved = ArgumentCaptor.forClass(List.class);
        verify(referenceWriter).replaceReferences(eq(certificate), eq(CBOM), eq(SEEN_AT), resolved.capture());
        assertThat(resolved.getValue())
                .filteredOn(reference -> reference.kind() == CryptoAssetReferenceKind.SIGNATURE_ALGORITHM)
                .singleElement()
                .satisfies(reference -> assertThat(reference.targetAssetUuid()).isEqualTo(algorithm));
    }

    /**
     * The switch is checked inside the unit of work, not only by its callers: both passes return before reaching it
     * when it is off, and this is what makes "nothing is written" a property of every caller rather than of the two
     * that remember to ask. The row is left exactly as it was found, so turning the switch back on resumes.
     */
    @Test
    void ingestWritesNothingWhenTheKillSwitchIsOff() {
        CbomAssetIngestService.IngestOutcome outcome = new CbomAssetIngestService(realExtractor(), assetWriter,
                sourceWriter, referenceWriter, detachService, stateWriter, findingWriter, headerCountsWriter,
                cbomRepository, assetRepository, new PqcEvaluator(new AssetNormalizer(IdentityTables.load())),
                new PqcReferenceReader(mock(CryptoAssetReferenceRepository.class)), synchronizer,
                new TransactionHandler(), AfterCommitFixtures.afterCommit(), eventProducer, new SimpleMeterRegistry())
                .ingest(CBOM, twoAlgorithms(), SEEN_AT, CbomIngestTestFixtures.policyWithIngestDisabled());

        assertThat(outcome).isEqualTo(CbomAssetIngestService.IngestOutcome.DISABLED);
        verify(stateWriter, never()).markInProgress(any());
        verify(assetWriter, never()).upsertIdentity(anyString(), any(), any());
        verify(synchronizer, never()).tryLock(anyString());
    }

    /**
     * A revision an <em>ingested</em> later one supersedes is never extracted, takes no claim, and is settled without a
     * sync time of its own.
     */
    @Test
    void aSupersededVersionIsNotExtracted() {
        when(cbomRepository.hasIngestedLaterVersion(CBOM)).thenReturn(true);
        when(detachService.withdraw(CBOM, POLICY.assetBatchSize()))
                .thenReturn(CbomAssetDetachService.Withdrawal.NOTHING);
        CbomAssetExtractor extractor = mock(CbomAssetExtractor.class);

        CbomAssetIngestService.IngestOutcome outcome = service(extractor)
                .ingest(CBOM, twoAlgorithms(), SEEN_AT, POLICY);

        assertThat(outcome).isEqualTo(CbomAssetIngestService.IngestOutcome.SUPERSEDED);
        verify(extractor, never()).extract(any(JsonNode.class));
        verify(assetWriter, never()).upsertIdentity(anyString(), any(), any());
        verify(stateWriter, never()).markInProgress(any());
        verify(stateWriter).markSuperseded(CBOM);
        verify(stateWriter, never()).markSynced(any(), any(), any());
    }

    /**
     * A later row that has not itself been ingested is not a supersession. After the upgrade that introduced the state
     * column every pre-existing row is PENDING, so a serial's revisions are commonly all unsynced at once; writing the
     * older one off against a newer row whose document may never be readable would leave the URN contributing nothing
     * at all, and nothing ever moves a SYNCED row back onto a work list.
     */
    @Test
    void aLaterVersionThatHasNotItselfBeenIngestedSupersedesNothing() {
        when(cbomRepository.hasIngestedLaterVersion(CBOM)).thenReturn(false);
        when(synchronizer.tryLock(anyString())).thenReturn(true);
        whenUpsertReturnsAFreshUuid();

        CbomAssetIngestService.IngestOutcome outcome = ingest(twoAlgorithms(), 100);

        assertThat(outcome).isEqualTo(CbomAssetIngestService.IngestOutcome.INGESTED);
        verify(assetWriter, atLeastOnce()).upsertIdentity(anyString(), any(), any());
    }

    /**
     * The supersede check is re-read under the cluster lock, because that lock is released at every batch commit. In
     * the gap a newer revision can be stored, ingested, and withdraw everything written so far; resuming would
     * re-attach a superseded revision's links to assets the newer one now owns, permanently -- the newer row is SYNCED
     * and never looks again.
     */
    @Test
    void aVersionOvertakenBetweenBatchesAbandonsTheRestAndGivesBackWhatItWrote() {
        when(cbomRepository.findAssetSyncState(CBOM)).thenReturn(Optional.of(CbomAssetSyncState.PENDING));
        when(synchronizer.tryLock(anyString())).thenReturn(true);
        whenUpsertReturnsAFreshUuid();
        // False at entry, true by the second batch: a newer revision landed in the gap between the two commits.
        when(cbomRepository.hasIngestedLaterVersion(CBOM)).thenReturn(false, false, true);
        // The withdrawal walks at the batch size this ingest was given, not at the production default.
        when(detachService.withdraw(CBOM, 1)).thenReturn(new CbomAssetDetachService.Withdrawal(1, 1, 0, true));

        CbomAssetIngestService.IngestOutcome outcome = ingest(twoAlgorithms(), 1);

        assertThat(outcome).isEqualTo(CbomAssetIngestService.IngestOutcome.SUPERSEDED);
        // What the first batch wrote is given back rather than stranded: nothing else would ever withdraw it, since
        // the withdrawal half of supersession only runs from the ingesting version.
        verify(detachService).withdraw(CBOM, 1);
        verify(stateWriter).markSuperseded(CBOM);
        verify(stateWriter, never()).markSynced(any(), any(), any());
    }

    /** A withdrawal of its own contribution that another node holds the lock for leaves the row owing the unit. */
    @Test
    void aSupersededVersionWhoseOwnWithdrawalIsContendedIsNotWrittenOff() {
        when(cbomRepository.hasIngestedLaterVersion(CBOM)).thenReturn(true);
        when(cbomRepository.findAssetSyncState(CBOM)).thenReturn(Optional.of(CbomAssetSyncState.FAILED));
        when(detachService.withdraw(CBOM, POLICY.assetBatchSize()))
                .thenReturn(new CbomAssetDetachService.Withdrawal(1, 0, 0, false));

        CbomAssetIngestService.IngestOutcome outcome = service(mock(CbomAssetExtractor.class))
                .ingest(CBOM, twoAlgorithms(), SEEN_AT, POLICY);

        assertThat(outcome).isEqualTo(CbomAssetIngestService.IngestOutcome.LOCKED_ELSEWHERE);
        verify(stateWriter, never()).markSuperseded(any());
        verify(stateWriter).releaseClaim(CBOM, CbomAssetSyncState.FAILED);
    }

    /**
     * A CBOM deleted while its assets were being ingested stops the ingest instead of sourcing a header that is gone.
     *
     * <p>
     * The lock is released at every batch commit, and the deletion takes it to withdraw the inventory and remove the
     * header. Resuming would insert {@code crypto_asset_source} rows against a {@code cbom_uuid} that no longer exists:
     * a foreign-key violation, a noisy failed document, and a {@code markFailed} that updates no row because there is
     * no row. The probe sits next to the supersession re-read, which is there for the same reason.
     */
    @Test
    void aCbomDeletedBetweenTwoBatchesStopsTheIngestRatherThanSourcingAMissingHeader() {
        when(cbomRepository.hasIngestedLaterVersion(CBOM)).thenReturn(false);
        when(synchronizer.tryLock(anyString())).thenReturn(true);
        whenUpsertReturnsAFreshUuid();
        CbomAssetIngestService service = service(realExtractor());
        when(cbomRepository.existsById(CBOM)).thenReturn(true, false);

        CbomAssetIngestService.IngestOutcome outcome = service
                .ingest(CBOM, twoAlgorithms(), SEEN_AT, CbomIngestTestFixtures.policy(1));

        assertThat(outcome).isEqualTo(CbomAssetIngestService.IngestOutcome.DELETED);
        verify(stateWriter, never()).markSynced(any(), any(), any());
    }

    /**
     * CycloneDX requires {@code bom-ref} to be unique, so a document that repeats one is invalid input. Neither reading
     * of a repeat is safe -- first-one-wins lets document order decide a key, and resolving to nothing empties a slot
     * -- so the document is refused whole, with the repeat named for its producer.
     */
    @Test
    void aDocumentThatRepeatsABomRefIsRefusedAndTheRepeatIsNamed() {
        CbomAssetIngestService.IngestOutcome outcome = ingest(twoAlgorithmsSharingARef(), 100);

        assertThat(outcome).isEqualTo(CbomAssetIngestService.IngestOutcome.REFUSED);
        verify(assetWriter, never()).upsertIdentity(anyString(), any(), any());
        ArgumentCaptor<String> reason = ArgumentCaptor.forClass(String.class);
        verify(stateWriter).markRefusedForContent(eq(CBOM), reason.capture());
        assertThat(reason.getValue()).contains("1 bom-ref value more than once");
        verify(findingWriter)
                .record(eq(CBOM), eq("FINDING"), eq(null), contains("bom-ref dup is defined more than once"), eq(1),
                        any());
    }

    /**
     * And the refusal is counted, which is what eventually takes the row off the retry list. The extraction is a pure
     * function of the document, so without a count the backlog re-read it over HTTP, re-extracted it and re-refused it
     * every run for ever, spending one of {@code cbomSyncMaxIngestDocuments} slots each time.
     */
    @Test
    void aRefusalTheDocumentEarnedIsCountedAgainstTheIngestsBound() {
        ingest(twoAlgorithmsSharingARef(), 100);

        verify(stateWriter).markRefusedForContent(eq(CBOM), anyString());
        verify(stateWriter, never()).markFailed(any(), anyString());
    }

    /**
     * The other half of that rule. A document the extractor could not read at all may have failed for a reason of the
     * moment -- a connection, a lock, memory -- so it keeps being retried exactly as it always was.
     */
    @Test
    void aFailureThatIsNotTheDocumentsFaultIsNotCountedAgainstTheBound() {
        CbomAssetExtractor extractor = mock(CbomAssetExtractor.class);
        when(extractor.extract(any(JsonNode.class))).thenThrow(new IllegalStateException("unreadable"));

        service(extractor).ingest(CBOM, twoAlgorithms(), SEEN_AT, POLICY);

        verify(stateWriter).markFailed(eq(CBOM), anyString());
        verify(stateWriter, never()).markRefusedForContent(any(), anyString());
    }

    /** Two repeats, so the reason's plural arm is read rather than assumed. */
    @Test
    void aDocumentThatRepeatsTwoBomRefsSaysSoInThePlural() {
        CbomAssetIngestService.IngestOutcome outcome = ingest(twoAlgorithmsSharingTwoRefs(), 100);

        assertThat(outcome).isEqualTo(CbomAssetIngestService.IngestOutcome.REFUSED);
        ArgumentCaptor<String> reason = ArgumentCaptor.forClass(String.class);
        verify(stateWriter).markRefusedForContent(eq(CBOM), reason.capture());
        assertThat(reason.getValue()).contains("2 bom-ref values more than once");
    }

    /**
     * CycloneDX scopes {@code bom-ref} uniqueness to the whole document, and {@code metadata.component} defines one.
     * The component index is built from {@code components[]} alone, so this repeat resolves perfectly well -- and was
     * ingested in silence until the refusal took its own, wider reading.
     */
    @Test
    void aBomRefRepeatedBetweenMetadataAndAComponentIsRefusedToo() {
        CbomAssetIngestService.IngestOutcome outcome = ingest(anAlgorithmSharingTheMetadataRef(), 100);

        assertThat(outcome).isEqualTo(CbomAssetIngestService.IngestOutcome.REFUSED);
        verify(assetWriter, never()).upsertIdentity(anyString(), any(), any());
        verify(findingWriter)
                .record(eq(CBOM), eq("FINDING"), eq(null), contains("bom-ref app is defined more than once"), eq(1),
                        any());
    }

    /**
     * The report is replaced, not appended to: a re-ingest read the whole document again, so a finding the current
     * document no longer raises must not survive as a complaint about it.
     */
    @Test
    void theReportReplacesWhatThePreviousRunSaid() {
        when(synchronizer.tryLock(anyString())).thenReturn(true);
        whenUpsertReturnsAFreshUuid();

        ingest(twoAlgorithms(), 100);

        verify(findingWriter).clear(CBOM);
    }

    /**
     * Nothing above this service wraps its call -- neither {@code CbomServiceImpl.store} nor {@code ingestOnePending}
     * -- so a report write that escaped would abandon the rest of the run and strand this CBOM at IN_PROGRESS until its
     * retry window expired. One document's report costs one document.
     */
    @Test
    void aReportThatCannotBeStoredCostsTheDocumentAndNotTheRun() {
        doThrow(new DataIntegrityViolationException("ERROR: index row size 3000 exceeds btree version 4 maximum 2704"))
                .when(findingWriter)
                .clear(CBOM);

        CbomAssetIngestService.IngestOutcome outcome = ingest(twoAlgorithms(), 100);

        assertThat(outcome).isEqualTo(CbomAssetIngestService.IngestOutcome.FAILED);
        verify(assetWriter, never()).upsertIdentity(anyString(), any(), any());
        ArgumentCaptor<String> reason = ArgumentCaptor.forClass(String.class);
        verify(stateWriter).markFailed(eq(CBOM), reason.capture());
        assertThat(reason.getValue()).doesNotContain("btree").doesNotContain("index row size");
    }

    /**
     * A version refused for a repeated bom-ref carries findings saying so. Once a later version owns the URN this row
     * reports SYNCED, and findings left beside that state describe an attempt whose outcome no longer stands.
     */
    @Test
    void aSupersededVersionsReportGoesWithIt() {
        when(cbomRepository.hasIngestedLaterVersion(CBOM)).thenReturn(true);
        when(detachService.withdraw(CBOM, POLICY.assetBatchSize()))
                .thenReturn(CbomAssetDetachService.Withdrawal.NOTHING);

        CbomAssetIngestService.IngestOutcome outcome = service(mock(CbomAssetExtractor.class))
                .ingest(CBOM, twoAlgorithms(), SEEN_AT, POLICY);

        assertThat(outcome).isEqualTo(CbomAssetIngestService.IngestOutcome.SUPERSEDED);
        verify(findingWriter).clear(CBOM);
        verify(findingWriter, never()).record(any(), anyString(), any(), anyString(), anyInt(), any());
    }

    /**
     * Dropping the report must not cost the outcome. The row's state is the answer the run was called for; stale
     * findings beside a correct state are worth less than losing it, so the clear swallows its own failure.
     */
    @Test
    void aReportThatCannotBeClearedStillLeavesTheVersionSuperseded() {
        when(cbomRepository.hasIngestedLaterVersion(CBOM)).thenReturn(true);
        when(detachService.withdraw(CBOM, POLICY.assetBatchSize()))
                .thenReturn(CbomAssetDetachService.Withdrawal.NOTHING);
        doThrow(new IllegalStateException("the report could not be cleared")).when(findingWriter).clear(CBOM);

        CbomAssetIngestService.IngestOutcome outcome = service(mock(CbomAssetExtractor.class))
                .ingest(CBOM, twoAlgorithms(), SEEN_AT, POLICY);

        assertThat(outcome).isEqualTo(CbomAssetIngestService.IngestOutcome.SUPERSEDED);
        verify(stateWriter).markSuperseded(CBOM);
    }

    /**
     * A document that could not be extracted at all produces no report of its own, so it has to drop the last
     * attempt's: findings from a read that worked would otherwise stand beside a state saying the document could not be
     * read.
     */
    @Test
    void aDocumentThatCannotBeExtractedDropsTheLastAttemptsReport() {
        CbomAssetExtractor extractor = mock(CbomAssetExtractor.class);
        when(extractor.extract(any(JsonNode.class))).thenThrow(new IllegalStateException("unreadable"));

        CbomAssetIngestService.IngestOutcome outcome = service(extractor)
                .ingest(CBOM, twoAlgorithms(), SEEN_AT, POLICY);

        assertThat(outcome).isEqualTo(CbomAssetIngestService.IngestOutcome.REFUSED);
        verify(findingWriter).clear(CBOM);
        verify(findingWriter, never()).record(any(), anyString(), any(), anyString(), anyInt(), any());
    }

    // ---------------------------------------------------------------- fixtures

    private CbomAssetIngestService.IngestOutcome ingest(JsonNode document, int batchSize) {
        return service(realExtractor()).ingest(CBOM, document, SEEN_AT, CbomIngestTestFixtures.policy(batchSize));
    }

    private CbomAssetIngestService service(CbomAssetExtractor extractor) {
        return service(extractor, new PqcEvaluator(new AssetNormalizer(IdentityTables.load())));
    }

    private CbomAssetIngestService service(CbomAssetExtractor extractor, PqcEvaluator evaluator) {
        // The header is there unless a test says otherwise: every batch re-reads it under the lock, because a deletion
        // can remove it in the gap between two batch commits.
        when(cbomRepository.existsById(CBOM)).thenReturn(true);
        when(stateWriter.markInProgress(CBOM)).thenReturn(1);
        when(stateWriter.markSynced(eq(CBOM), eq(SEEN_AT), any())).thenReturn(AssetSyncTransition.FIRST_SYNC);
        return new CbomAssetIngestService(extractor, assetWriter, sourceWriter, referenceWriter, detachService,
                stateWriter, findingWriter, headerCountsWriter, cbomRepository, assetRepository, evaluator,
                new PqcReferenceReader(mock(CryptoAssetReferenceRepository.class)), synchronizer,
                new TransactionHandler(), AfterCommitFixtures.afterCommit(), eventProducer, new SimpleMeterRegistry());
    }

    private void doThrowFromVerdictStamp() {
        org.mockito.Mockito
                .doThrow(new IllegalStateException("the rules could not evaluate this row"))
                .when(assetWriter)
                .applyPqcVerdict(any(PqcStaleVerdictRow.class), any(PqcDecision.class), any());
    }

    private static CbomAssetExtractor realExtractor() {
        return new CbomAssetExtractor(new CryptoAssetIdentity(new AssetNormalizer(IdentityTables.load())));
    }

    /** How the real extractor keys the named component, so a test can tell the document's assets apart. */
    private static String keyOfComponentNamed(JsonNode document, String componentName) {
        return realExtractor()
                .extract(document)
                .assets()
                .stream()
                .filter(asset -> componentName.equals(asset.componentName()))
                .map(CbomAssetExtractor.ExtractedAsset::identityKey)
                .findFirst()
                .orElseThrow(() -> new AssertionError("no component named " + componentName));
    }

    private void whenUpsertReturnsAFreshUuid() {
        when(assetWriter.upsertIdentity(anyString(), any(), any())).thenAnswer(call -> UUID.randomUUID());
    }

    private void stubRetainedCertificateConflict(JsonNode document, String componentName) {
        UUID incumbent = UUID.randomUUID();
        when(assetRepository.findUuidByIdentityKey(keyOfComponentNamed(document, componentName)))
                .thenReturn(Optional.of(incumbent));
        when(sourceWriter.retainedCertificateFacts(incumbent))
                .thenReturn(List
                        .of(new CertificateFactFields("CN=incumbent.example", null, null, null, null, false, false)));
    }

    private static String createCertificateWithDigest(String name, String digest) {
        return """
                {"type":"cryptographic-asset","name":"%s",
                 "cryptoProperties":{"assetType":"certificate",
                                     "certificateProperties":{"subjectName":"CN=%s","issuerName":"CN=issuer"}},
                 "properties":[{"name":"cdx:crypto:fingerprint","value":"%s"}]}
                """.formatted(name, name, digest);
    }

    /** A row as the database holds it after the merge, with a payload the document being ingested does not carry. */
    private static PqcStaleVerdictRow mergedRsaRow(UUID uuid) {
        return new PqcStaleVerdictRow(uuid, CryptographicAssetType.ALGORITHM, "RSA-2048", null, "RSA", null, "2048",
                null, null, null, null,
                "{\"assetType\":\"algorithm\",\"algorithmProperties\":{\"parameterSetIdentifier\":\"2048\"}}", 1L, null,
                null);
    }

    private static ObjectNode documentDeclaringCompleteCoverage(String location) {
        ObjectNode document = (ObjectNode) oneAlgorithm();
        document.putArray("properties").addObject().put("name", "otilm:cbom:coverage:v1").put("value", """
                {"scopes":[{"location":"%s","outcome":"complete"}]}
                """.formatted(location));
        return document;
    }

    private static JsonNode oneAlgorithm() {
        return CbomIngestTestFixtures.algorithmDocument("RSA-2048");
    }

    private static JsonNode twoAlgorithmsSharingARef() {
        return CbomIngestTestFixtures
                .read("{\"components\":[{\"type\":\"cryptographic-asset\",\"bom-ref\":\"dup\",\"name\":\"AES-256\","
                        + "\"cryptoProperties\":{\"assetType\":\"algorithm\",\"algorithmProperties\":{}}},"
                        + "{\"type\":\"cryptographic-asset\",\"bom-ref\":\"dup\",\"name\":\"RSA-2048\","
                        + "\"cryptoProperties\":{\"assetType\":\"algorithm\",\"algorithmProperties\":{}}}]}");
    }

    private static JsonNode twoAlgorithmsSharingTwoRefs() {
        return CbomIngestTestFixtures
                .read("{\"components\":[{\"type\":\"cryptographic-asset\",\"bom-ref\":\"one\",\"name\":\"AES-256\","
                        + "\"cryptoProperties\":{\"assetType\":\"algorithm\",\"algorithmProperties\":{}}},"
                        + "{\"type\":\"cryptographic-asset\",\"bom-ref\":\"one\",\"name\":\"RSA-2048\","
                        + "\"cryptoProperties\":{\"assetType\":\"algorithm\",\"algorithmProperties\":{}}},"
                        + "{\"type\":\"cryptographic-asset\",\"bom-ref\":\"two\",\"name\":\"AES-128\","
                        + "\"cryptoProperties\":{\"assetType\":\"algorithm\",\"algorithmProperties\":{}}},"
                        + "{\"type\":\"cryptographic-asset\",\"bom-ref\":\"two\",\"name\":\"RSA-4096\","
                        + "\"cryptoProperties\":{\"assetType\":\"algorithm\",\"algorithmProperties\":{}}}]}");
    }

    /** The repeat is between {@code metadata.component} and a component, so the component index still resolves it. */
    private static JsonNode anAlgorithmSharingTheMetadataRef() {
        return CbomIngestTestFixtures
                .read("{\"metadata\":{\"component\":{\"type\":\"application\",\"bom-ref\":\"app\",\"name\":\"app\"}},"
                        + "\"components\":[{\"type\":\"cryptographic-asset\",\"bom-ref\":\"app\",\"name\":\"AES-256\","
                        + "\"cryptoProperties\":{\"assetType\":\"algorithm\",\"algorithmProperties\":{}}}]}");
    }

    private static JsonNode oneCertificate() {
        return CbomIngestTestFixtures
                .read("{\"components\":[{\"type\":\"cryptographic-asset\",\"bom-ref\":\"cert\",\"name\":\"example.com\","
                        + "\"cryptoProperties\":{\"assetType\":\"certificate\",\"certificateProperties\":{"
                        + "\"subjectName\":\"CN=example.com,O=Example\",\"issuerName\":\"CN=Example CA,O=Example\"}}}]}");
    }

    private static String certificateSignedWith(String signatureAlgorithmRef) {
        return "{\"type\":\"cryptographic-asset\",\"bom-ref\":\"cert\",\"name\":\"example.com\","
                + "\"cryptoProperties\":{\"assetType\":\"certificate\",\"certificateProperties\":{"
                + "\"subjectName\":\"CN=example.com,O=Example\",\"issuerName\":\"CN=Example CA,O=Example\","
                + "\"signatureAlgorithmRef\":\"" + signatureAlgorithmRef + "\"}}}";
    }

    private static JsonNode twoAlgorithms() {
        return CbomIngestTestFixtures.algorithmDocument("AES-256", "RSA-2048");
    }

    /** Two components reporting the same algorithm, each with its own occurrence evidence. */
    private static JsonNode theSameAlgorithmTwice() {
        return CbomIngestTestFixtures
                .read("{\"components\":["
                        + "{\"type\":\"cryptographic-asset\",\"name\":\"RSA-2048\",\"cryptoProperties\":"
                        + "{\"assetType\":\"algorithm\",\"algorithmProperties\":{}},"
                        + "\"evidence\":{\"occurrences\":[{\"location\":\"/one\"}]}},"
                        + "{\"type\":\"cryptographic-asset\",\"name\":\"RSA-2048\",\"cryptoProperties\":"
                        + "{\"assetType\":\"algorithm\",\"algorithmProperties\":{}},"
                        + "\"evidence\":{\"occurrences\":[{\"location\":\"/two\"}]}}]}");
    }

}
