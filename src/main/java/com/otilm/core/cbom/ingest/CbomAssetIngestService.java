package com.otilm.core.cbom.ingest;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.core.cbom.CbomAssetSyncState;
import com.otilm.api.model.core.cryptoasset.CryptographicAssetType;
import com.otilm.core.cbom.asset.CryptoAssetIdentityFields;
import com.otilm.core.cbom.asset.CryptoPropertiesDigest;
import com.otilm.core.cbom.asset.identity.AssetReferences;
import com.otilm.core.cbom.asset.identity.CbomAssetExtractor;
import com.otilm.core.cbom.asset.identity.OccurrenceSearchProjection;
import com.otilm.core.cbom.pqc.PqcDecision;
import com.otilm.core.cbom.pqc.PqcEvaluator;
import com.otilm.core.cbom.pqc.PqcReferenceReader;
import com.otilm.core.cbom.pqc.PqcReferences;
import com.otilm.core.cbom.pqc.PqcVerdictWriteResult;
import com.otilm.core.cbom.sync.CbomSyncPolicy;
import com.otilm.core.cluster.ClusterOperationSynchronizer;
import com.otilm.core.dao.CryptoAssetConstraintTranslator;
import com.otilm.core.dao.repository.CbomRepository;
import com.otilm.core.dao.repository.cbom.CryptoAssetRepository;
import com.otilm.core.events.handlers.CbomSyncedEventHandler;
import com.otilm.core.events.handlers.CryptoAssetPqcNotReadyEventHandler;
import com.otilm.core.events.transaction.AfterCommit;
import com.otilm.core.events.transaction.TransactionHandler;
import com.otilm.core.messaging.jms.producers.EventProducer;
import com.otilm.core.messaging.model.EventMessage;
import com.otilm.core.model.cbom.AssetSyncTransition;
import com.otilm.core.model.cbom.CryptoAssetIdentityGuard;
import com.otilm.core.model.cbom.CryptoAssetReferenceKind;
import com.otilm.core.model.cbom.PqcStaleVerdictRow;
import com.otilm.core.model.cbom.ResolvedAssetReference;
import com.otilm.core.serialization.ObjectMapperFactory;
import com.otilm.core.service.store.CbomLockKeys;
import com.otilm.core.service.writer.cbom.CbomAssetSyncStateWriter;
import com.otilm.core.service.writer.cbom.CbomHeaderCountsWriter;
import com.otilm.core.service.writer.cbom.CbomIngestFindingWriter;
import com.otilm.core.service.writer.cbom.CryptoAssetReferenceWriter;
import com.otilm.core.service.writer.cbom.CryptoAssetSourceWriter;
import com.otilm.core.service.writer.cbom.CryptoAssetSourceWriter.SourceObservation;
import com.otilm.core.service.writer.cbom.CryptoAssetWriter;
import com.otilm.core.util.AuthHelper;
import io.micrometer.core.instrument.MeterRegistry;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.UUID;
import java.util.stream.Collectors;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

/**
 * Ingests one CBOM's cryptographic assets as a single unit of work.
 *
 * <p>
 * The orchestrator half of the bean pair: it owns the transaction boundaries and composes the writers, and writes
 * nothing itself. {@code NOT_SUPPORTED} because a caller may hand it a document it has just fetched while its own
 * transaction is open, and because the state writes have to commit independently of the asset writes -- see below.
 *
 * <p>
 * <b>The document is a parameter, never a fetch.</b> Every caller has the document already, and taking it as an
 * argument is what keeps the HTTP read outside the transaction that holds the cluster lock.
 *
 * <p>
 * <b>Three boundaries, and why each is its own transaction.</b>
 * <ul>
 * <li>{@code markInProgress} / {@code markSynced} / {@code markFailed} run in their own transactions, because
 * {@link CbomAssetSyncStateWriter} is {@code REQUIRED} and would otherwise enrol the state in the very transaction that
 * is failing -- the failure would then roll back the record of itself, and the operator would see a CBOM that looks
 * untouched.</li>
 * <li>Ordinary ingest writes each asset batch in its own transaction and takes {@link CbomLockKeys#assetSync(UUID) this
 * CBOM's asset-sync lock} inside it. That lock is transaction-scoped, so it is released at every batch commit rather
 * than held across the document: a second node can take it in the gap, and the first node then abandons the rest of the
 * document at its next batch. Safe, because every write is an idempotent upsert and the CBOM goes on owing an ingest --
 * but it is why a batch is bounded by {@code cbomSyncAssetBatchSize} rather than by the document. A partial or
 * refutable identity repair checks and writes the document's source assignments in one transaction so a refusal cannot
 * strand new contributions.</li>
 * <li>Inside a batch, {@link CbomLockKeys#ALIAS_DECISIONS} is taken <b>before the first asset row lock</b>. That lock
 * outranks every {@code crypto_asset} row lock, so a transaction that upserts a source first and stamps a guard second
 * would deadlock against one doing the reverse.</li>
 * </ul>
 *
 * <p>
 * <b>Lock ranking, third rank included.</b> The asset-sync lock is taken above {@code ALIAS_DECISIONS}, which is above
 * every {@code crypto_asset} row lock. On this path it is acquired with a non-blocking {@code tryLock}, so a node that
 * cannot get it abandons the batch rather than joining a wait chain.
 *
 * <p>
 * It may also be acquired <b>blocking</b> -- {@link CbomAssetDetachService#withdrawWaiting(UUID, int)} does, for a
 * caller that was promised the outcome, and so does the header delete that follows it -- and what keeps that safe is
 * the ranking, not the non-blocking call: the blocking acquisition is the <b>first</b> lock of its transaction, so the
 * waiter holds nothing any holder could go on to want, and no cycle can close. A path that took {@code ALIAS_DECISIONS}
 * or a {@code crypto_asset} row lock and then waited on the asset-sync lock would close one; that is the thing this
 * ranking forbids.
 */
@Slf4j
@Service
public class CbomAssetIngestService {

    /** Shared: building one per document is measurable on a large inventory. */
    private static final ObjectMapper JSON_COLUMN = ObjectMapperFactory.jsonColumn();

    private static final String VERDICT_FAILED_METRIC = "crypto_asset.ingest.verdict_failed";

    /**
     * How many refusals earned by the document's own content a CBOM is offered before the backlog gives up on it.
     *
     * <p>
     * A small retry budget lets an extraction failure recover without reading a deterministically refused document on
     * every backlog run.
     *
     * <p>
     * Reaching it is not a state: the row stays {@code FAILED}, carrying the reason an operator can read and filter on,
     * and a run that ingests the CBOM by any other route settles it normally. Nothing re-opens it otherwise -- the
     * producer's fix is a new version, which arrives as its own row and its own ingest.
     */
    public static final int MAX_CONTENT_REFUSALS = 3;

    /**
     * PostgreSQL's {@code ORDER BY uuid}: the sixteen bytes compared unsigned. {@link UUID#compareTo} compares its two
     * halves as signed longs, which puts every uuid from {@code 8000...} upward before the rest -- so row locks taken
     * in that order meet the sweep's, taken in the database's, from opposite ends and can deadlock.
     */
    public static final Comparator<UUID> DATABASE_UUID_ORDER = Comparator
            .comparing(UUID::getMostSignificantBits, Long::compareUnsigned)
            .thenComparing(UUID::getLeastSignificantBits, Long::compareUnsigned);

    private final CbomAssetExtractor extractor;
    private final CryptoAssetWriter assetWriter;
    private final CryptoAssetSourceWriter sourceWriter;
    private final CryptoAssetReferenceWriter referenceWriter;
    private final CbomAssetDetachService detachService;
    private final CbomAssetSyncStateWriter stateWriter;
    private final CbomIngestFindingWriter findingWriter;
    private final CbomHeaderCountsWriter headerCountsWriter;
    private final CbomRepository cbomRepository;
    private final CryptoAssetRepository assetRepository;
    private final PqcEvaluator evaluator;
    private final PqcReferenceReader referenceReader;
    private final ClusterOperationSynchronizer clusterSynchronizer;
    private final TransactionHandler transactionHandler;
    private final AfterCommit afterCommit;
    private final EventProducer eventProducer;
    private final MeterRegistry meterRegistry;

    public CbomAssetIngestService(CbomAssetExtractor extractor, CryptoAssetWriter assetWriter,
            CryptoAssetSourceWriter sourceWriter, CryptoAssetReferenceWriter referenceWriter,
            CbomAssetDetachService detachService, CbomAssetSyncStateWriter stateWriter,
            CbomIngestFindingWriter findingWriter, CbomHeaderCountsWriter headerCountsWriter,
            CbomRepository cbomRepository, CryptoAssetRepository assetRepository, PqcEvaluator evaluator,
            PqcReferenceReader referenceReader, ClusterOperationSynchronizer clusterSynchronizer,
            TransactionHandler transactionHandler, AfterCommit afterCommit, EventProducer eventProducer,
            MeterRegistry meterRegistry) {
        this.extractor = extractor;
        this.assetWriter = assetWriter;
        this.sourceWriter = sourceWriter;
        this.referenceWriter = referenceWriter;
        this.detachService = detachService;
        this.stateWriter = stateWriter;
        this.findingWriter = findingWriter;
        this.headerCountsWriter = headerCountsWriter;
        this.cbomRepository = cbomRepository;
        this.assetRepository = assetRepository;
        this.evaluator = evaluator;
        this.referenceReader = referenceReader;
        this.clusterSynchronizer = clusterSynchronizer;
        this.transactionHandler = transactionHandler;
        this.afterCommit = afterCommit;
        this.eventProducer = eventProducer;
        this.meterRegistry = meterRegistry;
    }

    /** What one document's ingest did, for the run report. */
    public enum IngestOutcome {
        /** Every asset the document yielded is stored and the CBOM reads {@code SYNCED}. */
        INGESTED,
        /** Another node is ingesting this CBOM; it is left as the run found it, still owing an ingest. */
        LOCKED_ELSEWHERE,
        /** The document was refused before anything was written; the CBOM reads {@code FAILED} with the reason. */
        REFUSED,
        /** Writing failed partway; the CBOM reads {@code FAILED} and the next run redoes the unit. */
        FAILED,
        /**
         * The asset-ingest kill switch is off. Nothing was read and nothing was written, and the CBOM is left exactly
         * as it was found -- so turning the switch back on resumes rather than repairs.
         */
        DISABLED,
        /**
         * A later version of the same serial number has itself been ingested, so this document no longer speaks for its
         * URN. Anything this revision had already contributed is withdrawn and the CBOM reads {@code SYNCED}: it owes
         * no ingest, because the version that supersedes it owns the inventory.
         *
         * <p>
         * {@code assets_synced_at} is deliberately <b>not</b> stamped -- see
         * {@link CbomAssetSyncStateWriter#markSuperseded}.
         */
        SUPERSEDED,
        /**
         * The CBOM header was deleted while this document was being ingested, so there is nothing left to source. The
         * row is gone, so nothing is written and nothing is owed: the tombstone is what keeps the next run from storing
         * the document again.
         */
        DELETED
    }

    /**
     * Ingests the document's assets and leaves the CBOM row saying what happened. Idempotent: every write is an upsert
     * on the arbiters the migration declares, so redoing a unit a crash left half-written converges on the same rows.
     *
     * @param seenAt when this CBOM was observed to say what it says -- one constant for the whole document, because
     * {@link CryptoAssetSourceWriter#upsertSource} elects the newest <em>observation</em> and a per-asset clock would
     * make an arbitrary asset of the same document win
     * @param policy the caller's snapshot of the sync tunables; the kill switch and the batch size are read from it
     * rather than from the deployment, so an operator's change reaches this without a restart
     */
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    public IngestOutcome ingest(UUID cbomUuid, Map<String, Object> document, OffsetDateTime seenAt,
            CbomSyncPolicy policy) {
        // Ahead of valueToTree, which is the whole reason the check is its own method: both production callers reach
        // this overload -- the inline pass with a Map, the backlog pass with a BomResponseDto, which extends
        // LinkedHashMap -- so a check made only in the JsonNode overload would build the tree of every disabled and
        // every superseded document first.
        return settleWithoutReading(cbomUuid, policy)
                .orElseGet(() -> ingestExtracted(cbomUuid, JSON_COLUMN.valueToTree(document), seenAt, policy));
    }

    /** As {@link #ingest(UUID, Map, OffsetDateTime, CbomSyncPolicy)}, for a document already parsed into a tree. */
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    public IngestOutcome ingest(UUID cbomUuid, JsonNode document, OffsetDateTime seenAt, CbomSyncPolicy policy) {
        return settleWithoutReading(cbomUuid, policy)
                .orElseGet(() -> ingestExtracted(cbomUuid, document, seenAt, policy));
    }

    /**
     * What this CBOM's ingest is settled as without its document, if anything -- the kill switch, supersession, or a
     * row already synced by another attempt.
     *
     * <p>
     * Public because a caller that has still to <em>fetch</em> the document should ask first: {@link #ingest} calls it
     * too, as the backstop that makes the answer true of every caller, but by then the HTTP read has been paid for.
     * Calling it changes state (a superseded revision is withdrawn and settled), so its answer is an outcome to count,
     * not a question to ask idly.
     *
     * @return the outcome when there is nothing to read the document for, empty when the ingest should proceed
     */
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    public Optional<IngestOutcome> settleWithoutReading(UUID cbomUuid, CbomSyncPolicy policy) {
        // The kill switch, as the caller snapshotted it. Its callers test it earlier too, so that a disabled run
        // neither selects a work list nor spends a document read; this is where the outcome is decided. It is not a
        // backstop against a caller that forgot: since core#2268 the switch arrives in the policy, so a caller that
        // builds its own rather than taking one from CbomSyncPolicyProvider decides for itself.
        if (!policy.assetIngestEnabled()) {
            return Optional.of(IngestOutcome.DISABLED);
        }
        if (cbomRepository.hasIngestedLaterVersion(cbomUuid)) {
            // Ahead of the claim as well, so a revision nothing will extract never takes one. The callers test it
            // earlier still, before spending the document read; this is the backstop that makes it true of every
            // caller.
            return Optional.of(supersede(cbomUuid, cbomRepository.findAssetSyncState(cbomUuid).orElse(null), policy));
        }
        if (cbomRepository.findAssetSyncState(cbomUuid).orElse(null) == CbomAssetSyncState.SYNCED) {
            return Optional.of(IngestOutcome.INGESTED);
        }
        return Optional.empty();
    }

    private IngestOutcome ingestExtracted(UUID cbomUuid, JsonNode document, OffsetDateTime seenAt,
            CbomSyncPolicy policy) {
        // Captured before the claim overwrites it, so a unit that finds the lock taken can put the row back in the
        // list it came from rather than leaving it IN_PROGRESS for work no node is doing.
        final CbomAssetSyncState entryState = cbomRepository.findAssetSyncState(cbomUuid).orElse(null);
        if (transactionHandler.runInNewTransaction(() -> stateWriter.markInProgress(cbomUuid)) == 0) {
            CbomAssetSyncState currentState = cbomRepository.findAssetSyncState(cbomUuid).orElse(null);
            if (currentState == CbomAssetSyncState.SYNCED) {
                return IngestOutcome.INGESTED;
            }
            if (currentState == null) {
                return IngestOutcome.DELETED;
            }
            return IngestOutcome.LOCKED_ELSEWHERE;
        }

        final CbomAssetExtractor.Extraction extraction;
        try {
            extraction = extractor.extract(document);
        } catch (RuntimeException e) {
            log.warn("CBOM asset ingest: extracting the document failed for CBOM {}", cbomUuid, e);
            // The only refusal that reaches no recordReport, so it is the only one that has to drop the last
            // attempt's report itself. Leaving it would put findings from a read that worked beside a state saying
            // the document could not be read at all.
            clearReport(cbomUuid);
            return refuse(cbomUuid, "the document could not be read for cryptographic assets (see the Core log)");
        }

        try {
            recordReport(cbomUuid, extraction);
        } catch (RuntimeException e) {
            // One document's report must not cost the run. Nothing above CbomServiceImpl.store or ingestOnePending
            // wraps this call, so an escaping exception would abandon the remaining feed pages, the skip retries and
            // the backlog pass, and strand this CBOM at IN_PROGRESS until the retry window expires.
            log.warn("CBOM asset ingest: recording the ingest report failed for CBOM {}", cbomUuid, e);
            return fail(cbomUuid, "the cryptographic asset ingest report could not be stored (see the Core log)");
        }

        // Ahead of the refusals: the counts describe the document's components, whether or not its assets can be keyed.
        try {
            runInOwnTransaction(() -> headerCountsWriter.replace(cbomUuid, extraction.headerCounts()));
        } catch (RuntimeException e) {
            log.warn("CBOM asset ingest: storing the recounted header counts failed for CBOM {}", cbomUuid, e);
            return fail(cbomUuid, "the recounted CBOM asset counts could not be stored (see the Core log)");
        }

        if (!extraction.ambiguousRefs().isEmpty()) {
            // CycloneDX requires bom-ref to be unique, so a document that repeats one is invalid input rather than a
            // shape to resolve -- and both readings of a repeat are wrong in a way that moves keys. The refused
            // document keeps its row and its reason; the producer's fix is a new version.
            return refuseForContent(cbomUuid,
                    "the document defines %d bom-ref value%s more than once, which CycloneDX requires to be unique; the ingest findings name them"
                            .formatted(extraction.ambiguousRefs().size(),
                                    extraction.ambiguousRefs().size() == 1 ? "" : "s"));
        }

        if (extraction.documentScopeUnavailable()) {
            // Refused rather than ingested: without the whole-document scope a fabricated placeholder digest is
            // trusted and every certificate's public-key slot empties, which merges rows that are not the same asset.
            // An over-merge cannot be undone without re-keying the inventory; not ingesting can be retried.
            return refuseForContent(cbomUuid,
                    "the document's cross-component scope could not be built, so its assets cannot be keyed safely");
        }

        final AssetWriteResult assetWrite;
        try {
            assetWrite = writeAssets(cbomUuid, document, extraction, seenAt, policy.assetBatchSize());
            switch (assetWrite.outcome()) {
                case LOCKED_ELSEWHERE -> {
                    return lockedElsewhere(cbomUuid, entryState);
                }
                case SUPERSEDED -> {
                    return supersede(cbomUuid, entryState, policy);
                }
                case DELETED -> {
                    log.debug("CBOM asset ingest: CBOM {} was deleted while its assets were being ingested", cbomUuid);
                    return IngestOutcome.DELETED;
                }
                case ALREADY_SYNCED -> {
                    return IngestOutcome.INGESTED;
                }
                case UNACCOUNTED_REKEY -> {
                    String reason = "a partial extraction could not account for all prior sources";
                    // A certificate's selected key can change as retained evidence from other CBOMs changes.
                    return hasRefutableCertificateClaims(extraction)
                            ? fail(cbomUuid, reason)
                            : refuseForContent(cbomUuid, reason);
                }
                case WRITTEN -> {
                    // The final asset set is ready to have its references written.
                }
            }
            final BatchOutcome referenced = writeReferences(cbomUuid, assetWrite.assets(), seenAt,
                    policy.assetBatchSize());
            if (referenced == BatchOutcome.LOCKED_ELSEWHERE) {
                return lockedElsewhere(cbomUuid, entryState);
            }
            if (referenced == BatchOutcome.SUPERSEDED) {
                return supersede(cbomUuid, entryState, policy);
            }
            if (referenced == BatchOutcome.DELETED) {
                return IngestOutcome.DELETED;
            }
            // Once more before the row is called synced, for the version that was on its last batch when a newer one
            // took the URN: nothing after the loop would otherwise look again, and this revision would be recorded as
            // the one speaking for a URN it no longer speaks for.
            if (cbomRepository.hasIngestedLaterVersion(cbomUuid)) {
                return supersede(cbomUuid, entryState, policy);
            }
            if (!withdrawSupersededVersions(cbomUuid, policy)) {
                return lockedElsewhere(cbomUuid, entryState);
            }
        } catch (RuntimeException e) {
            log.warn("CBOM asset ingest: storing the assets failed for CBOM {}", cbomUuid, e);
            return fail(cbomUuid, "storing the cryptographic assets failed: " + safeReason(e));
        }

        AssetSyncTransition transition;
        try {
            List<String> completeLocations = assetWrite.partialExtraction()
                    ? List.of()
                    : CbomScanCoverage.read(document).completeLocations();
            UUID actingUserUuid = AuthHelper.getActingUserUuidOrNull();
            transition = transactionHandler.runInNewTransaction(() -> {
                boolean repairingIdentity = cbomRepository.hasPendingAssetIdentityRepair(cbomUuid);
                AssetSyncTransition marked = stateWriter.markSynced(cbomUuid, seenAt, assetWrite.written());
                if (marked == AssetSyncTransition.FIRST_SYNC) {
                    announceAfterCommit(CbomSyncedEventHandler.constructEventMessage(cbomUuid, actingUserUuid));
                }
                if (marked != AssetSyncTransition.UNCHANGED) {
                    if (repairingIdentity) {
                        // An already-synced revision supplies no new evidence of absence.
                        boolean assessEarlierRevisions = marked == AssetSyncTransition.FIRST_SYNC;
                        detachService
                                .reconcileRekeyedSources(cbomUuid, assetWrite.written(), completeLocations,
                                        assessEarlierRevisions,
                                        partialRekeyRefs(document, assetWrite.assets(), assetWrite.partialExtraction()),
                                        policy.assetBatchSize());
                    } else if (extraction
                            .assets()
                            .stream()
                            .anyMatch(asset -> asset.certificateClaim() != null
                                    || asset.guard() == CryptoAssetIdentityGuard.REFUTED_CERTIFICATE_DIGEST)) {
                        detachService
                                .assessCertificateRevisionEvidence(cbomUuid, completeLocations, assetWrite.written(),
                                        policy.assetBatchSize());
                    } else {
                        detachService.assessRevisionEvidence(cbomUuid, completeLocations, policy.assetBatchSize());
                    }
                }
                return marked;
            });
        } catch (RuntimeException e) {
            log
                    .warn("CBOM asset ingest: finalizing revision evidence failed for CBOM {} ({})", cbomUuid,
                            e.getClass().getSimpleName());
            return fail(cbomUuid, "the cryptographic asset revision evidence could not be finalized");
        }
        if (transition == AssetSyncTransition.UNCHANGED && cbomRepository.hasIngestedLaterVersion(cbomUuid)) {
            return supersede(cbomUuid, entryState, policy);
        }
        if (transition == AssetSyncTransition.UNCHANGED) {
            CbomAssetSyncState finalState = cbomRepository.findAssetSyncState(cbomUuid).orElse(null);
            if (finalState != CbomAssetSyncState.SYNCED) {
                return finalState == null ? IngestOutcome.DELETED : IngestOutcome.FAILED;
            }
        }
        log
                .debug("CBOM asset ingest: CBOM {} ingested {} assets, {} components skipped", cbomUuid,
                        assetWrite.assets().size(), extraction.skips().size());
        return IngestOutcome.INGESTED;
    }

    private static boolean isPartial(CbomAssetExtractor.Extraction extraction) {
        return !extraction.skips().isEmpty() || extraction.depthLimitReached();
    }

    private static boolean hasRefutableCertificateClaims(CbomAssetExtractor.Extraction extraction) {
        return extraction
                .assets()
                .stream()
                .map(CbomAssetExtractor.ExtractedAsset::certificateClaim)
                .anyMatch(claim -> claim != null && !claim.facts().isEmpty());
    }

    private static Optional<Set<String>> partialRekeyRefs(JsonNode document,
            List<CbomAssetExtractor.ExtractedAsset> assets, boolean partial) {
        if (!partial) {
            return Optional.empty();
        }
        // A missing or unrepresentable ref can belong to a component omitted from an old source's retained ref list.
        if (!CbomAssetExtractor.hasStorableAssetRefs(document)) {
            return Optional.of(Set.of());
        }
        return Optional.of(assets.stream().flatMap(asset -> asset.bomRefs().stream()).collect(Collectors.toSet()));
    }

    private record AssetWriteResult(BatchOutcome outcome, Set<UUID> written,
            List<CbomAssetExtractor.ExtractedAsset> assets, boolean partialExtraction) {
    }

    private AssetWriteResult writeAssets(UUID cbomUuid, JsonNode document, CbomAssetExtractor.Extraction initial,
            OffsetDateTime seenAt, int batchSize) {
        if (cbomRepository.hasPendingAssetIdentityRepair(cbomUuid)
                && (isPartial(initial) || hasRefutableCertificateClaims(initial))) {
            return transactionHandler
                    .runInNewTransaction(() -> writeAssetPasses(cbomUuid, document, initial, seenAt, batchSize, true));
        }
        return writeAssetPasses(cbomUuid, document, initial, seenAt, batchSize, false);
    }

    private AssetWriteResult writeAssetPasses(UUID cbomUuid, JsonNode document, CbomAssetExtractor.Extraction initial,
            OffsetDateTime seenAt, int batchSize, boolean repairingIdentity) {
        Set<String> refuted = new LinkedHashSet<>();
        CbomAssetExtractor.Extraction extraction = initial;
        while (true) {
            List<CbomAssetExtractor.ExtractedAsset> assets = CbomAssetExtractor.ExtractedAsset
                    .coalesceByIdentity(extraction.assets(), CbomAssetIngestService::leafCountOf);
            boolean partial = isPartial(extraction);
            // The repair transaction keeps retained certificate facts stable across refutations. Resolving the
            // entire assignment before the first write also keeps asset row locks in UUID order across the document.
            AssetBatchResult result = repairingIdentity
                    ? writeBatchUnderClusterLock(cbomUuid, assets, seenAt, false,
                            partialRekeyRefs(document, assets, partial), batchSize)
                    : writeAssetBatches(cbomUuid, assets, seenAt, batchSize);
            if (result.refuted().isEmpty()) {
                if (result.outcome() == BatchOutcome.WRITTEN) {
                    logTruncatedSources(cbomUuid, assets);
                }
                return new AssetWriteResult(result.outcome(), result.written(), assets, partial);
            }
            if (!refuted.addAll(result.refuted())) {
                throw new IllegalStateException("Certificate digest refutation made no progress");
            }
            log
                    .debug("CBOM asset ingest: CBOM {} had {} certificate claims refuted by retained evidence",
                            cbomUuid, result.refuted().size());
            // A fallback can coalesce with another component anywhere in the document. Rebuild the
            // whole write set, so a committed batch can be replayed with the final combined source evidence.
            extraction = extractor.extract(document, refuted);
            if (extraction.documentScopeUnavailable()) {
                throw new IllegalStateException("Certificate digest refutation could not rebuild the document scope");
            }
        }
    }

    private AssetBatchResult writeAssetBatches(UUID cbomUuid, List<CbomAssetExtractor.ExtractedAsset> assets,
            OffsetDateTime seenAt, int batchSize) {
        Set<UUID> written = new LinkedHashSet<>();
        Set<String> refuted = new LinkedHashSet<>();
        for (List<CbomAssetExtractor.ExtractedAsset> batch : batches(assets, batchSize)) {
            // After a conflict, collect the remaining known refutations before re-extracting the document.
            boolean checkOnly = !refuted.isEmpty();
            List<CbomAssetExtractor.ExtractedAsset> candidates = checkOnly ? batch.stream().filter(asset -> {
                CbomAssetExtractor.CertificateClaim claim = asset.certificateClaim();
                return claim != null && !claim.facts().isEmpty() && !refuted.contains(claim.digest());
            }).toList() : batch;
            if (candidates.isEmpty()) {
                continue;
            }
            AssetBatchResult result = transactionHandler
                    .runInNewTransaction(() -> writeBatchUnderClusterLock(cbomUuid, candidates, seenAt, checkOnly,
                            Optional.empty(), batchSize));
            if (result.outcome() != BatchOutcome.WRITTEN) {
                return new AssetBatchResult(result.outcome(), Set.of(), Set.of());
            }
            refuted.addAll(result.refuted());
            written.addAll(result.written());
        }
        if (!refuted.isEmpty()) {
            return new AssetBatchResult(BatchOutcome.WRITTEN, Set.of(), refuted);
        }
        return new AssetBatchResult(BatchOutcome.WRITTEN, written, Set.of());
    }

    private static void logTruncatedSources(UUID cbomUuid, List<CbomAssetExtractor.ExtractedAsset> assets) {
        long truncatedSources = assets
                .stream()
                .filter(asset -> asset.searchOccurrences().size() > OccurrenceSearchProjection.MAX_INDEXED_OBSERVATIONS)
                .count();
        if (truncatedSources > 0) {
            log
                    .warn("CBOM asset ingest: CBOM {} exceeded {} search observations for {} asset sources", cbomUuid,
                            OccurrenceSearchProjection.MAX_INDEXED_OBSERVATIONS, truncatedSources);
        }
    }

    /**
     * Replaces this CBOM's ingest report with what the current extraction has to say.
     *
     * <p>
     * In its own transaction, and before any refusal: a document refused for what the report names owes the operator
     * that report most of all, and enrolling it in the asset writes would roll it back with them.
     */
    private void recordReport(UUID cbomUuid, CbomAssetExtractor.Extraction extraction) {
        final IngestFindingRollup.Rollup report = IngestFindingRollup.of(extraction);
        transactionHandler.runInNewTransaction(() -> {
            findingWriter.clear(cbomUuid);
            for (IngestFindingRollup.Row row : report.rows()) {
                findingWriter
                        .record(cbomUuid, row.kind().name(), row.componentName(), row.detail(), row.occurrences(),
                                OffsetDateTime.now());
            }
        });
        if (report.dropped() > 0) {
            log
                    .warn("CBOM asset ingest: CBOM {} raised more distinct messages than a report holds; {} were counted and not stored",
                            cbomUuid, report.dropped());
        }
    }

    /** Drops this CBOM's ingest report, for an attempt that produces none of its own. */
    private void clearReport(UUID cbomUuid) {
        try {
            transactionHandler.runInNewTransaction(() -> findingWriter.clear(cbomUuid));
        } catch (RuntimeException e) {
            // Stale rows beside a correct state are worth less than the outcome they would cost; see recordReport.
            log.warn("CBOM asset ingest: clearing the ingest report failed for CBOM {}", cbomUuid, e);
        }
    }

    /**
     * Hands the URN to this version. Each earlier revision's current links are withdrawn after its positive
     * observations have been retained with their own provenance.
     *
     * <p>
     * After the new version's own sources are written, not before. A run that dies in between leaves an asset sourced
     * by two revisions of one document -- a count too high, which the next run corrects -- where the other order would
     * leave the inventory saying nothing about a document that still exists.
     *
     * <p>
     * Each superseded revision's ingest report goes with its links, for the reason {@link #supersede} gives: findings
     * describe a contribution, and a revision that contributes nothing has nothing for them to describe.
     *
     * @return false when another node holds the cluster lock, which leaves the CBOM owing the whole unit: it is not
     * marked synced, and the next run redoes it idempotently
     */
    private boolean withdrawSupersededVersions(UUID cbomUuid, CbomSyncPolicy policy) {
        for (UUID superseded : cbomRepository.findSupersededVersionUuids(cbomUuid)) {
            final CbomAssetDetachService.Withdrawal withdrawn = detachService
                    .withdrawSuperseded(superseded, cbomUuid, policy.assetBatchSize());
            if (withdrawn.detached() > 0) {
                log
                        .debug("CBOM asset ingest: CBOM {} superseded version {}, withdrawing {} links ({} assets deleted, {} kept for an alias)",
                                cbomUuid, superseded, withdrawn.detached(), withdrawn.deleted(), withdrawn.kept());
            }
            if (!withdrawn.complete()) {
                return false;
            }
            // After the completeness check, so an abandoned withdrawal keeps the report beside the links it still
            // describes. This is the ordinary supersession path -- an earlier revision reading SYNCED from its own
            // ingest is on neither work list, so supersede() never runs for it and nothing else would clear it.
            clearReport(superseded);
        }
        return true;
    }

    /** What one batch of asset writes did, for the loop that drives them. */
    private enum BatchOutcome {
        /** The batch completed without a change in document state. */
        WRITTEN,
        /** Another node is ingesting the same CBOM: a skip, not a failure. The CBOM keeps owing an ingest. */
        LOCKED_ELSEWHERE,
        /** A newer revision took the URN while this document was being written. */
        SUPERSEDED,
        /** An operator deleted the CBOM header while this document was being written. */
        DELETED,
        /** Another attempt completed the same CBOM between batches. */
        ALREADY_SYNCED,
        /** Partial extraction could not establish a safe replacement for a prior source. */
        UNACCOUNTED_REKEY
    }

    /**
     * Takes this CBOM's asset-sync lock and the alias decision lock for one batch transaction, or says why the batch
     * must not be written.
     *
     * @return {@code null} when the batch may proceed
     */
    private BatchOutcome claimBatch(UUID cbomUuid) {
        if (!clusterSynchronizer.tryLock(CbomLockKeys.assetSync(cbomUuid))) {
            return BatchOutcome.LOCKED_ELSEWHERE;
        }
        // A newer revision can commit while this batch waits for the alias lock. Check supersession only after
        // both locks are held, before the first asset row lock. Newer finalization checks for earlier sources
        // under the same alias lock.
        clusterSynchronizer.lock(CbomLockKeys.ALIAS_DECISIONS);
        if (cbomRepository.hasIngestedLaterVersion(cbomUuid)) {
            return BatchOutcome.SUPERSEDED;
        }
        // The same reasoning as the supersession re-read, for the other thing that can happen to this CBOM in the gap:
        // a deletion withdraws the inventory and removes the header under this very lock. Writing a source row against
        // a cbom_uuid that is gone violates crypto_asset_source_to_cbom_key -- a noisy failed document whose markFailed
        // then updates no row, because there is no row. One indexed lookup, next to the one already here.
        if (!cbomRepository.existsById(cbomUuid)) {
            return BatchOutcome.DELETED;
        }
        if (cbomRepository.findAssetSyncState(cbomUuid).orElse(null) == CbomAssetSyncState.SYNCED) {
            return BatchOutcome.ALREADY_SYNCED;
        }
        return null;
    }

    private record AssetBatchResult(BatchOutcome outcome, Set<UUID> written, Set<String> refuted) {
    }

    /**
     * Checks one batch under the cluster lock. Writes only when the pass still accepts sources and all claims hold.
     */
    private AssetBatchResult writeBatchUnderClusterLock(UUID cbomUuid, List<CbomAssetExtractor.ExtractedAsset> batch,
            OffsetDateTime seenAt, boolean checkOnly, Optional<Set<String>> extractedRefsWhenPartial,
            int verdictBatchSize) {
        final BatchOutcome refused = claimBatch(cbomUuid);
        if (refused != null) {
            return new AssetBatchResult(refused, Set.of(), Set.of());
        }

        // A set, not a list: the verdict pass reads each row back once, after every source of the batch has been
        // merged into it.
        final Set<UUID> written = new LinkedHashSet<>();
        // In uuid order, which is the order CryptoAssetPqcVerdictWriter.applyStaleBatch takes crypto_asset row
        // locks in. Every asset an ingest creates is immediately on the sweep's work list -- upsertIdentity leaves
        // pqc_evaluated_revision null -- and the sweep holds a different cluster lock, so the two do run at once; two
        // transactions locking an overlapping row set in opposite orders deadlock, and on this side the loser fails
        // the whole document and waits out cbomSyncIngestRetryAfterSeconds. An asset with no row yet sorts last and
        // keeps
        // document order: its uuid is minted by the insert, so there is nothing to order it by and no lock the sweep
        // can be waiting on. The resolution is a plain read, so a row another node inserts in between is ordered as
        // new -- which narrows the window rather than closing it, and is why the sweep's own retry-one-at-a-time path
        // stays the backstop.
        final Map<String, UUID> rows = new LinkedHashMap<>();
        Set<String> refuted = new LinkedHashSet<>();
        for (CbomAssetExtractor.ExtractedAsset asset : batch) {
            assetRepository.findUuidByIdentityKey(asset.identityKey()).ifPresent(uuid -> {
                rows.put(asset.identityKey(), uuid);
                CbomAssetExtractor.CertificateClaim claim = asset.certificateClaim();
                if (isRefutedCertificateClaim(claim, uuid)) {
                    refuted.add(claim.digest());
                }
            });
        }
        if (checkOnly || !refuted.isEmpty()) {
            return new AssetBatchResult(BatchOutcome.WRITTEN, Set.of(), refuted);
        }
        if (extractedRefsWhenPartial.isPresent()
                && !detachService.canReconcilePartialRekey(cbomUuid, extractedRefsWhenPartial.get())) {
            return new AssetBatchResult(BatchOutcome.UNACCOUNTED_REKEY, Set.of(), Set.of());
        }
        final List<CbomAssetExtractor.ExtractedAsset> ordered = batch
                .stream()
                .sorted(Comparator
                        .comparing((CbomAssetExtractor.ExtractedAsset asset) -> rows.containsKey(asset.identityKey())
                                ? 0
                                : 1)
                        .thenComparing(asset -> rows.get(asset.identityKey()),
                                Comparator.nullsLast(DATABASE_UUID_ORDER)))
                .toList();
        for (CbomAssetExtractor.ExtractedAsset asset : ordered) {
            final UUID assetUuid = assetWriter.upsertIdentity(asset.identityKey(), fieldsOf(asset), asset.guard());
            if (asset.certificateClaim() == null) {
                sourceWriter
                        .upsertSource(
                                assetUuid, cbomUuid, propertiesOf(asset), new SourceObservation(asset.evidence(),
                                        asset.reportedOccurrences(), asset.application(), asset.searchOccurrences()),
                                asset.storedBomRefs(), seenAt);
            } else {
                sourceWriter.upsertCertificateSource(assetUuid, cbomUuid, propertiesOf(asset), asset, seenAt);
            }
            written.add(assetUuid);
        }
        for (List<UUID> verdictBatch : batches(List.copyOf(written), verdictBatchSize)) {
            stampVerdicts(new LinkedHashSet<>(verdictBatch));
        }
        return new AssetBatchResult(BatchOutcome.WRITTEN, written, Set.of());
    }

    /** The alias decision lock keeps source facts stable until the checked attachments commit. */
    private boolean isRefutedCertificateClaim(CbomAssetExtractor.CertificateClaim claim, UUID uuid) {
        return claim != null && !claim.facts().isEmpty()
                && sourceWriter
                        .retainedCertificateFacts(uuid)
                        .stream()
                        .anyMatch(facts -> extractor.contradictsRetainedCertificate(claim, facts));
    }

    /** The kinds a certificate or key names one of; two of a kind are ambiguous and resolve to nothing. */
    private static final Set<CryptoAssetReferenceKind> SINGULAR_REFERENCES = Set
            .of(CryptoAssetReferenceKind.SUBJECT_PUBLIC_KEY, CryptoAssetReferenceKind.SIGNATURE_ALGORITHM,
                    CryptoAssetReferenceKind.KEY_ALGORITHM);

    /**
     * Records every certificate's, key's and protocol's references, resolved to the assets their targets became.
     *
     * <p>
     * After every batch rather than inside one: a certificate's key may sit in a later batch, and until its row exists
     * the reference has nothing to resolve to. Replaced on every ingest, including with nothing, so a reference the
     * document no longer makes does not outlive it.
     */
    private BatchOutcome writeReferences(UUID cbomUuid, List<CbomAssetExtractor.ExtractedAsset> assets,
            OffsetDateTime seenAt, int batchSize) {
        final Map<String, String> assetByRef = new HashMap<>();
        for (CbomAssetExtractor.ExtractedAsset asset : assets) {
            asset.bomRefs().forEach(ref -> assetByRef.put(ref, asset.identityKey()));
        }
        final Map<Boolean, List<CbomAssetExtractor.ExtractedAsset>> referrers = assets
                .stream()
                .filter(CbomAssetIngestService::makesReferences)
                .collect(Collectors
                        .partitioningBy(asset -> assetType(asset) == CryptographicAssetType.RELATED_CRYPTO_MATERIAL));
        // Complete key references before stamping the certificates that read those keys.
        for (List<CbomAssetExtractor.ExtractedAsset> stage : List.of(referrers.get(true), referrers.get(false))) {
            for (List<CbomAssetExtractor.ExtractedAsset> batch : batches(stage, batchSize)) {
                final BatchOutcome outcome = transactionHandler
                        .runInNewTransaction(
                                () -> writeReferencesUnderClusterLock(cbomUuid, batch, seenAt, assetByRef));
                if (outcome != BatchOutcome.WRITTEN) {
                    return outcome;
                }
            }
        }
        return BatchOutcome.WRITTEN;
    }

    private static boolean makesReferences(CbomAssetExtractor.ExtractedAsset asset) {
        return switch (assetType(asset)) {
            case CERTIFICATE, PROTOCOL, RELATED_CRYPTO_MATERIAL -> true;
            default -> false;
        };
    }

    private static CryptographicAssetType assetType(CbomAssetExtractor.ExtractedAsset asset) {
        return PqcEvaluator.assetTypeOf(asset.normalized().assetType());
    }

    /** In uuid order, the order every other inventory writer takes {@code crypto_asset} row locks in. */
    private BatchOutcome writeReferencesUnderClusterLock(UUID cbomUuid, List<CbomAssetExtractor.ExtractedAsset> batch,
            OffsetDateTime seenAt, Map<String, String> assetByRef) {
        final BatchOutcome refused = claimBatch(cbomUuid);
        if (refused != null) {
            return refused;
        }
        final Map<UUID, CbomAssetExtractor.ExtractedAsset> byUuid = new TreeMap<>(DATABASE_UUID_ORDER);
        for (CbomAssetExtractor.ExtractedAsset asset : batch) {
            assetRepository.findUuidByIdentityKey(asset.identityKey()).ifPresent(uuid -> byUuid.put(uuid, asset));
        }
        byUuid
                .forEach((assetUuid, asset) -> referenceWriter
                        .replaceReferences(assetUuid, cbomUuid, seenAt, resolve(asset.references(), assetByRef)));
        // Their verdicts were stamped with the batch that wrote them, before the references they are read from.
        stampVerdicts(byUuid.keySet());
        return BatchOutcome.WRITTEN;
    }

    private List<ResolvedAssetReference> resolve(List<AssetReferences.Reference> references,
            Map<String, String> assetByRef) {
        final Map<CryptoAssetReferenceKind, Integer> perKind = new EnumMap<>(CryptoAssetReferenceKind.class);
        references.forEach(reference -> perKind.merge(reference.kind(), 1, Integer::sum));
        final Map<CryptoAssetReferenceKind, Integer> ordinals = new EnumMap<>(CryptoAssetReferenceKind.class);
        final List<ResolvedAssetReference> resolved = new ArrayList<>(references.size());
        for (AssetReferences.Reference reference : references) {
            final int ordinal = ordinals.merge(reference.kind(), 1, Integer::sum) - 1;
            final boolean ambiguous = SINGULAR_REFERENCES.contains(reference.kind())
                    && perKind.get(reference.kind()) > 1;
            final String target = ambiguous ? null : assetByRef.get(reference.ref());
            final UUID targetUuid = target == null ? null : assetRepository.findUuidByIdentityKey(target).orElse(null);
            resolved
                    .add(new ResolvedAssetReference(reference.kind(), ordinal, reference.ref(), reference.suite(),
                            targetUuid));
        }
        return resolved;
    }

    /**
     * Hands this revision's place to the version that supersedes it: whatever it had already written is withdrawn, and
     * the row is settled as synced without claiming a sync of its own.
     *
     * <p>
     * The withdrawal is what makes the write-off safe. A revision can reach this point with part of an inventory
     * already attached -- a run that failed partway, or one a newer revision overtook between batches -- and marking it
     * synced without giving those links back would strand that partial contribution for ever: nothing moves a
     * {@code SYNCED} row back onto a work list, and the withdrawal half of supersession only ever runs from the
     * <em>ingesting</em> version, which has already been and gone.
     *
     * <p>
     * An incomplete withdrawal leaves the row owing the unit rather than marking it synced, so the next run finishes
     * what this one started.
     *
     * <p>
     * The ingest report goes with the contribution. A revision refused for a repeated bom-ref carries findings saying
     * so; once a later version owns the URN this row reports {@code SYNCED}, and findings left beside that state
     * describe an attempt whose outcome no longer stands.
     */
    private IngestOutcome supersede(UUID cbomUuid, CbomAssetSyncState entryState, CbomSyncPolicy policy) {
        final CbomAssetDetachService.Withdrawal withdrawn = detachService.withdraw(cbomUuid, policy.assetBatchSize());
        if (!withdrawn.complete()) {
            return lockedElsewhere(cbomUuid, entryState);
        }
        if (withdrawn.detached() > 0) {
            log
                    .debug("CBOM asset ingest: CBOM {} is superseded; withdrew the {} links it had already contributed",
                            cbomUuid, withdrawn.detached());
        }
        clearReport(cbomUuid);
        runInOwnTransaction(() -> stateWriter.markSuperseded(cbomUuid));
        return IngestOutcome.SUPERSEDED;
    }

    /**
     * Stamps the PQC verdict of every asset this batch touched, reading each row back after its sources were merged.
     *
     * <p>
     * Read back rather than evaluated from the document: an asset several CBOMs report is evaluated on the payload the
     * merge elected, not on whichever document happened to arrive last. Stamping here rather than leaving the rows to
     * {@code PqcVerdictSweeper} is a latency decision -- a row never evaluated is already stale to the sweep -- and it
     * matters most on the first ingest, when the sweep has the largest backlog it will ever have.
     *
     * <p>
     * Being a latency decision, it must not be able to fail the unit of work. A row the rules cannot evaluate receives
     * the same explicit UNKNOWN verdict as the sweep records. A verdict write that fails leaves the row stale for the
     * sweep; letting that exception out would roll back the whole batch and fail the document.
     */
    private void stampVerdicts(Set<UUID> assetUuids) {
        final List<PqcStaleVerdictRow> rows = assetRepository.verdictRowsByUuids(assetUuids);
        final Map<UUID, List<PqcReferences.Reference>> references = referenceReader.load(rows);
        for (PqcStaleVerdictRow row : rows) {
            stampVerdict(row, references);
        }
    }

    private void stampVerdict(PqcStaleVerdictRow row, Map<UUID, List<PqcReferences.Reference>> references) {
        try {
            PqcReferences read = referencesForVerdict(row, references);
            assetWriter
                    .applyPqcVerdict(row, evaluateVerdict(row, read), read.basis())
                    .flatMap(PqcVerdictWriteResult::notReadyEventData)
                    .map(CryptoAssetPqcNotReadyEventHandler::constructEventMessage)
                    .ifPresent(this::announceAfterCommit);
        } catch (RuntimeException e) {
            meterRegistry.counter(VERDICT_FAILED_METRIC).increment();
            log
                    .warn("CBOM asset ingest: stamping the post-quantum verdict failed for cryptographic asset {}; leaving it to the sweep",
                            row.uuid(), e);
        }
    }

    private PqcReferences referencesForVerdict(PqcStaleVerdictRow row,
            Map<UUID, List<PqcReferences.Reference>> references) {
        try {
            return PqcReferenceReader.forRow(row, mergedPayload(row), references);
        } catch (RuntimeException e) {
            meterRegistry.counter(VERDICT_FAILED_METRIC).increment();
            log
                    .warn("CBOM asset ingest: PQC references failed for cryptographic asset {}; evaluating without references",
                            row.uuid(), e);
            return PqcReferences.NONE;
        }
    }

    private PqcDecision evaluateVerdict(PqcStaleVerdictRow row, PqcReferences references) {
        try {
            final JsonNode merged = mergedPayload(row);
            return evaluator
                    .evaluate(evaluator.fromStoredRow(row.fields(), merged),
                            PqcEvaluator.nistQuantumSecurityLevel(merged), references);
        } catch (RuntimeException e) {
            meterRegistry.counter(VERDICT_FAILED_METRIC).increment();
            log
                    .warn("CBOM asset ingest: PQC evaluation failed for cryptographic asset {}; recording UNKNOWN",
                            row.uuid(), e);
            return PqcDecision.evaluationFailed();
        }
    }

    private static JsonNode mergedPayload(PqcStaleVerdictRow row) {
        try {
            return row.mergedCryptoPropertiesJson() == null
                    ? null
                    : JSON_COLUMN.readTree(row.mergedCryptoPropertiesJson());
        } catch (com.fasterxml.jackson.core.JsonProcessingException e) {
            throw new IllegalStateException("The stored merged cryptographic properties could not be read", e);
        }
    }

    /**
     * Gives the claim back when another node is already ingesting this CBOM. Nothing else records the outcome, so
     * without this the row keeps the {@code IN_PROGRESS} the claim wrote: out of the pending list, into the retry list,
     * and invisible for {@code cbomSyncIngestRetryAfterSeconds} -- a whole run skipped over work no node is doing.
     */
    private IngestOutcome lockedElsewhere(UUID cbomUuid, CbomAssetSyncState entryState) {
        if (entryState != null && entryState != CbomAssetSyncState.SYNCED) {
            runInOwnTransaction(() -> stateWriter.releaseClaim(cbomUuid, entryState));
        }
        return IngestOutcome.LOCKED_ELSEWHERE;
    }

    private IngestOutcome refuse(UUID cbomUuid, String reason) {
        runInOwnTransaction(() -> stateWriter.markFailed(cbomUuid, reason));
        return IngestOutcome.REFUSED;
    }

    /**
     * Refuses the document for what the document says, and counts the refusal towards {@link #MAX_CONTENT_REFUSALS}.
     *
     * <p>
     * These refusals describe document content the backlog would otherwise read and refuse on every run because asset
     * ingest has no terminal refusal state. The retry list stops offering a row at the bound; every transient failure
     * still goes through {@link #refuse} and is retried as it always was.
     */
    private IngestOutcome refuseForContent(UUID cbomUuid, String reason) {
        runInOwnTransaction(() -> stateWriter.markRefusedForContent(cbomUuid, reason));
        return IngestOutcome.REFUSED;
    }

    private IngestOutcome fail(UUID cbomUuid, String reason) {
        runInOwnTransaction(() -> stateWriter.markFailed(cbomUuid, reason));
        return IngestOutcome.FAILED;
    }

    private void announceAfterCommit(EventMessage eventMessage) {
        afterCommit.run(() -> eventProducer.produceOrLogLoss(eventMessage));
    }

    /** Where the state writes get their independence: the writer is {@code REQUIRED} and would otherwise join. */
    private void runInOwnTransaction(Runnable write) {
        transactionHandler.runInNewTransaction(write);
    }

    private static <T> List<List<T>> batches(List<T> assets, int batchSize) {
        final List<List<T>> batches = new ArrayList<>();
        for (int from = 0; from < assets.size(); from += batchSize) {
            batches.add(assets.subList(from, Math.min(from + batchSize, assets.size())));
        }
        return batches;
    }

    private static CryptoAssetIdentityFields fieldsOf(CbomAssetExtractor.ExtractedAsset asset) {
        return CryptoAssetIdentityFields
                .of(PqcEvaluator.assetTypeOf(asset.normalized().assetType()), asset.normalized());
    }

    /** The measure the cross-source merge itself elects on, so the fold inside a document agrees with it. */
    private static int leafCountOf(CbomAssetExtractor.ExtractedAsset asset) {
        final Map<String, Object> properties = propertiesOf(asset);
        return properties == null ? 0 : CryptoPropertiesDigest.of(properties).leafCount();
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> propertiesOf(CbomAssetExtractor.ExtractedAsset asset) {
        final JsonNode retained = asset.retainedProperties();
        return retained == null || retained.isNull() ? null : JSON_COLUMN.convertValue(retained, Map.class);
    }

    /**
     * The operator-visible half of a failure.
     *
     * <p>
     * A driver message is never it: a constraint violation's DETAIL line carries the failing row, and for
     * {@code crypto_asset} that row carries the identity key. But most of what reaches here is not a constraint
     * violation at all -- a guard refused because an alias already merges the asset, an identity key of the wrong
     * shape, a lock that could not be acquired -- and translating those as "it would violate a database constraint"
     * says something false to the one person who could act on it. A {@link ValidationException} is text the inventory's
     * own writers shaped for an operator, so it is passed through; everything else goes to the translator, which reads
     * the violated constraint's <em>name</em> and never the exception's message.
     */
    private static String safeReason(RuntimeException e) {
        if (e instanceof ValidationException && e.getMessage() != null) {
            return e.getMessage();
        }
        return CryptoAssetConstraintTranslator.describe(e);
    }
}
