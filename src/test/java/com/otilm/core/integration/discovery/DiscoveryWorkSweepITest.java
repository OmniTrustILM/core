package com.otilm.core.integration.discovery;

import com.otilm.api.model.core.discovery.DiscoveryMessageSeverity;
import com.otilm.api.model.core.discovery.DiscoveryStatus;
import com.otilm.core.cluster.ClusterOperation;
import com.otilm.core.cluster.ClusterOperationSynchronizer;
import com.otilm.core.dao.entity.ConnectorInterfaceEntity;
import com.otilm.core.dao.entity.Discovery;
import com.otilm.core.dao.entity.DiscoveryMessage;
import com.otilm.core.dao.entity.DiscoveryWork;
import com.otilm.core.dao.repository.ConnectorInterfaceRepository;
import com.otilm.core.dao.repository.ConnectorRepository;
import com.otilm.core.dao.repository.DiscoveryMessageRepository;
import com.otilm.core.dao.repository.DiscoveryRepository;
import com.otilm.core.dao.repository.DiscoveryWorkRepository;
import com.otilm.core.messaging.jms.listeners.discovery.DiscoveryRunReaper;
import com.otilm.core.messaging.jms.listeners.discovery.DiscoveryWorkClaimer;
import com.otilm.core.messaging.jms.listeners.discovery.DiscoveryWorkListener;
import com.otilm.core.messaging.model.DiscoveryWorkMessage;
import com.otilm.core.model.discovery.DiscoveryWorkType;
import com.otilm.core.service.handler.discovery.DiscoveryWorkLease;
import com.otilm.core.service.handler.discovery.DiscoveryWorkTick;
import com.otilm.core.service.writer.discovery.DiscoveryWorkWriter;
import com.otilm.core.util.BaseSpringBootTest;
import com.otilm.core.util.DiscoveryCheckpointFixture;
import com.otilm.core.util.DiscoveryInterfaceFixture;
import java.time.Duration;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import javax.sql.DataSource;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Cluster-level behaviour of the discovery work sweep against the real PostgreSQL container: the advisory lock admits
 * one claimer at a time, a claimed row is atomically rescheduled so a window publishes it once, and the reaper honours
 * the work-lost grace window and the stopped-run expiry. Not {@code @Transactional}: the claimer and reaper commit
 * their own transactions, so seeded data must be committed too ({@code TestDatabaseCleaner} wipes it between tests).
 */
class DiscoveryWorkSweepITest extends BaseSpringBootTest {

    private static final long AWAIT_TIMEOUT_SECONDS = 15;

    @Autowired
    private DiscoveryWorkClaimer claimer;
    @Autowired
    private DiscoveryRunReaper reaper;
    @Autowired
    private DiscoveryRepository discoveryRepository;
    @Autowired
    private ConnectorRepository connectorRepository;
    @Autowired
    private ConnectorInterfaceRepository connectorInterfaceRepository;
    @Autowired
    private DiscoveryWorkRepository workRepository;
    @Autowired
    private DiscoveryWorkWriter workWriter;
    @Autowired
    private DiscoveryMessageRepository messageRepository;
    @Autowired
    private ClusterOperationSynchronizer synchronizer;
    @Autowired
    private PlatformTransactionManager transactionManager;
    @Autowired
    private DataSource testDataSource;
    @Autowired
    private DiscoveryWorkLease workLease;
    @Autowired
    private DiscoveryWorkListener workListener;
    @Value("${discovery.work.lease-duration:PT2M}")
    private Duration leaseDuration;

    private final ExecutorService lockHolderThread = Executors.newSingleThreadExecutor();

    @AfterEach
    void stopLockHolder() {
        lockHolderThread.shutdownNow();
    }

    // ------------------------------------------------------------------ claim

    @Test
    void dueRow_isClaimedOnceAndRescheduledIntoTheNextWindow() {
        UUID runUuid = v2Run(DiscoveryStatus.IN_PROGRESS).getUuid();
        workWriter.schedule(runUuid, DiscoveryWorkType.STATUS, OffsetDateTime.now(ZoneOffset.UTC).minusHours(1));
        OffsetDateTime beforeClaim = OffsetDateTime.now(ZoneOffset.UTC);

        List<DiscoveryWorkMessage> claimed = claimer.claimDueBatch(10, OffsetDateTime.now(ZoneOffset.UTC));

        assertThat(claimed).hasSize(1);
        assertThat(claimed.get(0).discoveryUuid()).isEqualTo(runUuid);
        assertThat(claimed.get(0).workType()).isEqualTo(DiscoveryWorkType.STATUS);
        assertThat(claimed.get(0).attempt()).isZero();
        // The reschedule committed with the claim: attempt advanced, due time pushed past the claim
        // instant — the same window can never publish this row twice.
        var row = workRepository.findAll().get(0);
        assertThat(row.getAttempt()).isEqualTo(1);
        assertThat(row.getNextDueAt()).isAfter(beforeClaim);
    }

    @Test
    void claim_skipsWhileAnotherNodeHoldsTheSweepLock() throws Exception {
        UUID runUuid = v2Run(DiscoveryStatus.IN_PROGRESS).getUuid();
        workWriter.schedule(runUuid, DiscoveryWorkType.STATUS, OffsetDateTime.now(ZoneOffset.UTC).minusHours(1));

        CountDownLatch release = new CountDownLatch(1);
        CompletableFuture<Boolean> acquired = new CompletableFuture<>();
        lockHolderThread.submit(() -> new TransactionTemplate(transactionManager).execute(status -> {
            acquired.complete(synchronizer.tryLock(ClusterOperation.DISCOVERY_WORK_SWEEP));
            try {
                release.await(AWAIT_TIMEOUT_SECONDS, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            return null;
        }));
        assertThat(acquired.get(AWAIT_TIMEOUT_SECONDS, TimeUnit.SECONDS)).isTrue();

        try {
            assertThat(claimer.claimDueBatch(10, OffsetDateTime.now(ZoneOffset.UTC)))
                    .as("contended claim must skip, not block")
                    .isEmpty();
            var row = workRepository.findAll().get(0);
            assertThat(row.getAttempt()).as("a skipped claim must not touch the row").isZero();
        } finally {
            release.countDown();
        }
        lockHolderThread.shutdown();
        assertThat(lockHolderThread.awaitTermination(AWAIT_TIMEOUT_SECONDS, TimeUnit.SECONDS)).isTrue();

        assertThat(claimer.claimDueBatch(10, OffsetDateTime.now(ZoneOffset.UTC)))
                .as("released lock frees the window")
                .hasSize(1);
    }

    @Test
    void skipsADueRow_whenItsLeaseIsLive() {
        // given
        UUID runUuid = v2Run(DiscoveryStatus.IN_PROGRESS).getUuid();
        workWriter.schedule(runUuid, DiscoveryWorkType.STATUS, OffsetDateTime.now(ZoneOffset.UTC).minusHours(1));
        var liveUntil = OffsetDateTime.now(ZoneOffset.UTC).plusMinutes(1);
        leaseRow(runUuid, DiscoveryWorkType.STATUS, UUID.randomUUID(), liveUntil);

        // when
        List<DiscoveryWorkMessage> claimed = claimer.claimDueBatch(10, OffsetDateTime.now(ZoneOffset.UTC));

        // then
        assertThat(claimed).isEmpty();
    }

    @Test
    void takesADueRowWithANewToken_whenItsLeaseHasExpired() {
        // given
        UUID runUuid = v2Run(DiscoveryStatus.IN_PROGRESS).getUuid();
        workWriter.schedule(runUuid, DiscoveryWorkType.STATUS, OffsetDateTime.now(ZoneOffset.UTC).minusHours(1));
        var expiredToken = UUID.randomUUID();
        leaseRow(runUuid, DiscoveryWorkType.STATUS, expiredToken, OffsetDateTime.now(ZoneOffset.UTC).minusSeconds(1));

        // when
        List<DiscoveryWorkMessage> claimed = claimer.claimDueBatch(10, OffsetDateTime.now(ZoneOffset.UTC));

        // then
        assertThat(claimed)
                .singleElement()
                .extracting(DiscoveryWorkMessage::leaseToken)
                .isNotNull()
                .isNotEqualTo(expiredToken);
    }

    @Test
    void claimsNothing_whenATickLeasedTheRowAfterTheSweepReadIt() {
        // given
        UUID runUuid = v2Run(DiscoveryStatus.IN_PROGRESS).getUuid();
        workWriter.schedule(runUuid, DiscoveryWorkType.DRAIN, OffsetDateTime.now(ZoneOffset.UTC).minusMinutes(1));
        var admittedMeanwhile = UUID.randomUUID();
        leaseRow(runUuid, DiscoveryWorkType.DRAIN, admittedMeanwhile,
                OffsetDateTime.now(ZoneOffset.UTC).plusMinutes(2));
        var now = OffsetDateTime.now(ZoneOffset.UTC);

        // when
        boolean claimed = workWriter
                .claim(runUuid, DiscoveryWorkType.DRAIN, UUID.randomUUID(), 1, now, now, now.plus(leaseDuration));

        // then
        assertThat(claimed).isFalse();
        assertThat(workRepository.findAll().get(0).getLeaseToken()).isEqualTo(admittedMeanwhile);
    }

    @Test
    void claimsNothing_whenTheRowWasRescheduledPastTheCutoffAfterTheSweepReadIt() {
        // given
        UUID runUuid = v2Run(DiscoveryStatus.IN_PROGRESS).getUuid();
        var sweepCutoff = OffsetDateTime.now(ZoneOffset.UTC);
        workWriter.schedule(runUuid, DiscoveryWorkType.DRAIN, sweepCutoff.minusMinutes(1));
        var pastTheCutoff = sweepCutoff.plusMinutes(10);
        workWriter.reschedule(runUuid, DiscoveryWorkType.DRAIN, 3, pastTheCutoff);
        DiscoveryWork rescheduled = workRepository.findAll().get(0);

        // when
        boolean claimed = workWriter
                .claim(runUuid, DiscoveryWorkType.DRAIN, UUID.randomUUID(), 4, sweepCutoff, sweepCutoff,
                        sweepCutoff.plus(leaseDuration));

        // then
        DiscoveryWork row = workRepository.findAll().get(0);
        assertThat(claimed).isFalse();
        assertThat(row.getAttempt()).isEqualTo(rescheduled.getAttempt());
        assertThat(row.getNextDueAt().toInstant()).isEqualTo(rescheduled.getNextDueAt().toInstant());
        assertThat(row.getLeaseToken()).isNull();
    }

    @Test
    void carriesTheTokenTheRowHolds_whenClaimingIt() {
        // given
        UUID runUuid = v2Run(DiscoveryStatus.IN_PROGRESS).getUuid();
        workWriter.schedule(runUuid, DiscoveryWorkType.DRAIN, OffsetDateTime.now(ZoneOffset.UTC).minusHours(1));
        var beforeClaim = OffsetDateTime.now(ZoneOffset.UTC);

        // when
        List<DiscoveryWorkMessage> claimed = claimer.claimDueBatch(10, OffsetDateTime.now(ZoneOffset.UTC));

        // then
        DiscoveryWork row = workRepository.findAll().get(0);
        assertThat(claimed).singleElement().extracting(DiscoveryWorkMessage::leaseToken).isEqualTo(row.getLeaseToken());
        assertThat(row.getLeaseExpiresAt()).isAfter(beforeClaim);
    }

    // ------------------------------------------------------------------ the lease across sweeps

    @Test
    void publishesNoSecondTick_whenTheRowComesDueWhileItsTickStillHoldsIt() {
        // given
        UUID runUuid = v2Run(DiscoveryStatus.IN_PROGRESS).getUuid();
        workWriter.schedule(runUuid, DiscoveryWorkType.DRAIN, OffsetDateTime.now(ZoneOffset.UTC).minusMinutes(1));
        DiscoveryWorkMessage claimed = claimer.claimDueBatch(10, OffsetDateTime.now(ZoneOffset.UTC)).getFirst();
        DiscoveryWorkTick workingTick = workLease.admit(claimed).orElseThrow();
        var admittedAt = OffsetDateTime.now(ZoneOffset.UTC).minusSeconds(70);
        var dueAgain = OffsetDateTime.now(ZoneOffset.UTC).minusSeconds(20);
        setLease(runUuid, DiscoveryWorkType.DRAIN, workingTick.token(), admittedAt.plus(leaseDuration), dueAgain);

        // when
        List<DiscoveryWorkMessage> sweptAgain = claimer.claimDueBatch(10, OffsetDateTime.now(ZoneOffset.UTC));

        // then
        assertThat(sweptAgain).isEmpty();
    }

    @Test
    void refusesAQueuedTick_whenAReclaimOutlivedIt() {
        // given
        UUID runUuid = v2Run(DiscoveryStatus.IN_PROGRESS).getUuid();
        workWriter.schedule(runUuid, DiscoveryWorkType.DRAIN, OffsetDateTime.now(ZoneOffset.UTC).minusMinutes(1));
        DiscoveryWorkMessage queuedTooLong = claimer.claimDueBatch(10, OffsetDateTime.now(ZoneOffset.UTC)).getFirst();
        var past = OffsetDateTime.now(ZoneOffset.UTC).minusSeconds(1);
        setLease(runUuid, DiscoveryWorkType.DRAIN, queuedTooLong.leaseToken(), past, past);
        DiscoveryWorkMessage reclaim = claimer.claimDueBatch(10, OffsetDateTime.now(ZoneOffset.UTC)).getFirst();
        // Ended meanwhile, so a drain tick that ran would drop its own row -- the one write the old message could make.
        Discovery run = discoveryRepository.findByUuid(runUuid).orElseThrow();
        run.setStatus(DiscoveryStatus.COMPLETED);
        discoveryRepository.saveAndFlush(run);

        // when
        workListener.processMessage(queuedTooLong);

        // then
        assertThat(workRepository.findAll())
                .singleElement()
                .extracting(DiscoveryWork::getLeaseToken)
                .isEqualTo(reclaim.leaseToken());
    }

    @Test
    void claimsTheRowAgain_whenItsHolderDiedAndTheLeaseRanOut() {
        // given
        UUID runUuid = v2Run(DiscoveryStatus.IN_PROGRESS).getUuid();
        workWriter.schedule(runUuid, DiscoveryWorkType.STATUS, OffsetDateTime.now(ZoneOffset.UTC).minusMinutes(1));
        DiscoveryWorkMessage neverConsumed = claimer.claimDueBatch(10, OffsetDateTime.now(ZoneOffset.UTC)).getFirst();
        var claimedAt = OffsetDateTime.now(ZoneOffset.UTC).minus(leaseDuration).minusSeconds(1);
        setLease(runUuid, DiscoveryWorkType.STATUS, neverConsumed.leaseToken(), claimedAt.plus(leaseDuration),
                claimedAt.plus(leaseDuration));

        // when
        List<DiscoveryWorkMessage> sweptAgain = claimer.claimDueBatch(10, OffsetDateTime.now(ZoneOffset.UTC));

        // then
        assertThat(sweptAgain)
                .singleElement()
                .extracting(DiscoveryWorkMessage::leaseToken)
                .isNotEqualTo(neverConsumed.leaseToken());
    }

    @Test
    void claimsTheRowAgain_whenItsAdmittedTickDiedAndTheLeaseRanOut() {
        // given
        UUID runUuid = v2Run(DiscoveryStatus.IN_PROGRESS).getUuid();
        workWriter.schedule(runUuid, DiscoveryWorkType.DRAIN, OffsetDateTime.now(ZoneOffset.UTC).minusMinutes(1));
        DiscoveryWorkMessage claimed = claimer.claimDueBatch(10, OffsetDateTime.now(ZoneOffset.UTC)).getFirst();
        DiscoveryWorkTick diedWithItsNode = workLease.admit(claimed).orElseThrow();
        var lastRenewedAt = OffsetDateTime.now(ZoneOffset.UTC).minus(leaseDuration).minusSeconds(1);
        setLease(runUuid, DiscoveryWorkType.DRAIN, diedWithItsNode.token(), lastRenewedAt.plus(leaseDuration),
                lastRenewedAt);

        // when
        List<DiscoveryWorkMessage> sweptAgain = claimer.claimDueBatch(10, OffsetDateTime.now(ZoneOffset.UTC));

        // then
        assertThat(sweptAgain)
                .singleElement()
                .extracting(DiscoveryWorkMessage::leaseToken)
                .isNotEqualTo(diedWithItsNode.token());
    }

    // ------------------------------------------------------------------ lifecycle clears the lease

    @Test
    void claimsALeasedRowAtOnce_whenItIsExpedited() {
        // given
        UUID runUuid = v2Run(DiscoveryStatus.STOPPED).getUuid();
        workWriter.schedule(runUuid, DiscoveryWorkType.STATUS, OffsetDateTime.now(ZoneOffset.UTC).plusMinutes(5));
        var staleTickToken = UUID.randomUUID();
        leaseRow(runUuid, DiscoveryWorkType.STATUS, staleTickToken, OffsetDateTime.now(ZoneOffset.UTC).plusMinutes(1));

        // when
        workWriter.expedite(runUuid, DiscoveryWorkType.STATUS, OffsetDateTime.now(ZoneOffset.UTC));

        // then
        assertThat(workRepository.findAll().get(0).getLeaseToken()).isNull();
        assertThat(claimer.claimDueBatch(10, OffsetDateTime.now(ZoneOffset.UTC)))
                .as("a resume must not wait out the lease of a tick that read the run before it")
                .singleElement()
                .extracting(DiscoveryWorkMessage::leaseToken)
                .isNotEqualTo(staleTickToken);
    }

    @Test
    void clearsALiveLease_whenTheRowIsScheduledAfresh() {
        // given
        UUID runUuid = v2Run(DiscoveryStatus.IN_PROGRESS).getUuid();
        workWriter.schedule(runUuid, DiscoveryWorkType.DRAIN, OffsetDateTime.now(ZoneOffset.UTC).plusMinutes(5));
        leaseRow(runUuid, DiscoveryWorkType.DRAIN, UUID.randomUUID(),
                OffsetDateTime.now(ZoneOffset.UTC).plusMinutes(1));

        // when
        workWriter.schedule(runUuid, DiscoveryWorkType.DRAIN, OffsetDateTime.now(ZoneOffset.UTC));

        // then
        DiscoveryWork row = workRepository.findAll().get(0);
        assertThat(row.getLeaseToken()).isNull();
        assertThat(row.getLeaseExpiresAt()).isNull();
    }

    @Test
    void clearsALiveLease_whenTheAttemptIsResetFromBelowTheTarget() {
        // given
        UUID runUuid = v2Run(DiscoveryStatus.IN_PROGRESS).getUuid();
        workWriter.schedule(runUuid, DiscoveryWorkType.STATUS, OffsetDateTime.now(ZoneOffset.UTC).plusMinutes(5));
        var attemptBelowTarget = 1;
        workWriter
                .reschedule(runUuid, DiscoveryWorkType.STATUS, attemptBelowTarget,
                        OffsetDateTime.now(ZoneOffset.UTC).plusMinutes(5));
        leaseRow(runUuid, DiscoveryWorkType.STATUS, UUID.randomUUID(),
                OffsetDateTime.now(ZoneOffset.UTC).plusMinutes(1));

        // when
        workWriter.resetAttempt(runUuid, DiscoveryWorkType.STATUS, 4);

        // then
        DiscoveryWork row = workRepository.findAll().get(0);
        assertThat(row.getLeaseToken()).isNull();
        assertThat(row.getAttempt()).as("a reset only ever lowers the counter").isEqualTo(attemptBelowTarget);
    }

    // ------------------------------------------------------------------ reaper: work lost

    @Test
    void reap_leavesAFreshWorkLessRunAlone() {
        UUID runUuid = v2Run(DiscoveryStatus.IN_PROGRESS).getUuid();

        reaper.reap();

        assertThat(discoveryRepository.findByUuid(runUuid).orElseThrow().getStatus())
                .as("the initiate window (younger than reap-grace) is not a loss")
                .isEqualTo(DiscoveryStatus.IN_PROGRESS);
    }

    @Test
    void reap_failsAWorkLessRunPastTheGraceWindow() {
        Discovery run = v2Run(DiscoveryStatus.IN_PROGRESS);
        backdateCreated(run.getUuid(), OffsetDateTime.now(ZoneOffset.UTC).minusMinutes(10));

        reaper.reap();

        Discovery reaped = discoveryRepository.findByUuid(run.getUuid()).orElseThrow();
        assertThat(reaped.getStatus()).isEqualTo(DiscoveryStatus.FAILED);
        assertThat(reaped.getMessage()).contains("work lost");
        assertThat(reaped.getEndTime()).isNotNull();
        assertThat(reaped.getCheckpoint()).isNull();
    }

    @Test
    void reap_ignoresARunWhoseAgendaIsAlive() {
        Discovery run = v2Run(DiscoveryStatus.IN_PROGRESS);
        backdateCreated(run.getUuid(), OffsetDateTime.now(ZoneOffset.UTC).minusMinutes(10));
        workWriter.schedule(run.getUuid(), DiscoveryWorkType.STATUS, OffsetDateTime.now(ZoneOffset.UTC).plusMinutes(1));

        reaper.reap();

        assertThat(discoveryRepository.findByUuid(run.getUuid()).orElseThrow().getStatus())
                .isEqualTo(DiscoveryStatus.IN_PROGRESS);
    }

    @Test
    void reap_ignoresV1Runs() {
        Discovery run = new Discovery();
        run.setName("legacy-scan");
        run.setKind("IP-HostName");
        run.setStatus(DiscoveryStatus.IN_PROGRESS);
        run.setConnectorStatus(DiscoveryStatus.IN_PROGRESS);
        run.setConnectorUuid(UUID.randomUUID());
        run.setConnectorName("network-discovery");
        UUID runUuid = discoveryRepository.saveAndFlush(run).getUuid();
        backdateCreated(runUuid, OffsetDateTime.now(ZoneOffset.UTC).minusHours(20));

        reaper.reap();

        assertThat(discoveryRepository.findByUuid(runUuid).orElseThrow().getStatus())
                .as("v1 runs have no agenda by design; their lifecycle is the v1 flow's")
                .isEqualTo(DiscoveryStatus.IN_PROGRESS);
    }

    // ------------------------------------------------------------------ reaper: stop expiry

    @Test
    void reap_cancelsAStoppedRunPastItsResumeWindow() {
        Discovery run = v2Run(DiscoveryStatus.STOPPED);
        run.setStoppedAt(OffsetDateTime.now(ZoneOffset.UTC).minusDays(8));
        run.setCheckpoint(DiscoveryCheckpointFixture.checkpoint("cursor", "abc"));
        discoveryRepository.saveAndFlush(run);
        workWriter.schedule(run.getUuid(), DiscoveryWorkType.STATUS, OffsetDateTime.now(ZoneOffset.UTC).plusMinutes(1));

        reaper.reap();

        Discovery reaped = discoveryRepository.findByUuid(run.getUuid()).orElseThrow();
        assertThat(reaped.getStatus()).isEqualTo(DiscoveryStatus.CANCELLED);
        assertThat(reaped.getMessage()).contains("Stop expired");
        assertThat(reaped.getEndTime()).isNotNull();
        assertThat(reaped.getCheckpoint()).isNull();
        assertThat(workRepository.existsByDiscoveryUuid(run.getUuid()))
                .as("terminal transition drops the run's agenda rows")
                .isFalse();
        assertThat(messageRepository.findByDiscoveryUuidOrderByIdAsc(run.getUuid()))
                .extracting(DiscoveryMessage::getSeverity)
                .as("the run was stopped on purpose, but nobody chose to lose it")
                .containsExactly(DiscoveryMessageSeverity.WARNING);
    }

    @Test
    void reap_leavesAStoppedRunInsideItsResumeWindow() {
        Discovery run = v2Run(DiscoveryStatus.STOPPED);
        run.setStoppedAt(OffsetDateTime.now(ZoneOffset.UTC).minusDays(1));
        discoveryRepository.saveAndFlush(run);
        workWriter.schedule(run.getUuid(), DiscoveryWorkType.STATUS, OffsetDateTime.now(ZoneOffset.UTC).plusMinutes(1));

        reaper.reap();

        assertThat(discoveryRepository.findByUuid(run.getUuid()).orElseThrow().getStatus())
                .isEqualTo(DiscoveryStatus.STOPPED);
        assertThat(workRepository.existsByDiscoveryUuid(run.getUuid())).isTrue();
    }

    // ------------------------------------------------------------------ fixtures

    /**
     * A committed v2 run row (interface association present). The interface uuid resolves to no row on purpose: the
     * reaper's connector-side cancel is best-effort, and an unresolvable interface exercises exactly that path.
     */
    private Discovery v2Run(DiscoveryStatus status) {
        Discovery run = new Discovery();
        run.setName("v2-scan-" + UUID.randomUUID());
        run.setKind("IP-HostName");
        run.setStatus(status);
        run.setConnectorStatus(status);
        ConnectorInterfaceEntity discoveryInterface = DiscoveryInterfaceFixture
                .v2Interface(connectorRepository, connectorInterfaceRepository);
        run.setConnectorUuid(discoveryInterface.getConnectorUuid());
        run.setConnectorName("network-discovery");
        run.setConnectorInterfaceUuid(discoveryInterface.getUuid());
        return discoveryRepository.saveAndFlush(run);
    }

    /** Stands in for time passing under a lease: sets when it ends and when the row is due. */
    private void setLease(UUID runUuid, DiscoveryWorkType workType, UUID token, OffsetDateTime expiresAt,
            OffsetDateTime nextDueAt) {
        new JdbcTemplate(testDataSource)
                .update("UPDATE " + dbSchema + ".discovery_work SET lease_token = ?, lease_expires_at = ?, "
                        + "next_due_at = ? WHERE discovery_uuid = ? AND work_type = ?", token, expiresAt, nextDueAt,
                        runUuid, workType.name());
    }

    /** Puts a row under a lease as a claim on another node would have, without going through the sweep. */
    private void leaseRow(UUID runUuid, DiscoveryWorkType workType, UUID token, OffsetDateTime expiresAt) {
        new JdbcTemplate(testDataSource)
                .update("UPDATE " + dbSchema + ".discovery_work SET lease_token = ?, lease_expires_at = ? "
                        + "WHERE discovery_uuid = ? AND work_type = ?", token, expiresAt, runUuid, workType.name());
    }

    /** {@code i_cre} is database-audited and not writable through the entity, so age runs at the SQL level. */
    private void backdateCreated(UUID runUuid, OffsetDateTime created) {
        new JdbcTemplate(testDataSource)
                .update("UPDATE " + dbSchema + ".discovery SET i_cre = ? WHERE uuid = ?", created, runUuid);
    }
}
