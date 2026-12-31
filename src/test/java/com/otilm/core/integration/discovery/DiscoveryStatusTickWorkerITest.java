package com.otilm.core.integration.discovery;

import com.otilm.api.exception.ConnectorException;
import com.otilm.api.exception.ConnectorProblemException;
import com.otilm.api.model.common.attribute.common.AttributeType;
import com.otilm.api.model.common.attribute.common.MetadataAttribute;
import com.otilm.api.model.common.attribute.common.content.AttributeContentType;
import com.otilm.api.model.common.attribute.common.properties.MetadataAttributeProperties;
import com.otilm.api.model.common.attribute.v3.MetadataAttributeV3;
import com.otilm.api.model.common.attribute.v3.content.StringAttributeContentV3;
import com.otilm.api.model.common.error.ErrorCode;
import com.otilm.api.model.common.error.ProblemDetailExtended;
import com.otilm.api.model.connector.discovery.v2.DiscoveryProgressDto;
import com.otilm.api.model.connector.discovery.v2.DiscoveryResourceProgressDto;
import com.otilm.api.model.connector.discovery.v2.DiscoveryRunState;
import com.otilm.api.model.connector.discovery.v2.DiscoveryStatusResponseDto;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.discovery.DiscoveryMessageSeverity;
import com.otilm.api.model.core.discovery.DiscoveryStatus;
import com.otilm.core.attribute.engine.AttributeEngine;
import com.otilm.core.attribute.engine.records.ObjectAttributeContentInfo;
import com.otilm.core.dao.entity.ConnectorInterfaceEntity;
import com.otilm.core.dao.entity.Discovery;
import com.otilm.core.dao.entity.DiscoveryMessage;
import com.otilm.core.dao.entity.DiscoveryWork;
import com.otilm.core.dao.repository.ConnectorInterfaceRepository;
import com.otilm.core.dao.repository.ConnectorRepository;
import com.otilm.core.dao.repository.DiscoveryMessageRepository;
import com.otilm.core.dao.repository.DiscoveryRepository;
import com.otilm.core.dao.repository.DiscoveryWorkRepository;
import com.otilm.core.messaging.jms.configuration.DiscoveryWorkProperties;
import com.otilm.core.model.discovery.DiscoveryMessageCode;
import com.otilm.core.model.discovery.DiscoveryMessageDraft;
import com.otilm.core.model.discovery.DiscoveryWorkType;
import com.otilm.core.service.handler.discovery.DiscoveryStatusTickWorker;
import com.otilm.core.service.handler.discovery.DiscoveryV2Client;
import com.otilm.core.service.handler.discovery.DiscoveryWorkTick;
import com.otilm.core.service.writer.discovery.DiscoveryMessageWriter;
import com.otilm.core.service.writer.discovery.DiscoveryWorkWriter;
import com.otilm.core.util.BaseSpringBootTest;
import com.otilm.core.util.DiscoveryCheckpointFixture;
import com.otilm.core.util.DiscoveryInterfaceFixture;
import com.otilm.core.util.RefusedDefinitionInserts;
import com.otilm.core.util.seeders.DiscoveryWorkTickSeeder;
import java.net.URI;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.bean.override.mockito.MockitoBean;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.within;
import static org.assertj.core.groups.Tuple.tuple;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * The connector-state mapping, committed against real PostgreSQL. The connector is mocked at the client seam — the
 * point of these tests is what each answer does to the run row and its agenda, not how the call is transported.
 *
 * <p>
 * The worker commits in its own transactions, so seeded data has to be committed too ({@code TestDatabaseCleaner} wipes
 * it between tests).
 */
class DiscoveryStatusTickWorkerITest extends BaseSpringBootTest {

    @MockitoBean
    private DiscoveryV2Client client;

    @Autowired
    private DiscoveryStatusTickWorker worker;
    @Autowired
    private DiscoveryRepository discoveryRepository;
    @Autowired
    private DiscoveryWorkRepository workRepository;
    @Autowired
    private DiscoveryWorkTickSeeder tickSeeder;
    @Autowired
    private DiscoveryMessageRepository messageRepository;
    @Autowired
    private DiscoveryMessageWriter messageWriter;
    @Autowired
    private DiscoveryWorkWriter workWriter;
    @Autowired
    private DiscoveryWorkProperties workProperties;

    @Autowired
    private AttributeEngine attributeEngine;

    @Autowired
    private ConnectorRepository connectorRepository;
    @Autowired
    private ConnectorInterfaceRepository connectorInterfaceRepository;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @AfterEach
    void cleanupRefusedDefinitionInserts() {
        RefusedDefinitionInserts.remove(jdbcTemplate);
    }

    @Test
    void runningAnswer_keepsTheRunInProgressAndRefreshesTheBudget() throws Exception {
        Discovery run = v2Run(DiscoveryStatus.IN_PROGRESS);
        armStatusRow(run, 40);
        answers(statusResponse(DiscoveryRunState.RUNNING));

        worker.tick(admitTick(run, 40));

        assertThat(reload(run).getStatus()).isEqualTo(DiscoveryStatus.IN_PROGRESS);
        assertThat(reload(run).getConnectorState()).isEqualTo("running");
        assertThat(statusRow(run).getAttempt())
                .as("a clear answer pulls the counter back to the ladder's slowest rung, not to zero")
                .isEqualTo(workProperties.scheduleFor(DiscoveryWorkType.STATUS).ceilingAttempt());
    }

    @Test
    void runningAnswer_storesTheProgressSnapshot() throws Exception {
        Discovery run = v2Run(DiscoveryStatus.IN_PROGRESS);
        armStatusRow(run, 0);
        DiscoveryStatusResponseDto response = statusResponse(DiscoveryRunState.RUNNING);
        DiscoveryProgressDto progress = new DiscoveryProgressDto();
        progress.setTargetsProcessed(31L);
        progress.setPhase("scanning");
        response.setProgress(progress);
        answers(response);
        OffsetDateTime polledAt = OffsetDateTime.now(ZoneOffset.UTC);

        worker.tick(admitTick(run, 0));

        Discovery reloaded = reload(run);
        assertThat(reloaded.getProgress().getTargetsProcessed()).isEqualTo(31L);
        assertThat(reloaded.getProgress().getPhase()).isEqualTo("scanning");
        // Counters can be minutes older than the response carrying them, so the snapshot is dated on the way in.
        assertThat(reloaded.getProgress().getUpdatedAt())
                .as("a stored snapshot must say when it was recorded")
                .isNotNull()
                .isAfterOrEqualTo(polledAt.minusSeconds(1));
    }

    /**
     * How two answers to one run come to be in flight at once is explained at {@code DiscoveryStatusTickWorker#apply}.
     */
    @Test
    void anAnswerTakenBeforeOneAlreadyAppliedIsDropped() throws Exception {
        Discovery run = v2Run(DiscoveryStatus.IN_PROGRESS);
        armStatusRow(run, 0);
        answers(runningAt(90L, 4_000L));
        worker.tick(admitTick(run, 0));
        OffsetDateTime recordedAt = reload(run).getProgress().getUpdatedAt();

        // The straggler: taken earlier, so it carries a lower sequence and lower counters.
        answers(runningAt(40L, 1_000L));
        worker.tick(admitTick(run, 0));

        Discovery reloaded = reload(run);
        assertThat(reloaded.getProgress().getTargetsProcessed())
                .as("older counters must not replace newer ones")
                .isEqualTo(4_000L);
        assertThat(reloaded.getProgress().getUpdatedAt())
                .as("and must not be re-dated, which is what a client reads to judge freshness")
                .isEqualTo(recordedAt);
        assertThat(reloaded.getConnectorHighestSequence()).isEqualTo(90L);
    }

    @Test
    void anAnswerTakenAfterTheLastOneIsApplied() throws Exception {
        Discovery run = v2Run(DiscoveryStatus.IN_PROGRESS);
        armStatusRow(run, 0);
        answers(runningAt(40L, 1_000L));
        worker.tick(admitTick(run, 0));

        answers(runningAt(90L, 4_000L));
        worker.tick(admitTick(run, 0));

        Discovery reloaded = reload(run);
        assertThat(reloaded.getProgress().getTargetsProcessed()).isEqualTo(4_000L);
        assertThat(reloaded.getConnectorHighestSequence()).isEqualTo(90L);
    }

    /**
     * The sequence is required on the wire, so its absence means a non-conformant connector. Dropping every answer from
     * one would leave its runs with no status at all, which is worse than an unordered write.
     */
    @Test
    void anAnswerWithoutASequenceIsStillApplied() throws Exception {
        Discovery run = v2Run(DiscoveryStatus.IN_PROGRESS);
        armStatusRow(run, 0);
        answers(runningAt(90L, 4_000L));
        worker.tick(admitTick(run, 0));

        DiscoveryStatusResponseDto unnumbered = runningAt(90L, 9_000L);
        unnumbered.setHighestSequence(null);
        answers(unnumbered);
        worker.tick(admitTick(run, 0));

        assertThat(reload(run).getProgress().getTargetsProcessed()).isEqualTo(9_000L);
    }

    /**
     * A paused run reports nothing new, and the reaper lets one stay stopped for days. Left on the live cadence it
     * would ask a paused connector the same question on every live poll for that whole window.
     */
    @Test
    void stoppedAnswer_backsTheStatusPollOff() throws Exception {
        Discovery run = v2Run(DiscoveryStatus.IN_PROGRESS);
        // Armed due now rather than parked: a row already parked hours out would satisfy any "later than" assertion
        // whether or not the stopped branch moved it.
        workWriter.schedule(run.getUuid(), DiscoveryWorkType.STATUS, OffsetDateTime.now(ZoneOffset.UTC));
        answers(statusResponse(DiscoveryRunState.STOPPED));
        OffsetDateTime polledAt = OffsetDateTime.now(ZoneOffset.UTC);

        worker.tick(admitTick(run, 0));

        assertThat(reload(run).getStatus()).isEqualTo(DiscoveryStatus.STOPPED);
        assertThat(statusRow(run).getNextDueAt())
                .as("a stopped run must not keep the live polling cadence")
                .isAfter(polledAt.plusMinutes(1));
    }

    /**
     * The connector's certificate figure is mirrored on every answer, not only at the terminal transition: it is the
     * only yield the discovery listing carries, so a running discovery must not show none.
     */
    @Test
    void runningAnswer_mirrorsTheConnectorsCertificateYield() throws Exception {
        Discovery run = v2Run(DiscoveryStatus.IN_PROGRESS);
        armStatusRow(run, 0);
        DiscoveryStatusResponseDto response = statusResponse(DiscoveryRunState.RUNNING);
        DiscoveryResourceProgressDto certificates = new DiscoveryResourceProgressDto();
        certificates.setProduced(612L);
        DiscoveryProgressDto progress = new DiscoveryProgressDto();
        progress.setTargetsProcessed(4L);
        progress.setByResource(Map.of(Resource.CERTIFICATE, certificates));
        response.setProgress(progress);
        answers(response);

        worker.tick(admitTick(run, 0));

        assertThat(reload(run).getConnectorTotalCertificatesDiscovered()).isEqualTo(612);
    }

    /** Core never learned a newer number, so the one it holds is still the best it has. */
    @Test
    void answerWithoutABreakdown_leavesTheCertificateYieldAlone() throws Exception {
        Discovery run = v2Run(DiscoveryStatus.IN_PROGRESS);
        run.setConnectorTotalCertificatesDiscovered(97);
        discoveryRepository.saveAndFlush(run);
        armStatusRow(run, 0);
        DiscoveryStatusResponseDto response = statusResponse(DiscoveryRunState.RUNNING);
        DiscoveryProgressDto progress = new DiscoveryProgressDto();
        progress.setTargetsProcessed(4L);
        response.setProgress(progress);
        answers(response);

        worker.tick(admitTick(run, 0));

        assertThat(reload(run).getConnectorTotalCertificatesDiscovered()).isEqualTo(97);
    }

    /**
     * The timestamp is Core's, not the connector's: a connector clock that is wrong, or deliberately set, must not be
     * able to make a reading look fresher or staler than it is.
     */
    @Test
    void aConnectorSuppliedTimestampIsReplaced() throws Exception {
        Discovery run = v2Run(DiscoveryStatus.IN_PROGRESS);
        armStatusRow(run, 0);
        DiscoveryStatusResponseDto response = statusResponse(DiscoveryRunState.RUNNING);
        DiscoveryProgressDto progress = new DiscoveryProgressDto();
        progress.setTargetsProcessed(31L);
        progress.setUpdatedAt(OffsetDateTime.parse("2001-01-01T00:00:00Z"));
        response.setProgress(progress);
        answers(response);

        worker.tick(admitTick(run, 0));

        assertThat(reload(run).getProgress().getUpdatedAt())
                .as("the connector's own value must not survive")
                .isAfter(OffsetDateTime.parse("2020-01-01T00:00:00Z"));
    }

    /**
     * Kept apart from the omitted-progress case because the two arrive as different JSON and only this one passes a
     * null check.
     */
    @Test
    void emptyProgressAnswer_keepsTheSnapshotTheRunAlreadyHas() throws Exception {
        Discovery run = v2Run(DiscoveryStatus.IN_PROGRESS);
        armStatusRow(run, 0);
        DiscoveryStatusResponseDto reporting = statusResponse(DiscoveryRunState.RUNNING);
        DiscoveryProgressDto progress = new DiscoveryProgressDto();
        progress.setTargetsProcessed(31L);
        progress.setTargetsFailed(12L);
        reporting.setProgress(progress);
        answers(reporting);
        worker.tick(admitTick(run, 0));

        armStatusRow(run, 0);
        DiscoveryStatusResponseDto silent = statusResponse(DiscoveryRunState.RUNNING);
        silent.setProgress(new DiscoveryProgressDto());
        answers(silent);

        worker.tick(admitTick(run, 0));

        Discovery reloaded = reload(run);
        assertThat(reloaded.getProgress()).isNotNull();
        assertThat(reloaded.getProgress().getTargetsProcessed())
                .as("an empty report must not blank out what the run already knows")
                .isEqualTo(31L);
        assertThat(reloaded.getProgress().getTargetsFailed()).isEqualTo(12L);
    }

    @Test
    void runningAnswer_storesTheFailedTargetCount() throws Exception {
        Discovery run = v2Run(DiscoveryStatus.IN_PROGRESS);
        armStatusRow(run, 0);
        DiscoveryStatusResponseDto response = statusResponse(DiscoveryRunState.RUNNING);
        DiscoveryProgressDto progress = new DiscoveryProgressDto();
        progress.setTargetsProcessed(42L);
        progress.setTargetsFailed(65_492L);
        response.setProgress(progress);
        answers(response);

        worker.tick(admitTick(run, 0));

        // A sweep of address space fails most of what it attempts; without this the run detail cannot tell
        // "examined 42 of 65534" from "found 42, nothing else to look at".
        assertThat(reload(run).getProgress().getTargetsFailed()).isEqualTo(65_492L);
    }

    @Test
    void stoppedAnswer_pausesTheRunAndStartsTheResumeWindow() throws Exception {
        Discovery run = v2Run(DiscoveryStatus.IN_PROGRESS);
        armStatusRow(run, 0);
        answers(statusResponse(DiscoveryRunState.STOPPED));

        worker.tick(admitTick(run, 0));

        Discovery reloaded = reload(run);
        assertThat(reloaded.getStatus()).isEqualTo(DiscoveryStatus.STOPPED);
        assertThat(reloaded.getStoppedAt()).isNotNull();
    }

    @Test
    void repeatedStoppedAnswer_doesNotPushTheResumeDeadlineOut() throws Exception {
        Discovery run = v2Run(DiscoveryStatus.STOPPED);
        OffsetDateTime pausedAt = OffsetDateTime.now(ZoneOffset.UTC).minusDays(3);
        run.setStoppedAt(pausedAt);
        discoveryRepository.saveAndFlush(run);
        armStatusRow(run, 0);
        answers(statusResponse(DiscoveryRunState.STOPPED));

        worker.tick(admitTick(run, 0));

        assertThat(reload(run).getStoppedAt())
                .as("the deadline is measured from the original pause, or a paused run could never expire")
                .isCloseTo(pausedAt, within(1, ChronoUnit.SECONDS));
    }

    @Test
    void runningAnswerForAStoppedRun_doesNotRestartIt() throws Exception {
        Discovery run = v2Run(DiscoveryStatus.STOPPED);
        OffsetDateTime stoppedAt = OffsetDateTime.now(ZoneOffset.UTC).minusDays(6);
        run.setStoppedAt(stoppedAt);
        discoveryRepository.saveAndFlush(run);
        armStatusRow(run, 0);
        answers(statusResponse(DiscoveryRunState.RUNNING));

        worker.tick(admitTick(run, 0));

        Discovery reloaded = reload(run);
        assertThat(reloaded.getStatus())
                .as("Core writes STOPPED only once the connector has acknowledged the stop, so a later RUNNING is "
                        + "the connector contradicting itself -- not grounds to restart a run the user paused")
                .isEqualTo(DiscoveryStatus.STOPPED);
        assertThat(reloaded.getStoppedAt())
                .as("the resume window the reaper bounds survives; clearing it would hand the run an unbounded pause, "
                        + "and re-stamping it would push the deadline out on every poll")
                .isCloseTo(stoppedAt, within(1, ChronoUnit.SECONDS));
        assertThat(reloaded.getConnectorStatus())
                .as("the divergence is recorded rather than hidden: this is the connector's view, not Core's")
                .isEqualTo(DiscoveryStatus.IN_PROGRESS);
    }

    @Test
    void answerThatArrivesAfterAStop_isDiscardedRatherThanApplied() throws Exception {
        Discovery run = v2Run(DiscoveryStatus.IN_PROGRESS);
        armStatusRow(run, 0);
        // The stop lands while the poll is in flight: the connector was asked about a running run and answers
        // truthfully, but by the time the answer arrives it describes a state the run has already left.
        when(client.status(any())).thenAnswer(invocation -> {
            Discovery stopped = discoveryRepository.findByUuid(run.getUuid()).orElseThrow();
            stopped.setStatus(DiscoveryStatus.STOPPED);
            stopped.setStoppedAt(OffsetDateTime.now(ZoneOffset.UTC));
            discoveryRepository.saveAndFlush(stopped);
            return statusResponse(DiscoveryRunState.RUNNING);
        });

        worker.tick(admitTick(run, 0));

        Discovery reloaded = reload(run);
        assertThat(reloaded.getStatus())
                .as("applying an answer the run has outrun would undo the newer transition")
                .isEqualTo(DiscoveryStatus.STOPPED);
        assertThat(reloaded.getStoppedAt()).as("and would clear the resume window with it").isNotNull();
    }

    @Test
    void appliesNothing_whenAnotherTickTookTheRowDuringTheCall() throws Exception {
        // given
        Discovery run = v2Run(DiscoveryStatus.IN_PROGRESS);
        armStatusRow(run, 0);
        DiscoveryWorkTick tick = admitTick(run, 0);
        when(client.status(any())).thenAnswer(invocation -> {
            leaseToAnotherTick(run);
            return statusResponse(DiscoveryRunState.FAILED);
        });

        // when
        worker.tick(tick);

        // then
        assertThat(reload(run).getStatus()).isEqualTo(DiscoveryStatus.IN_PROGRESS);
        assertThat(agenda(run)).as("the new holder's row stays for it to poll").hasSize(1);
    }

    @Test
    void completedAnswer_leavesTheRunInProgressAndArmsTheDrain() throws Exception {
        Discovery run = v2Run(DiscoveryStatus.IN_PROGRESS);
        armStatusRow(run, 0);
        answers(statusResponse(DiscoveryRunState.COMPLETED));

        worker.tick(admitTick(run, 0));

        Discovery reloaded = reload(run);
        assertThat(reloaded.getStatus())
                .as("the connector is done, but Core still owns the tail drain")
                .isEqualTo(DiscoveryStatus.IN_PROGRESS);
        assertThat(reloaded.getConnectorState()).isEqualTo("completed");
        assertThat(agenda(run))
                .extracting(DiscoveryWork::getWorkType)
                .containsExactlyInAnyOrder(DiscoveryWorkType.STATUS, DiscoveryWorkType.DRAIN);
    }

    @Test
    void failedAnswer_endsTheRunAndReleasesItsAgendaAndHandle() throws Exception {
        Discovery run = v2Run(DiscoveryStatus.IN_PROGRESS);
        armStatusRow(run, 0);
        answers(statusResponse(DiscoveryRunState.FAILED));

        worker.tick(admitTick(run, 0));

        Discovery reloaded = reload(run);
        assertThat(reloaded.getStatus()).isEqualTo(DiscoveryStatus.FAILED);
        assertThat(reloaded.getEndTime()).isNotNull();
        assertThat(reloaded.getCheckpoint()).isNull();
        assertThat(agenda(run)).isEmpty();
        // How a run ended is recorded at a severity that follows its status, and only an ending written through the
        // real terminator proves that mapping: the reason reaches the log as ERROR, not as the WARNING a run that
        // merely fell short would carry.
        assertThat(messageRepository.findByDiscoveryUuidOrderByIdAsc(run.getUuid()))
                .singleElement()
                .satisfies(ending -> {
                    assertThat(ending.getCode()).isEqualTo(DiscoveryMessageCode.RUN_ENDED.code());
                    assertThat(ending.getSeverity()).isEqualTo(DiscoveryMessageSeverity.ERROR);
                    assertThat(ending.getMessage()).isEqualTo(reloaded.getMessage());
                });
    }

    @Test
    void cancelledAnswer_endsTheRunAsCancelled() throws Exception {
        Discovery run = v2Run(DiscoveryStatus.IN_PROGRESS);
        armStatusRow(run, 0);
        answers(statusResponse(DiscoveryRunState.CANCELLED));

        worker.tick(admitTick(run, 0));

        assertThat(reload(run).getStatus()).isEqualTo(DiscoveryStatus.CANCELLED);
        assertThat(agenda(run)).isEmpty();
        assertThat(messageRepository.findByDiscoveryUuidOrderByIdAsc(run.getUuid()))
                .singleElement()
                .satisfies(ending -> {
                    assertThat(ending.getCode()).isEqualTo(DiscoveryMessageCode.RUN_ENDED.code());
                    assertThat(ending.getSeverity())
                            .as("nobody here asked for this cancel, so the run lost its work without anything failing")
                            .isEqualTo(DiscoveryMessageSeverity.WARNING);
                });
    }

    @Test
    void completedAnswerReportingFailedTargets_filesOneWarningCountingThem() throws Exception {
        Discovery run = v2Run(DiscoveryStatus.IN_PROGRESS);
        armStatusRow(run, 0);
        answers(completedWithTargets(10, 5, 3));

        worker.tick(admitTick(run, 0));
        worker.tick(admitTick(run, 0));

        assertThat(messageRepository.findByDiscoveryUuidOrderByIdAsc(run.getUuid()))
                .as("filed when the connector finishes, not on every answer that repeats it")
                .singleElement()
                .satisfies(message -> {
                    assertThat(message.getCode()).isEqualTo(DiscoveryMessageCode.TARGETS_FAILED.code());
                    assertThat(message.getSeverity()).isEqualTo(DiscoveryMessageSeverity.WARNING);
                    assertThat(message.getOccurrences()).isEqualTo(3);
                });
    }

    @Test
    void filesOneCoverageWarning_whenConnectorCompletesAfterReportingIncompleteCoverage() throws Exception {
        // given
        Discovery run = v2Run(DiscoveryStatus.IN_PROGRESS);
        armStatusRow(run, 0);
        DiscoveryProgressDto progress = new DiscoveryProgressDto();
        progress.setCoverageIncomplete(true);
        DiscoveryStatusResponseDto running = statusResponse(DiscoveryRunState.RUNNING);
        running.setProgress(progress);
        DiscoveryStatusResponseDto completed = statusResponse(DiscoveryRunState.COMPLETED);
        answers(running);

        // when
        worker.tick(admitTick(run, 0));
        Boolean incompleteCoverageWhileRunning = reload(run).getProgress().getCoverageIncomplete();
        List<DiscoveryMessage> messagesWhileRunning = messageRepository.findByDiscoveryUuidOrderByIdAsc(run.getUuid());

        // The completed response omits progress and the run retains the report captured while running.
        answers(completed);
        worker.tick(admitTick(run, 0));
        worker.tick(admitTick(run, 0));

        // then
        assertThat(incompleteCoverageWhileRunning).isTrue();
        assertThat(messagesWhileRunning).isEmpty();
        assertThat(messageRepository.findByDiscoveryUuidOrderByIdAsc(run.getUuid()))
                .singleElement()
                .satisfies(message -> {
                    assertThat(message.getCode()).isEqualTo(DiscoveryMessageCode.COVERAGE_INCOMPLETE.code());
                    assertThat(message.getSeverity()).isEqualTo(DiscoveryMessageSeverity.WARNING);
                    assertThat(message.getMessage())
                            .isEqualTo("The Discovery Provider could not confirm complete coverage.");
                    assertThat(message.getOccurrences()).isEqualTo(1);
                });
    }

    @Test
    void filesSeparateWarnings_whenFullLogRunReportsIncompleteCoverageWithUnreadableTargets() throws Exception {
        // given
        Discovery run = v2Run(DiscoveryStatus.IN_PROGRESS);
        armStatusRow(run, 0);
        int messageLogCapacity = 50;
        for (int i = 1; i <= messageLogCapacity; i++) {
            messageWriter
                    .append(run.getUuid(),
                            new DiscoveryMessageDraft(DiscoveryMessageSeverity.INFO, "code" + i, "a problem", 1));
        }
        long unreadableTargets = 3L;
        DiscoveryStatusResponseDto response = completedWithTargets(10, 5, unreadableTargets);
        response.getProgress().setCoverageIncomplete(true);
        answers(response);

        // when
        worker.tick(admitTick(run, 0));

        // then
        assertThat(messageRepository.findByDiscoveryUuidOrderByIdAsc(run.getUuid()))
                .filteredOn(message -> message.getSeverity() == DiscoveryMessageSeverity.WARNING)
                .extracting(DiscoveryMessage::getCode, DiscoveryMessage::getOccurrences)
                .containsExactly(tuple(DiscoveryMessageCode.TARGETS_FAILED.code(), unreadableTargets),
                        tuple(DiscoveryMessageCode.COVERAGE_INCOMPLETE.code(), 1L));
    }

    @Test
    void aConnectorThatCompletesAgain_filesTheTargetsWarningOnce() throws Exception {
        Discovery run = v2Run(DiscoveryStatus.IN_PROGRESS);
        armStatusRow(run, 0);
        answers(completedWithTargets(10, 5, 3));
        worker.tick(admitTick(run, 0));
        answers(statusResponse(DiscoveryRunState.RUNNING));
        worker.tick(admitTick(run, 0));
        answers(completedWithTargets(10, 5, 3));

        worker.tick(admitTick(run, 0));

        assertThat(messageRepository.findByDiscoveryUuidOrderByIdAsc(run.getUuid()))
                .as("the same failed targets are not counted a second time")
                .singleElement()
                .extracting(DiscoveryMessage::getOccurrences)
                .isEqualTo(3L);
    }

    @Test
    void failedTargetsReportedOnlyOnALaterCompletedAnswer_stillFileTheWarning() throws Exception {
        Discovery run = v2Run(DiscoveryStatus.IN_PROGRESS);
        armStatusRow(run, 0);
        answers(statusResponse(DiscoveryRunState.COMPLETED));
        worker.tick(admitTick(run, 0));
        answers(completedWithTargets(10, 5, 3));

        worker.tick(admitTick(run, 0));

        assertThat(messageRepository.findByDiscoveryUuidOrderByIdAsc(run.getUuid()))
                .as("progress is optional on every answer, so the counts can arrive after the first completed one")
                .singleElement()
                .satisfies(message -> {
                    assertThat(message.getCode()).isEqualTo(DiscoveryMessageCode.TARGETS_FAILED.code());
                    assertThat(message.getOccurrences()).isEqualTo(3);
                });
    }

    @Test
    void completedAnswerOnARunWhoseLogIsFull_stillFilesTheTargetsWarning() throws Exception {
        Discovery run = v2Run(DiscoveryStatus.IN_PROGRESS);
        armStatusRow(run, 0);
        // One kind of problem per message, one past the per-run bound, so the log is full before the run completes.
        for (int i = 1; i <= 51; i++) {
            messageWriter
                    .append(run.getUuid(),
                            new DiscoveryMessageDraft(DiscoveryMessageSeverity.INFO, "code" + i, "a problem", 1));
        }
        answers(completedWithTargets(10, 5, 3));

        worker.tick(admitTick(run, 0));

        assertThat(messageRepository.findByDiscoveryUuidOrderByIdAsc(run.getUuid()))
                .as("the count of unreadable targets lands on its own row, not folded into the suppression row")
                .filteredOn(message -> DiscoveryMessageCode.TARGETS_FAILED.code().equals(message.getCode()))
                .singleElement()
                .extracting(DiscoveryMessage::getOccurrences)
                .isEqualTo(3L);
    }

    @Test
    void filesNoMessages_whenCompletionReportsOnlyEmptyTargetsWithoutACoverageGap() throws Exception {
        // given
        Discovery run = v2Run(DiscoveryStatus.IN_PROGRESS);
        armStatusRow(run, 0);
        long emptyTargets = 10L;
        DiscoveryStatusResponseDto response = completedWithTargets(emptyTargets, emptyTargets, 0);
        response.getProgress().setCoverageIncomplete(false);
        answers(response);

        // when
        worker.tick(admitTick(run, 0));

        // then
        assertThat(messageRepository.findByDiscoveryUuidOrderByIdAsc(run.getUuid()))
                .as("a target with nothing on it is a normal outcome")
                .isEmpty();
        assertThat(reload(run).getProgress().getTargetsEmpty()).isEqualTo(emptyTargets);
    }

    @Test
    void progressReportingOnlyEmptyTargets_isRecorded() throws Exception {
        Discovery run = v2Run(DiscoveryStatus.IN_PROGRESS);
        armStatusRow(run, 0);
        DiscoveryStatusResponseDto response = statusResponse(DiscoveryRunState.RUNNING);
        DiscoveryProgressDto progress = new DiscoveryProgressDto();
        progress.setTargetsEmpty(4L);
        response.setProgress(progress);
        answers(response);

        worker.tick(admitTick(run, 0));

        assertThat(reload(run).getProgress())
                .as("a report of empty targets alone still says something")
                .isNotNull()
                .extracting(DiscoveryProgressDto::getTargetsEmpty)
                .isEqualTo(4L);
    }

    @Test
    void runTheConnectorNoLongerTracks_endsFailedWithoutWaitingOutTheBudget() throws Exception {
        Discovery run = v2Run(DiscoveryStatus.IN_PROGRESS);
        armStatusRow(run, 0);
        when(client.status(any())).thenThrow(notFound());

        worker.tick(admitTick(run, 0));

        Discovery reloaded = reload(run);
        assertThat(reloaded.getStatus()).isEqualTo(DiscoveryStatus.FAILED);
        assertThat(reloaded.getMessage()).contains("no longer tracks");
        assertThat(reloaded.getConnectorStatus())
                .as("a connector that forgot the run is not still scanning it")
                .isEqualTo(DiscoveryStatus.FAILED);
        assertThat(agenda(run)).isEmpty();
    }

    @Test
    void transientFailureWithBudgetLeft_leavesTheRunAndItsAgendaAlone() throws Exception {
        Discovery run = v2Run(DiscoveryStatus.IN_PROGRESS);
        armStatusRow(run, 3);
        when(client.status(any())).thenThrow(new ConnectorException("connection refused"));

        worker.tick(admitTick(run, 3));

        assertThat(reload(run).getStatus()).isEqualTo(DiscoveryStatus.IN_PROGRESS);
        assertThat(agenda(run)).as("the row stays: the claimer already pushed it up the backoff ladder").hasSize(1);
        assertThat(statusRow(run).getAttempt())
                .as("a failed tick must not refresh the budget it is spending")
                .isEqualTo(3);
    }

    @Test
    void lastAllowedAttempt_endsTheRunFailed() throws Exception {
        Discovery run = v2Run(DiscoveryStatus.IN_PROGRESS);
        armStatusRow(run, 0);
        when(client.status(any())).thenThrow(new ConnectorException("connection refused"));
        int lastAttempt = workProperties.scheduleFor(DiscoveryWorkType.STATUS).maxAttempts() - 1;

        worker.tick(admitTick(run, lastAttempt));

        Discovery reloaded = reload(run);
        assertThat(reloaded.getStatus()).isEqualTo(DiscoveryStatus.FAILED);
        assertThat(reloaded.getMessage()).contains("stopped answering");
        assertThat(reloaded.getConnectorStatus()).isEqualTo(DiscoveryStatus.FAILED);
        assertThat(agenda(run)).isEmpty();
    }

    @Test
    void answerWithoutARunState_isNotTreatedAsAnAnswer() throws Exception {
        Discovery run = v2Run(DiscoveryStatus.IN_PROGRESS);
        armStatusRow(run, 3);
        DiscoveryStatusResponseDto stateless = new DiscoveryStatusResponseDto();
        stateless.setHighestSequence(0L);
        answers(stateless);

        worker.tick(admitTick(run, 3));

        // The state is required on the wire, so its absence must not be read as an answer (see
        // DiscoveryStatusTickWorker#tick).
        assertThat(reload(run).getStatus()).isEqualTo(DiscoveryStatus.IN_PROGRESS);
        assertThat(statusRow(run).getAttempt())
                .as("a non-answer must not refresh the budget it is spending")
                .isEqualTo(3);
    }

    @Test
    void connectorThatKeepsOmittingTheRunState_endsTheRun() throws Exception {
        Discovery run = v2Run(DiscoveryStatus.IN_PROGRESS);
        armStatusRow(run, 0);
        answers(new DiscoveryStatusResponseDto());
        int lastAttempt = workProperties.scheduleFor(DiscoveryWorkType.STATUS).maxAttempts() - 1;

        worker.tick(admitTick(run, lastAttempt));

        Discovery reloaded = reload(run);
        assertThat(reloaded.getStatus()).isEqualTo(DiscoveryStatus.FAILED);
        assertThat(reloaded.getMessage()).contains("omitted the run state");
        assertThat(agenda(run)).isEmpty();
    }

    @Test
    void terminalRun_dropsTheTickAndClearsAnyLeftoverAgenda() throws Exception {
        Discovery run = v2Run(DiscoveryStatus.COMPLETED);
        armStatusRow(run, 0);

        worker.tick(admitTick(run, 0));

        assertThat(agenda(run)).isEmpty();
        assertThat(reload(run).getStatus()).isEqualTo(DiscoveryStatus.COMPLETED);
    }

    @Test
    void runHandedOverToProcessing_dropsTheTickWithoutCallingTheConnector() throws Exception {
        Discovery run = v2Run(DiscoveryStatus.PROCESSING);
        run.setCheckpoint(null);
        discoveryRepository.saveAndFlush(run);
        armStatusRow(run, 0);
        workWriter.schedule(run.getUuid(), DiscoveryWorkType.PROCESS, OffsetDateTime.now(ZoneOffset.UTC).plusHours(1));

        worker.tick(admitTick(run, 0));

        // The swap released the connector handle. Calling status here would read the resulting 404 as "the run
        // vanished" and end a healthy import as FAILED.
        verify(client, never()).status(any());
        assertThat(reload(run).getStatus()).isEqualTo(DiscoveryStatus.PROCESSING);
        assertThat(agenda(run))
                .as("only the obsolete STATUS row goes; the PROCESS row still drives the import")
                .extracting(DiscoveryWork::getWorkType)
                .containsExactly(DiscoveryWorkType.PROCESS);
    }

    @Test
    void dropsTheTick_whenItsRunWasDeletedWhileItWasQueued() throws Exception {
        // given
        Discovery run = v2Run(DiscoveryStatus.IN_PROGRESS);
        armStatusRow(run, 0);
        DiscoveryWorkTick admitted = admitTick(run, 0);
        discoveryRepository.delete(run);

        // when
        worker.tick(admitted);

        // then
        assertThat(workRepository.findAll()).isEmpty();
        verify(client, never()).status(any());
    }

    // ---- the connector's metadata statement about the run ----

    @Test
    void runningAnswer_recordsTheConnectorsStatementAboutTheRun() throws Exception {
        Discovery run = v2Run(DiscoveryStatus.IN_PROGRESS);
        armStatusRow(run, 0);
        answers(saying(DiscoveryRunState.RUNNING, "resolver", "10.0.0.53"));

        worker.tick(admitTick(run, 0));

        assertThat(recordedMetadata(run)).containsExactly(entry("resolver", "10.0.0.53"));
    }

    @Test
    void aLaterStatement_replacesTheEarlierOneWhole() throws Exception {
        Discovery run = v2Run(DiscoveryStatus.IN_PROGRESS);
        armStatusRow(run, 0);
        answers(saying(DiscoveryRunState.RUNNING, "resolver", "10.0.0.53"));
        worker.tick(admitTick(run, 0));

        answers(saying(DiscoveryRunState.RUNNING, "scanWindow", "02:00-04:00"));
        worker.tick(admitTick(run, 0));

        assertThat(recordedMetadata(run))
                .as("a present list is the complete set: what it omits is retracted")
                .containsExactly(entry("scanWindow", "02:00-04:00"));
    }

    @Test
    void anAbsentStatement_keepsWhatTheRunHolds() throws Exception {
        Discovery run = v2Run(DiscoveryStatus.IN_PROGRESS);
        armStatusRow(run, 0);
        answers(saying(DiscoveryRunState.RUNNING, "resolver", "10.0.0.53"));
        worker.tick(admitTick(run, 0));

        answers(statusResponse(DiscoveryRunState.RUNNING));
        worker.tick(admitTick(run, 0));

        assertThat(recordedMetadata(run)).containsExactly(entry("resolver", "10.0.0.53"));
    }

    @Test
    void anEmptyStatement_clearsWhatTheRunHolds() throws Exception {
        Discovery run = v2Run(DiscoveryStatus.IN_PROGRESS);
        armStatusRow(run, 0);
        answers(saying(DiscoveryRunState.RUNNING, "resolver", "10.0.0.53"));
        worker.tick(admitTick(run, 0));

        DiscoveryStatusResponseDto silent = statusResponse(DiscoveryRunState.RUNNING);
        silent.setMeta(List.of());
        answers(silent);
        worker.tick(admitTick(run, 0));

        assertThat(recordedMetadata(run)).isEmpty();
    }

    @Test
    void anOversizedStatement_isDroppedWithAMessageAndTheRunGoesOn() throws Exception {
        Discovery run = v2Run(DiscoveryStatus.IN_PROGRESS);
        armStatusRow(run, 0);
        answers(saying(DiscoveryRunState.RUNNING, "dump", "x".repeat(70 * 1024)));

        worker.tick(admitTick(run, 0));

        assertThat(recordedMetadata(run)).isEmpty();
        assertThat(reload(run).getStatus()).isEqualTo(DiscoveryStatus.IN_PROGRESS);
        assertThat(messageRepository.findAll())
                .filteredOn(message -> message.getDiscoveryUuid().equals(run.getUuid()))
                .extracting(DiscoveryMessage::getCode)
                .containsExactly(DiscoveryMessageCode.RUN_METADATA_NOT_RECORDED.code());
    }

    /**
     * An attribute the engine cannot register is refused before anything is deleted, so nothing already held is lost.
     */
    @Test
    void aMalformedStatement_isDroppedWithAMessageAndKeepsWhatTheRunHolds() throws Exception {
        Discovery run = v2Run(DiscoveryStatus.IN_PROGRESS);
        armStatusRow(run, 0);
        answers(saying(DiscoveryRunState.RUNNING, "resolver", "10.0.0.53"));
        worker.tick(admitTick(run, 0));

        DiscoveryStatusResponseDto malformed = statusResponse(DiscoveryRunState.RUNNING);
        // The checkpoint fixture: identity but no properties, which is fine for a handle and not for metadata.
        malformed.setMeta(DiscoveryCheckpointFixture.checkpoint("bare", "x"));
        answers(malformed);
        worker.tick(admitTick(run, 0));

        assertThat(recordedMetadata(run)).containsExactly(entry("resolver", "10.0.0.53"));
        assertThat(messageRepository.findAll())
                .filteredOn(message -> message.getDiscoveryUuid().equals(run.getUuid()))
                .extracting(DiscoveryMessage::getCode)
                .containsExactly(DiscoveryMessageCode.RUN_METADATA_NOT_RECORDED.code());
    }

    /**
     * The replacement is all or nothing. The statement held so far is deleted before the new one is written, so one the
     * engine refuses part-way must take that deletion back with it, or the run is left holding nothing.
     */
    @Test
    void aStatementTheEngineRefuses_keepsWhatTheRunHolds() throws Exception {
        Discovery run = v2Run(DiscoveryStatus.IN_PROGRESS);
        armStatusRow(run, 0);
        answers(saying(DiscoveryRunState.RUNNING, "resolver", "10.0.0.53"));
        worker.tick(admitTick(run, 0));

        DiscoveryStatusResponseDto refused = statusResponse(DiscoveryRunState.RUNNING);
        // Well-formed to the worker's eye and refused by the engine: content that carries no data.
        refused.setMeta(List.of(statement("resolver", new StringAttributeContentV3((String) null))));
        answers(refused);
        worker.tick(admitTick(run, 0));

        assertThat(recordedMetadata(run)).containsExactly(entry("resolver", "10.0.0.53"));
        assertThat(messageRepository.findAll())
                .filteredOn(message -> message.getDiscoveryUuid().equals(run.getUuid()))
                .extracting(DiscoveryMessage::getCode)
                .containsExactly(DiscoveryMessageCode.RUN_METADATA_NOT_RECORDED.code());
    }

    /** A database fault arrives unchecked, unlike the engine's checked refusal, and is caught all the same. */
    @Test
    void aStatementTheDatabaseRefuses_isDroppedWithAMessageAndTheAnswerApplies() throws Exception {
        Discovery run = v2Run(DiscoveryStatus.IN_PROGRESS);
        armStatusRow(run, 0);
        RefusedDefinitionInserts.install(jdbcTemplate);
        answers(saying(DiscoveryRunState.RUNNING, RefusedDefinitionInserts.REFUSED_NAME, "x"));

        assertThatCode(() -> worker.tick(admitTick(run, 0))).doesNotThrowAnyException();

        assertThat(reload(run).getConnectorState()).isEqualTo("running");
        assertThat(messageRepository.findAll())
                .filteredOn(message -> message.getDiscoveryUuid().equals(run.getUuid()))
                .extracting(DiscoveryMessage::getCode)
                .containsExactly(DiscoveryMessageCode.RUN_METADATA_NOT_RECORDED.code());
    }

    @Test
    void aTerminalAnswer_recordsTheStatementBeforeEndingTheRun() throws Exception {
        Discovery run = v2Run(DiscoveryStatus.IN_PROGRESS);
        armStatusRow(run, 0);
        answers(saying(DiscoveryRunState.FAILED, "lastTarget", "172.16.4.110:443"));

        worker.tick(admitTick(run, 0));

        assertThat(reload(run).getStatus()).isEqualTo(DiscoveryStatus.FAILED);
        assertThat(recordedMetadata(run)).containsExactly(entry("lastTarget", "172.16.4.110:443"));
    }

    private static DiscoveryStatusResponseDto saying(DiscoveryRunState state, String name, String value) {
        DiscoveryStatusResponseDto response = statusResponse(state);
        response.setMeta(List.of(statement(name, value)));
        return response;
    }

    /** A run metadata entry as a connector sends one: identity, content and the properties the engine registers. */
    private static MetadataAttribute statement(String name, String value) {
        return statement(name, new StringAttributeContentV3(value));
    }

    private static MetadataAttribute statement(String name, StringAttributeContentV3 content) {
        MetadataAttributeV3 attribute = new MetadataAttributeV3();
        attribute.setUuid(UUID.nameUUIDFromBytes(name.getBytes()).toString());
        attribute.setName(name);
        attribute.setType(AttributeType.META);
        attribute.setContentType(AttributeContentType.STRING);
        MetadataAttributeProperties properties = new MetadataAttributeProperties();
        properties.setLabel(name);
        properties.setVisible(true);
        attribute.setProperties(properties);
        attribute.setContent(List.of(content));
        return attribute;
    }

    private List<Map.Entry<String, String>> recordedMetadata(Discovery run) {
        List<MetadataAttribute> recorded = attributeEngine
                .getMetadataAttributesDefinitionContent(ObjectAttributeContentInfo
                        .builder(Resource.DISCOVERY, run.getUuid())
                        .connector(run.getConnectorUuid())
                        .build());
        return recorded
                .stream()
                .map(attribute -> entry(attribute.getName(),
                        ((StringAttributeContentV3) ((MetadataAttributeV3) attribute).getContent().get(0)).getData()))
                .toList();
    }

    private static Map.Entry<String, String> entry(String name, String value) {
        return Map.entry(name, value);
    }

    private void answers(DiscoveryStatusResponseDto response) throws Exception {
        when(client.status(any())).thenReturn(response);
    }

    private static DiscoveryStatusResponseDto statusResponse(DiscoveryRunState state) {
        DiscoveryStatusResponseDto response = new DiscoveryStatusResponseDto();
        response.setState(state);
        response.setHighestSequence(0L);
        return response;
    }

    private static DiscoveryStatusResponseDto completedWithTargets(long processed, long empty, long failed) {
        DiscoveryStatusResponseDto response = statusResponse(DiscoveryRunState.COMPLETED);
        DiscoveryProgressDto progress = new DiscoveryProgressDto();
        progress.setTargetsProcessed(processed);
        progress.setTargetsEmpty(empty);
        progress.setTargetsFailed(failed);
        response.setProgress(progress);
        return response;
    }

    /** A running answer taken at a given point in the connector's own numbering, with counters to match. */
    private static DiscoveryStatusResponseDto runningAt(long highestSequence, long targetsProcessed) {
        DiscoveryStatusResponseDto response = statusResponse(DiscoveryRunState.RUNNING);
        response.setHighestSequence(highestSequence);
        DiscoveryProgressDto progress = new DiscoveryProgressDto();
        progress.setTargetsProcessed(targetsProcessed);
        response.setProgress(progress);
        return response;
    }

    private static ConnectorProblemException notFound() {
        return new ConnectorProblemException(ProblemDetailExtended
                .fromErrorCode(ErrorCode.OPERATION_NOT_TRACKED, "unknown run", URI.create("https://example.com"),
                        null));
    }

    private void armStatusRow(Discovery run, int attempt) {
        workWriter.schedule(run.getUuid(), DiscoveryWorkType.STATUS, OffsetDateTime.now(ZoneOffset.UTC).plusHours(1));
        workWriter
                .reschedule(run.getUuid(), DiscoveryWorkType.STATUS, attempt,
                        OffsetDateTime.now(ZoneOffset.UTC).plusHours(1));
    }

    private DiscoveryWorkTick admitTick(Discovery run, int attempt) {
        return tickSeeder.admitTick(run.getUuid(), DiscoveryWorkType.STATUS, attempt);
    }

    /** What a reclaim or a lifecycle change does to a running tick: its row is now leased to another token. */
    private void leaseToAnotherTick(Discovery run) {
        workWriter
                .scheduleLeased(run.getUuid(), DiscoveryWorkType.STATUS, UUID.randomUUID(),
                        OffsetDateTime.now(ZoneOffset.UTC).plusMinutes(2));
    }

    private DiscoveryWork statusRow(Discovery run) {
        return agenda(run)
                .stream()
                .filter(row -> row.getWorkType() == DiscoveryWorkType.STATUS)
                .findFirst()
                .orElseThrow();
    }

    private List<DiscoveryWork> agenda(Discovery run) {
        return workRepository.findAll().stream().filter(row -> row.getDiscoveryUuid().equals(run.getUuid())).toList();
    }

    private Discovery reload(Discovery run) {
        Optional<Discovery> reloaded = discoveryRepository.findByUuid(run.getUuid());
        return reloaded.orElseThrow();
    }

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
        run.setCheckpoint(DiscoveryCheckpointFixture.checkpoint("connectorRunId", "run-42"));
        return discoveryRepository.saveAndFlush(run);
    }
}
