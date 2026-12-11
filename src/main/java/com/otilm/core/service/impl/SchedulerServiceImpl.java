package com.otilm.core.service.impl;

import com.otilm.api.clients.SchedulerApiClient;
import com.otilm.api.exception.AlreadyExistException;
import com.otilm.api.exception.ConnectionServiceException;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.exception.PlatformException;
import com.otilm.api.exception.SchedulerException;
import com.otilm.api.exception.ValidationError;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.scheduler.PaginationRequestDto;
import com.otilm.api.model.core.scheduler.ScheduledJobDetailDto;
import com.otilm.api.model.core.scheduler.ScheduledJobHistoryResponseDto;
import com.otilm.api.model.core.scheduler.ScheduledJobsResponseDto;
import com.otilm.api.model.scheduler.SchedulerJobDto;
import com.otilm.api.model.scheduler.SchedulerJobExecutionStatus;
import com.otilm.api.model.scheduler.SchedulerRequestDto;
import com.otilm.api.model.scheduler.SchedulerResponseDto;
import com.otilm.api.model.scheduler.SchedulerStatus;
import com.otilm.api.model.scheduler.UpdateScheduledJob;
import com.otilm.core.api.ScheduledJobSkippedException;
import com.otilm.core.dao.entity.ScheduledJob;
import com.otilm.core.dao.entity.ScheduledJobHistory;
import com.otilm.core.dao.repository.ScheduledJobHistoryRepository;
import com.otilm.core.dao.repository.ScheduledJobsRepository;
import com.otilm.core.events.handlers.ScheduledJobFinishedEventHandler;
import com.otilm.core.events.transaction.ScheduledJobFinishedEvent;
import com.otilm.core.messaging.jms.producers.EventProducer;
import com.otilm.core.model.ScheduledTaskResult;
import com.otilm.core.model.auth.ResourceAction;
import com.otilm.core.model.scheduler.ObservedSchedule;
import com.otilm.core.model.scheduler.ObservedSchedules;
import com.otilm.core.security.authz.ExternalAuthorization;
import com.otilm.core.security.authz.SecuredUUID;
import com.otilm.core.security.authz.SecurityFilter;
import com.otilm.core.service.SchedulerExternalService;
import com.otilm.core.service.SchedulerInternalService;
import com.otilm.core.service.writer.scheduler.ScheduledJobHistoryWriter;
import com.otilm.core.service.writer.scheduler.ScheduledJobWriter;
import com.otilm.core.tasks.ScheduledJobInfo;
import com.otilm.core.tasks.ScheduledJobTask;
import com.otilm.core.util.AuthHelper;
import com.otilm.core.util.FilterPredicatesBuilder;
import com.otilm.core.util.RequestValidatorHelper;
import jakarta.persistence.criteria.CriteriaBuilder;
import jakarta.persistence.criteria.CriteriaQuery;
import jakarta.persistence.criteria.Predicate;
import jakarta.persistence.criteria.Root;
import java.net.ConnectException;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import org.apache.commons.lang3.function.TriFunction;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.ApplicationContext;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.event.TransactionPhase;
import org.springframework.transaction.event.TransactionalEventListener;
import reactor.core.Exceptions;

@Service
public class SchedulerServiceImpl implements SchedulerExternalService, SchedulerInternalService {

    private static final Logger logger = LoggerFactory.getLogger(SchedulerServiceImpl.class);

    private static final String UNOBSERVED = "Scheduler job list could not be read ({}); serving schedule state 'unknown'";

    private static final String SKIP_NOT_RECORDED = "The run was skipped but the skip could not be recorded; see the Core log";

    private AuthHelper authHelper;

    private ApplicationContext applicationContext;

    private EventProducer eventProducer;

    private SchedulerApiClient schedulerApiClient;

    private ScheduledJobsRepository scheduledJobsRepository;

    private ScheduledJobHistoryRepository scheduledJobHistoryRepository;

    private ScheduledJobHistoryWriter historyWriter;

    private ScheduledJobWriter scheduledJobWriter;

    @Autowired
    public void setAuthHelper(AuthHelper authHelper) {
        this.authHelper = authHelper;
    }

    @Autowired
    public void setApplicationContext(ApplicationContext applicationContext) {
        this.applicationContext = applicationContext;
    }

    @Autowired
    public void setEventProducer(EventProducer eventProducer) {
        this.eventProducer = eventProducer;
    }

    @Autowired
    public void setScheduledJobsRepository(ScheduledJobsRepository scheduledJobsRepository) {
        this.scheduledJobsRepository = scheduledJobsRepository;
    }

    @Autowired
    public void setSchedulerApiClient(SchedulerApiClient schedulerApiClient) {
        this.schedulerApiClient = schedulerApiClient;
    }

    @Autowired
    public void setScheduledJobHistoryRepository(ScheduledJobHistoryRepository scheduledJobHistoryRepository) {
        this.scheduledJobHistoryRepository = scheduledJobHistoryRepository;
    }

    @Autowired
    public void setHistoryWriter(ScheduledJobHistoryWriter historyWriter) {
        this.historyWriter = historyWriter;
    }

    @Autowired
    public void setScheduledJobWriter(ScheduledJobWriter scheduledJobWriter) {
        this.scheduledJobWriter = scheduledJobWriter;
    }

    @Override
    @ExternalAuthorization(resource = Resource.SCHEDULED_JOB, action = ResourceAction.LIST)
    public ScheduledJobsResponseDto listScheduledJobs(final SecurityFilter filter,
            final PaginationRequestDto paginationRequestDto) {
        RequestValidatorHelper.revalidatePaginationRequestDto(paginationRequestDto);
        final Pageable pageable = PageRequest
                .of(paginationRequestDto.getPageNumber() - 1, paginationRequestDto.getItemsPerPage());
        final List<ScheduledJob> scheduledJobList = scheduledJobsRepository
                .findUsingSecurityFilter(filter, List.of(), null, pageable, null);
        // One read of the scheduler per page, none for an empty page; never a failure of the page.
        final ObservedSchedules observed = scheduledJobList.isEmpty()
                ? ObservedSchedules.unavailable()
                : observeSchedules();

        final Long maxItems = scheduledJobsRepository.countUsingSecurityFilter(filter, null);
        final ScheduledJobsResponseDto responseDto = new ScheduledJobsResponseDto();
        responseDto
                .setScheduledJobs(scheduledJobList
                        .stream()
                        .map(job -> job
                                .mapToDto(
                                        scheduledJobHistoryRepository
                                                .findTopByScheduledJobUuidOrderByJobExecutionDesc(job.getUuid()),
                                        observed.forJob(job.getJobName())))
                        .toList());
        responseDto.setItemsPerPage(paginationRequestDto.getItemsPerPage());
        responseDto.setPageNumber(paginationRequestDto.getPageNumber());
        responseDto.setTotalItems(maxItems);
        responseDto.setTotalPages((int) Math.ceil((double) maxItems / paginationRequestDto.getItemsPerPage()));
        return responseDto;
    }

    @Override
    @ExternalAuthorization(resource = Resource.SCHEDULED_JOB, action = ResourceAction.DETAIL)
    public ScheduledJobDetailDto getScheduledJobDetail(final String uuid) throws NotFoundException {
        final ScheduledJob scheduledJob = scheduledJobsRepository
                .findByUuid(SecuredUUID.fromString(uuid))
                .orElseThrow(() -> new NotFoundException(ScheduledJob.class, uuid));
        return detailOf(scheduledJob);
    }

    @Override
    @ExternalAuthorization(resource = Resource.SCHEDULED_JOB, action = ResourceAction.DELETE)
    public void deleteScheduledJob(final String uuid) throws NotFoundException {
        final ScheduledJob scheduledJob = scheduledJobsRepository
                .findByUuid(SecuredUUID.fromString(uuid))
                .orElseThrow(() -> new NotFoundException(ScheduledJob.class, uuid));

        if (scheduledJob.isSystem()) {
            logger.warn("Unable to delete system job.");
            throw new ValidationException(ValidationError.create("Unable to delete system job."));
        }

        if (scheduledJobHistoryRepository
                .existsByScheduledJobUuidAndSchedulerExecutionStatusAndJobEndTimeIsNull(UUID.fromString(uuid),
                        SchedulerJobExecutionStatus.STARTED)) {
            logger.warn("Unable to delete scheduled job '{}' while it is executing.", scheduledJob.getJobName());
            throw new ValidationException(ValidationError
                    .create("Unable to delete scheduled job while it is executing. Wait for the current run to finish."));
        }

        try {
            schedulerApiClient.deleteScheduledJob(scheduledJob.getJobName());
            scheduledJobsRepository.deleteById(UUID.fromString(uuid));
        } catch (SchedulerException e) {
            logger.error("Unable to delete job {}: {}", scheduledJob.getJobName(), e.getMessage());
        }
    }

    @Override
    @ExternalAuthorization(resource = Resource.SCHEDULED_JOB, action = ResourceAction.DETAIL)
    public ScheduledJobHistoryResponseDto getScheduledJobHistory(final SecurityFilter filter,
            final PaginationRequestDto paginationRequestDto, final String uuid) throws NotFoundException {
        if (!scheduledJobsRepository.existsById(UUID.fromString(uuid))) {
            throw new NotFoundException(ScheduledJob.class, uuid);
        }

        final TriFunction<Root<ScheduledJobHistory>, CriteriaBuilder, CriteriaQuery<?>, Predicate> additionalWhereClause = (
                root, cb, cr) -> FilterPredicatesBuilder.constructFilterForJobHistory(cb, root, UUID.fromString(uuid));

        RequestValidatorHelper.revalidatePaginationRequestDto(paginationRequestDto);
        final Pageable pageable = PageRequest
                .of(paginationRequestDto.getPageNumber() - 1, paginationRequestDto.getItemsPerPage());
        final List<ScheduledJobHistory> scheduledJobHistoryList = scheduledJobHistoryRepository
                .findUsingSecurityFilter(filter, List.of(), additionalWhereClause, pageable,
                        (root, cb) -> cb.desc(root.get("jobExecution")));

        final Long maxItems = scheduledJobHistoryRepository.countUsingSecurityFilter(filter, additionalWhereClause);
        final ScheduledJobHistoryResponseDto responseDto = new ScheduledJobHistoryResponseDto();
        responseDto
                .setScheduledJobHistory(scheduledJobHistoryList.stream().map(ScheduledJobHistory::mapToDto).toList());
        responseDto.setItemsPerPage(paginationRequestDto.getItemsPerPage());
        responseDto.setPageNumber(paginationRequestDto.getPageNumber());
        responseDto.setTotalItems(maxItems);
        responseDto.setTotalPages((int) Math.ceil((double) maxItems / paginationRequestDto.getItemsPerPage()));

        return responseDto;
    }

    @Override
    @ExternalAuthorization(resource = Resource.SCHEDULED_JOB, action = ResourceAction.ENABLE)
    public void enableScheduledJob(final String uuid) throws SchedulerException, NotFoundException {
        changeScheduledJobState(uuid, true);
    }

    @Override
    @ExternalAuthorization(resource = Resource.SCHEDULED_JOB, action = ResourceAction.ENABLE)
    public void disableScheduledJob(final String uuid) throws SchedulerException, NotFoundException {
        changeScheduledJobState(uuid, false);
    }

    @Override
    @ExternalAuthorization(resource = Resource.SCHEDULED_JOB, action = ResourceAction.UPDATE)
    public ScheduledJobDetailDto updateScheduledJob(String uuid, UpdateScheduledJob request)
            throws NotFoundException, SchedulerException {
        ScheduledJob scheduledJob = scheduledJobsRepository
                .findByUuid(SecuredUUID.fromString(uuid))
                .orElseThrow(() -> new NotFoundException(ScheduledJob.class, uuid));
        if (scheduledJob.isSystem()) {
            throw new ValidationException("Cannot updated system job.");
        }
        SchedulerRequestDto schedulerRequestDto = new SchedulerRequestDto(new SchedulerJobDto(scheduledJob.getUuid(),
                scheduledJob.getJobName(), request.getCronExpression(), scheduledJob.getJobClassName()));
        schedulerApiClient.updateScheduledJob(schedulerRequestDto);
        if (!scheduledJob.isEnabled()) {
            disableScheduledJob(uuid);
        }

        scheduledJob.setCronExpression(request.getCronExpression());
        scheduledJobsRepository.save(scheduledJob);

        return detailOf(scheduledJob);
    }

    private void changeScheduledJobState(final String uuid, final boolean enabled)
            throws SchedulerException, NotFoundException {
        final Optional<ScheduledJob> scheduledJobOptional = scheduledJobsRepository
                .findByUuid(SecuredUUID.fromString(uuid));
        if (scheduledJobOptional.isPresent()) {
            final ScheduledJob scheduledJob = scheduledJobOptional.get();
            if (enabled) {
                schedulerApiClient.enableScheduledJob(scheduledJob.getJobName());
                scheduledJob.setEnabled(true);
            } else {
                schedulerApiClient.disableScheduledJob(scheduledJob.getJobName());
                scheduledJob.setEnabled(false);
            }
            scheduledJobsRepository.save(scheduledJob);
        } else {
            throw new NotFoundException(ScheduledJob.class, uuid);
        }
    }

    // Scheduled job processing

    @Override
    public ScheduledJobDetailDto registerScheduledJob(final Class<? extends ScheduledJobTask> scheduledJobTaskClass)
            throws SchedulerException {
        final ScheduledJobTask scheduledJobTask = applicationContext.getBean(scheduledJobTaskClass);
        return registerScheduler(scheduledJobTask, scheduledJobTask.getDefaultJobName(),
                scheduledJobTask.getDefaultCronExpression(), scheduledJobTask.isDefaultOneTimeJob(), null);
    }

    @Override
    @ExternalAuthorization(resource = Resource.SCHEDULED_JOB, action = ResourceAction.CREATE)
    public ScheduledJobDetailDto registerScheduledJob(final Class<? extends ScheduledJobTask> scheduledJobTaskClass,
            final String jobName, final String cronExpression, final boolean oneTime, final Object taskData)
            throws SchedulerException, AlreadyExistException {
        final ScheduledJobTask scheduledJobTask = applicationContext.getBean(scheduledJobTaskClass);
        // A system job registering again on boot gets the existing job back; a caller here does not, since answering
        // with the existing job would drop the caller's schedule and data without a word.
        if (scheduledJobsRepository.findByJobName(jobName).isPresent()) {
            throw jobNameTaken(jobName);
        }

        // The row goes in before the scheduler is asked, so the unique job name decides between two callers racing
        // for one name, and the loser never puts its schedule in the scheduler under the winner's job.
        final ScheduledJob scheduledJob = newScheduledJob(scheduledJobTask, jobName, cronExpression, oneTime, taskData);
        try {
            scheduledJobsRepository.save(scheduledJob);
        } catch (DataIntegrityViolationException e) {
            // Called for its throw: a refusal that is not the lost race must not be reported as a taken name.
            insertRaceWinner(jobName, e);
            throw jobNameTaken(jobName);
        }

        try {
            schedulerApiClient
                    .schedulerCreate(new SchedulerRequestDto(
                            new SchedulerJobDto(jobName, cronExpression, scheduledJobTask.getJobClassName())));
        } catch (SchedulerException | RuntimeException e) {
            if (refusedBeforeStoring(e)) {
                removeRefused(scheduledJob, e);
            } else {
                // The scheduler may have stored the job and fired its trigger before its answer was lost, and a run
                // that started keeps its history on this row, so the job stays; its schedule state shows which it is.
                logger
                        .warn("Scheduled job '{}' was saved, but the scheduler's answer to creating it was lost; check its schedule state, and delete it to try again",
                                jobName);
            }
            throw e;
        }

        logger.info("Scheduled job '{}' was registered.", jobName);
        return registrationOf(scheduledJob);
    }

    /**
     * Whether the scheduler certainly stored nothing: it answered with a client error, such as the 422 for an invalid
     * cron expression, or the connection to it was refused.
     */
    private static boolean refusedBeforeStoring(final Exception failure) {
        final Throwable cause = Exceptions.unwrap(failure);
        if (cause instanceof ValidationException) {
            return true;
        }
        if (cause instanceof ConnectionServiceException answer) {
            return answer.getHttpStatus() != null && answer.getHttpStatus().is4xxClientError();
        }
        for (Throwable t = cause; t != null; t = t.getCause()) {
            if (t instanceof ConnectException) {
                return true;
            }
        }
        return false;
    }

    /** Removes the row of a job the scheduler refused, which would otherwise never run and keep its name taken. */
    private void removeRefused(final ScheduledJob scheduledJob, final Exception refusal) {
        try {
            scheduledJobsRepository.delete(scheduledJob);
        } catch (RuntimeException cleanup) {
            // A 422 refusal is logged by its handler without the suppressed failures, so this is the only trace.
            logger
                    .error("Scheduled job '{}' was not scheduled and its row could not be removed; delete the job to free its name",
                            scheduledJob.getJobName(), cleanup);
            refusal.addSuppressed(cleanup);
        }
    }

    private static AlreadyExistException jobNameTaken(final String jobName) {
        return new AlreadyExistException("Scheduled job with name '" + jobName + "' already exists");
    }

    /**
     * Runs with no transaction of its own, whoever calls it: a caller's transaction would put the job back under
     * {@code spring.transaction.default-timeout} (core#2251). Every history write is the writer's own short
     * transaction; the only repository call made here directly is a read.
     */
    @Override
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    public void runScheduledJob(final String jobName) throws NotFoundException {
        final ScheduledJob scheduledJob = scheduledJobsRepository
                .findByJobName(jobName)
                .orElseThrow(() -> new NotFoundException(ScheduledJobHistory.class, jobName));

        ScheduledJobTask scheduledJobTask;
        try {
            final Class<?> clazz = Class.forName(scheduledJob.getJobClassName());
            final Object clazzObject = applicationContext.getBean(clazz);
            if (clazzObject instanceof ScheduledJobTask task) {
                scheduledJobTask = task;
            } else {
                scheduledJobTask = null;
            }
        } catch (ClassNotFoundException ignored) {
            scheduledJobTask = null;
        }

        if (scheduledJobTask == null) {
            String errorMessage = "Unknown scheduled task '%s' for job '%s'"
                    .formatted(scheduledJob.getJobClassName(), scheduledJob.getJobName());
            historyWriter.recordUnknownTask(scheduledJob, errorMessage);
            logger.error(errorMessage);
            return;
        }

        // Committed before the task runs: the history shows the run while it runs, and nothing the task does --
        // however long it takes -- can roll this row back. Runs with no transaction of its own (see
        // SchedulerListener); every write below is the writer's own short transaction.
        final ScheduledJobHistory history = historyWriter.recordStarted(scheduledJob);
        final ScheduledJobInfo jobInfo = new ScheduledJobInfo(scheduledJob.getJobName(), scheduledJob.getUuid(),
                history.getUuid());

        final ScheduledTaskResult result;
        boolean outcomeHandled = false;
        try {
            if (scheduledJob.getUserUuid() != null) {
                authHelper.authenticateAsUser(scheduledJob.getUserUuid());
            }
            result = scheduledJobTask.performJob(jobInfo, scheduledJob.getObjectData());
            outcomeHandled = true;
        } catch (ScheduledJobSkippedException e) {
            outcomeHandled = true;
            logger.debug("Scheduled job '{}' declined its run: {}", scheduledJob.getJobName(), e.getReason());
            recordSkip(scheduledJob, history.getUuid(), e.getReason());
            return;
        } catch (RuntimeException e) {
            outcomeHandled = true;
            // Threw, as opposed to returned null: without this the row would stay STARTED forever and
            // deleteScheduledJob would refuse the job as "executing". The text is shaped: an exception's own message
            // can quote driver or framework internals, and this one reaches the scheduler API.
            try {
                historyWriter
                        .recordFailed(history.getUuid(),
                                PlatformException.safeMessage(e, "The job failed unexpectedly; see the Core log"));
            } catch (RuntimeException bookkeeping) {
                // The task's own failure is the one to surface; the bookkeeping failure rides along.
                e.addSuppressed(bookkeeping);
            }
            throw e;
        } finally {
            if (!outcomeHandled) {
                // Only an Error gets here (performJob declares no checked exception). It is not caught -- whether the
                // message is redelivered is the JMS retry policy's call -- but the row it would leave behind is closed,
                // or deleteScheduledJob would refuse the job as "executing" forever.
                try {
                    historyWriter.recordFailed(history.getUuid(), "The job failed with an error; see the Core log");
                } catch (RuntimeException bookkeeping) {
                    logger
                            .error("Scheduled job '{}' failed with an error and its history row {} could not be closed",
                                    scheduledJob.getJobName(), history.getUuid(), bookkeeping);
                }
            }
        }

        if (result == null) {
            // Finishes asynchronously (DiscoveryCertificateTask while the discovery is PROCESSING);
            // handleScheduledJobFinishedEvent closes the row later.
            return;
        }
        finalizeFinishedScheduledJob(scheduledJob, history.getUuid(), result);
    }

    /**
     * {@code NOT_SUPPORTED}: this runs in the {@code AFTER_COMMIT} phase of the publishing transaction, which is
     * committed but still registered, so a {@code REQUIRED} write made here would join it and be lost. Suspending it
     * lets the writer's {@code REQUIRED} methods start transactions of their own, and keeps the deregistration call to
     * the scheduler and the finished-job event outside any database transaction. The status commits first, then the
     * outside is told: the order the history has to be able to vouch for.
     */
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT)
    public void handleScheduledJobFinishedEvent(ScheduledJobFinishedEvent event) throws NotFoundException {
        logger.debug("ScheduledJobFinished event handler: {}", event.scheduledJobInfo().jobUuid());
        final ScheduledTaskResult result = Objects
                .requireNonNull(event.result(), "a ScheduledJobFinishedEvent carries the run's result");
        final ScheduledJob scheduledJob = scheduledJobsRepository
                .findByUuid(SecuredUUID.fromUUID(event.scheduledJobInfo().jobUuid()))
                .orElseThrow(() -> new NotFoundException(ScheduledJob.class, event.scheduledJobInfo().jobUuid()));
        finalizeFinishedScheduledJob(scheduledJob, event.scheduledJobInfo().jobHistoryUuid(), result);
    }

    /**
     * A declined run: the skip goes on the job, then the run's row goes. The row is removed only once the skip is
     * stored, so the run is never lost from both: a skip that cannot be recorded closes the row as FAILED instead, with
     * fixed text, as a close that fails does in {@link #finalizeFinishedScheduledJob}. Each write is the writer's own
     * transaction, and each failing is logged, never thrown -- the task did not fail; the row left behind is named so
     * an operator can find it.
     */
    private void recordSkip(ScheduledJob scheduledJob, UUID historyUuid, String reason) {
        try {
            scheduledJobWriter.recordSkipped(scheduledJob.getUuid(), reason);
        } catch (RuntimeException bookkeeping) {
            logger
                    .error("Scheduled job '{}' declined its run but the skip could not be recorded on the job; its history row {} is closed as FAILED instead",
                            scheduledJob.getJobName(), historyUuid, bookkeeping);
            closeUnrecordedSkip(scheduledJob, historyUuid);
            return;
        }
        try {
            historyWriter.removeSkipped(historyUuid);
        } catch (RuntimeException bookkeeping) {
            logger
                    .error("Scheduled job '{}' declined its run but its history row {} could not be removed",
                            scheduledJob.getJobName(), historyUuid, bookkeeping);
        }
    }

    private void closeUnrecordedSkip(ScheduledJob scheduledJob, UUID historyUuid) {
        try {
            historyWriter.recordFailed(historyUuid, SKIP_NOT_RECORDED);
        } catch (RuntimeException bookkeeping) {
            logger
                    .error("Scheduled job '{}' declined its run, and neither the skip nor its history row {} could be written",
                            scheduledJob.getJobName(), historyUuid, bookkeeping);
        }
    }

    /**
     * Closes the run: the final status is committed first, and only then are the outside parties told -- the scheduler
     * for a one-time job, the event consumers for a non-system one -- so nothing is ever reported that the history
     * cannot confirm.
     */
    private void finalizeFinishedScheduledJob(ScheduledJob scheduledJob, UUID historyUuid, ScheduledTaskResult result) {
        logger.debug("Finalizing finished scheduled job '{}'", scheduledJob.getJobName());

        boolean closed;
        try {
            closed = historyWriter.recordFinished(historyUuid, result);
        } catch (RuntimeException e) {
            // The close write failed -- a failover, a pooler restart. The row must not stay STARTED, so a second close
            // marks it FAILED and names the real outcome; the outside is told nothing the history cannot confirm, and
            // a missing SUCCESS row only makes the next sync re-list, which is safe.
            try {
                historyWriter
                        .recordFailed(historyUuid, "The run finished with " + result.getStatus()
                                + " but its history could not be closed; see the Core log");
            } catch (RuntimeException again) {
                e.addSuppressed(again);
            }
            throw e;
        }
        // Another finisher closed this run first; its outcome stands, and it has already been announced.
        if (!closed) {
            return;
        }

        // deregister one-time job: done, or cancelled by someone who does not want it attempted again
        if ((SchedulerJobExecutionStatus.SUCCESS.equals(result.getStatus())
                || SchedulerJobExecutionStatus.CANCELLED.equals(result.getStatus())) && scheduledJob.isOneTime()) {
            try {
                schedulerApiClient.deleteScheduledJob(scheduledJob.getJobName());
                logger
                        .info("Scheduled job '{}' was deleted/unscheduled because it was one-time job only.",
                                scheduledJob.getJobName());
            } catch (SchedulerException | RuntimeException e) {
                // The client surfaces transport and status failures unchecked; either way the status is committed
                // and the finished-job event below must still go out.
                logger.error("Failed to delete/unschedule finished one-time job '{}'", scheduledJob.getJobName(), e);
            }
        }

        // raise event for non-system job
        if (!scheduledJob.isSystem()) {
            try {
                eventProducer
                        .produceMessage(
                                ScheduledJobFinishedEventHandler.constructEventMessage(scheduledJob.getUuid(), result));
            } catch (RuntimeException e) {
                // The status is committed and a redelivery would run the job again, so the event is what is lost.
                logger
                        .error("Scheduled job '{}' finished with {}, but its finished-job event could not be sent",
                                scheduledJob.getJobName(), result.getStatus(), e);
            }
        }

        logger.info("Scheduled job '{}' has finished", scheduledJob.getJobName());
    }

    private ScheduledJobDetailDto registerScheduler(ScheduledJobTask scheduledJobTask, final String jobName,
            final String cronExpression, final boolean oneTime, final Object taskData) throws SchedulerException {
        if (scheduledJobTask == null) {
            throw new SchedulerException("Unknown scheduled task for job: " + jobName);
        }

        final SchedulerJobDto schedulerDetail = new SchedulerJobDto(jobName, cronExpression,
                scheduledJobTask.getJobClassName());
        schedulerApiClient.schedulerCreate(new SchedulerRequestDto(schedulerDetail));

        Optional<ScheduledJob> scheduledJob = scheduledJobsRepository.findByJobName(jobName);
        if (scheduledJob.isPresent()) {
            logger.info("Scheduled job '{}' was already registered.", jobName);
            return registrationOf(scheduledJob.get());
        }

        final ScheduledJob scheduledJobEntity = newScheduledJob(scheduledJobTask, jobName, cronExpression, oneTime,
                taskData);
        try {
            scheduledJobsRepository.save(scheduledJobEntity);
        } catch (DataIntegrityViolationException e) {
            // Two nodes booting together both read "absent" above and both insert. uq_scheduled_job_job_name is what
            // makes one of them lose here rather than both winning: a second row under one job name leaves
            // findByJobName throwing IncorrectResultSizeDataAccessException on every trigger, enable, disable and
            // delete of that job, silently, for as long as the estate lives. Losing the insert is the right outcome
            // -- the job is registered, which is all the caller asked for.
            final ScheduledJob winner = insertRaceWinner(jobName, e);
            logger
                    .info("Scheduled job '{}' was registered by another node while this one was registering it.",
                            jobName);
            return registrationOf(winner);
        }

        logger.info("Scheduled job '{}' was registered.", jobName);
        return registrationOf(scheduledJobEntity);
    }

    private static ScheduledJob newScheduledJob(final ScheduledJobTask scheduledJobTask, final String jobName,
            final String cronExpression, final boolean oneTime, final Object taskData) {
        final ScheduledJob scheduledJob = new ScheduledJob();
        scheduledJob.setJobName(jobName);
        scheduledJob.setCronExpression(cronExpression);
        scheduledJob.setObjectData(taskData);
        scheduledJob.setOneTime(oneTime);
        scheduledJob.setEnabled(true);
        scheduledJob.setSystem(scheduledJobTask.isSystemJob());
        scheduledJob.setJobClassName(scheduledJobTask.getJobClassName());

        try {
            scheduledJob.setUserUuid(UUID.fromString(AuthHelper.getUserIdentification().getUuid()));
        } catch (ValidationException ignored) {
            scheduledJob.setUserUuid(null);
        }
        return scheduledJob;
    }

    /** The row that took the job name, re-read after this insert lost to it. */
    private ScheduledJob insertRaceWinner(final String jobName, final DataIntegrityViolationException cause)
            throws SchedulerException {
        final Optional<ScheduledJob> winner = scheduledJobsRepository.findByJobName(jobName);
        if (winner.isEmpty()) {
            // Not the race, then: some other constraint refused the row, and the caller must not be told the job is
            // registered. The cause is logged rather than put in the message, which reaches an API response.
            logger.error("Scheduled job '{}' could not be registered", jobName, cause);
            throw new SchedulerException("Scheduled job could not be registered: " + jobName);
        }
        return winner.get();
    }

    /**
     * What a registration answers with: the job, without its latest run and without asking the scheduler, so its
     * schedule state is UNKNOWN. No caller reads more than the uuid, and every system job registers during context
     * refresh at boot, where a read of the scheduler's list per job would hold the boot up behind a slow scheduler.
     */
    private static ScheduledJobDetailDto registrationOf(ScheduledJob job) {
        return job.mapToDetailDto(null, ObservedSchedule.UNKNOWN);
    }

    /** The detail and update endpoints answer with this: the latest run, and what the scheduler observes. */
    private ScheduledJobDetailDto detailOf(ScheduledJob job) {
        final ScheduledJobHistory latestHistory = scheduledJobHistoryRepository
                .findTopByScheduledJobUuidOrderByJobExecutionDesc(job.getUuid());
        return job.mapToDetailDto(latestHistory, observeSchedules().forJob(job.getJobName()));
    }

    /**
     * What the scheduler holds, or that it could not be asked. A scheduler that is down, answers an error, answers
     * without a usable job list, or predates the trigger fields leaves every job UNKNOWN rather than failing the
     * response. Either way one line at WARN, naming only the exception's class (with the HTTP status for an error
     * status), or the answer's schedulerStatus or what it lacks: without the trace, which an outage would otherwise
     * print per listing, and without the exception's message or the answer's body, which for an error status is the
     * answering server's own text. The trace goes to DEBUG.
     */
    private ObservedSchedules observeSchedules() {
        final SchedulerResponseDto answer;
        try {
            answer = schedulerApiClient.listScheduledJobs();
        } catch (RuntimeException e) {
            final Throwable cause = Exceptions.unwrap(e);
            logger.warn(UNOBSERVED, whyUnread(cause));
            logger.debug("The scheduler job list read failed", cause);
            return ObservedSchedules.unavailable();
        }
        final ObservedSchedules observed = ObservedSchedules.of(answer);
        if (!observed.isAvailable()) {
            logger.warn(UNOBSERVED, whyUnusable(answer));
        }
        return observed;
    }

    /**
     * Why the read failed: the exception's class and, for an error status, the status -- which tells a scheduler that
     * predates the list (500) from a base URL that points elsewhere (404) and a proxy that refuses core (401, 403).
     * Never the exception's message, which for an error status is the body.
     */
    private static String whyUnread(Throwable cause) {
        final String type = cause.getClass().getSimpleName();
        if (cause instanceof ConnectionServiceException error && error.getHttpStatus() != null) {
            return type + ", HTTP " + error.getHttpStatus().value();
        }
        return type;
    }

    /**
     * Why an answer that did arrive cannot be used, naming nothing the scheduler sent but its status. The last case is
     * a scheduler that predates the trigger fields: a job list, and a job in it without its state.
     */
    private static String whyUnusable(SchedulerResponseDto answer) {
        if (answer == null) {
            return "empty body";
        }
        if (answer.getSchedulerStatus() == null) {
            return "no schedulerStatus";
        }
        if (answer.getSchedulerStatus() != SchedulerStatus.OK) {
            return "schedulerStatus " + answer.getSchedulerStatus();
        }
        if (answer.getSchedulerJobList() == null) {
            return "no job list";
        }
        return "no trigger state";
    }

}
