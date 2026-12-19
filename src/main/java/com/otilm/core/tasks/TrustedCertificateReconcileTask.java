package com.otilm.core.tasks;

import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.scheduler.SchedulerJobExecutionStatus;
import com.otilm.core.api.ScheduledJobSkippedException;
import com.otilm.core.model.ScheduledTaskResult;
import com.otilm.core.service.trust.PlatformStateMessages;
import com.otilm.core.service.trust.ReconcileOutcome;
import com.otilm.core.service.trust.TrustedCertificateReconciler;
import lombok.NoArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

/**
 * Compares the trusted certificates with the platform every hour, so drift and finished removals show without anyone
 * opening the page. A system job, as {@code CbomSyncSkipRetentionTask} is: the Scheduler API enables and disables it
 * while the cron stays fixed.
 *
 * <p>
 * Not {@code @Transactional}: {@code SchedulerListener} runs a job with no transaction, and the reconciliation reads
 * the platform outside one and applies its comparison in its own.
 */
@Slf4j
@Component
@NoArgsConstructor
public class TrustedCertificateReconcileTask implements ScheduledJobTask {

    public static final String NAME = "trustedCertificateReconcileJob";

    /** Hourly at :45, clear of the CBOM sync at :00 and the PQC sweep at :30. */
    private static final String CRON_EXPRESSION = "0 45 * ? * *";

    private TrustedCertificateReconciler reconciler;

    @Autowired
    public void setReconciler(TrustedCertificateReconciler reconciler) {
        this.reconciler = reconciler;
    }

    @Override
    public String getDefaultJobName() {
        return NAME;
    }

    @Override
    public String getDefaultCronExpression() {
        return CRON_EXPRESSION;
    }

    @Override
    public boolean isDefaultOneTimeJob() {
        return false;
    }

    @Override
    public boolean isSystemJob() {
        return true;
    }

    /** The catch names a failure with fixed text, because a message here reaches the scheduler API. */
    @Override
    public ScheduledTaskResult performJob(final ScheduledJobInfo scheduledJobInfo, final Object taskData) {
        final ReconcileOutcome outcome;
        try {
            outcome = reconciler.reconcile();
        } catch (RuntimeException e) {
            log.error("Comparison of the trusted certificates with the platform failed", e);
            return new ScheduledTaskResult(SchedulerJobExecutionStatus.FAILED,
                    "The comparison failed before it could report its outcome; see the application log",
                    Resource.TRUSTED_CERTIFICATE, null);
        }
        return switch (outcome.status()) {
            case NOT_MANAGED ->
                throw new ScheduledJobSkippedException("Platform trust is not managed in this deployment");
            case LOCKED_ELSEWHERE -> throw new ScheduledJobSkippedException(
                    "Another node is comparing the trusted certificates with the platform");
            case PLATFORM_UNREACHABLE -> new ScheduledTaskResult(SchedulerJobExecutionStatus.FAILED,
                    PlatformStateMessages.UNREACHABLE, Resource.TRUSTED_CERTIFICATE, null);
            case RECONCILED -> new ScheduledTaskResult(SchedulerJobExecutionStatus.SUCCESS, outcome.summary(),
                    Resource.TRUSTED_CERTIFICATE, null);
        };
    }
}
