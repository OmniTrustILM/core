package com.otilm.core.tasks;

import com.otilm.api.model.scheduler.SchedulerJobExecutionStatus;
import com.otilm.core.dao.repository.acme.AcmeNonceRepository;
import com.otilm.core.model.ScheduledTaskResult;
import com.otilm.core.service.ApprovalInternalService;
import com.otilm.core.service.CertificateInternalService;
import jakarta.transaction.Transactional;
import java.time.OffsetDateTime;
import java.time.temporal.ChronoUnit;
import java.util.Date;
import lombok.NoArgsConstructor;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

@Component
@NoArgsConstructor
@Transactional
public class UpdateCertificateStatusTask implements ScheduledJobTask {

    private static final String JOB_NAME = "updateCertificateStatusJob";
    private static final String CRON_EXPRESSION = "0 0 * ? * *";
    private static final Logger logger = LoggerFactory.getLogger(UpdateCertificateStatusTask.class);

    private ApprovalInternalService approvalService;
    private CertificateInternalService certificateService;
    private AcmeNonceRepository acmeNonceRepository;

    public String getDefaultJobName() {
        return JOB_NAME;
    }

    public String getDefaultCronExpression() {
        return CRON_EXPRESSION;
    }

    public boolean isDefaultOneTimeJob() {
        return false;
    }

    public boolean isSystemJob() {
        return true;
    }

    public ScheduledTaskResult performJob(final ScheduledJobInfo scheduledJobInfo, final Object taskData) {
        // The scheduled instant of this run: cron fires on whole minutes, so two runs a period apart are exactly a
        // period apart however late each started within its minute or however long the steps before took. Reminders
        // count their frequency from it, so a run a whole period after the last notified one is never skipped.
        OffsetDateTime runTimestamp = OffsetDateTime.now().truncatedTo(ChronoUnit.MINUTES);
        int certificatesToValidate = certificateService.updateCertificatesStatusScheduled();
        int expiredApprovals = approvalService.checkApprovalsExpiration();
        int expiringCertificates = certificateService.handleExpiringCertificates(runTimestamp);
        int renewalDueCertificates = certificateService.handleRenewalDueCertificates(runTimestamp);
        int nonCompliantReminders = certificateService.handleNonCompliantCertificatesReminders(runTimestamp);

        String message = "Queued %s certificates for status update.".formatted(certificatesToValidate);
        if (expiredApprovals > 0) {
            message += " Expired %d approval(s).".formatted(expiredApprovals);
        }
        if (expiringCertificates > 0) {
            message += " Handled %d expiring certificates.".formatted(expiringCertificates);
        }
        if (renewalDueCertificates > 0) {
            message += " Handled %d certificates due for renewal.".formatted(renewalDueCertificates);
        }

        if (nonCompliantReminders > 0) {
            message += " Handled %d non-compliant certificates with reminders.".formatted(nonCompliantReminders);
        }

        // clean up of ACME nonces
        Long deletedAcmeNonces = acmeNonceRepository.deleteByExpiresBefore(new Date());
        if (deletedAcmeNonces > 0) {
            message += " Deleted %d expired ACME nonces.".formatted(deletedAcmeNonces);
        }

        logger.debug("UpdateCertificateStatusTask completed: {}", message);

        return new ScheduledTaskResult(SchedulerJobExecutionStatus.SUCCESS, message);
    }

    // SETTERs

    @Autowired
    public void setCertificateService(CertificateInternalService certificateService) {
        this.certificateService = certificateService;
    }

    @Autowired
    public void setApprovalService(ApprovalInternalService approvalService) {
        this.approvalService = approvalService;
    }

    @Autowired
    public void setAcmeNonceRepository(AcmeNonceRepository acmeNonceRepository) {
        this.acmeNonceRepository = acmeNonceRepository;
    }
}
