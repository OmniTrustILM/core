package com.otilm.core.tasks;

import com.otilm.core.dao.repository.acme.AcmeNonceRepository;
import com.otilm.core.service.ApprovalInternalService;
import com.otilm.core.service.CertificateInternalService;
import java.time.OffsetDateTime;
import java.time.temporal.ChronoUnit;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.verify;

@ExtendWith(MockitoExtension.class)
class UpdateCertificateStatusTaskTest {

    @Mock
    private CertificateInternalService certificateService;
    @Mock
    private ApprovalInternalService approvalService;
    @Mock
    private AcmeNonceRepository acmeNonceRepository;

    private UpdateCertificateStatusTask task;

    @BeforeEach
    void createTask() {
        task = new UpdateCertificateStatusTask();
        task.setCertificateService(certificateService);
        task.setApprovalService(approvalService);
        task.setAcmeNonceRepository(acmeNonceRepository);
    }

    @Test
    void passesOneMinuteAlignedRunTimestampToEverySweep_whenJobRuns() {
        // given
        var startedNoEarlierThan = OffsetDateTime.now().truncatedTo(ChronoUnit.MINUTES);

        // when
        task.performJob(null, null);

        // then
        var expiring = ArgumentCaptor.forClass(OffsetDateTime.class);
        var renewalDue = ArgumentCaptor.forClass(OffsetDateTime.class);
        var reminders = ArgumentCaptor.forClass(OffsetDateTime.class);
        verify(certificateService).handleExpiringCertificates(expiring.capture());
        verify(certificateService).handleRenewalDueCertificates(renewalDue.capture());
        verify(certificateService).handleNonCompliantCertificatesReminders(reminders.capture());
        OffsetDateTime runTimestamp = expiring.getValue();
        assertThat(runTimestamp.getSecond()).isZero();
        assertThat(runTimestamp.getNano()).isZero();
        assertThat(runTimestamp).isBetween(startedNoEarlierThan, OffsetDateTime.now());
        assertThat(renewalDue.getValue()).isSameAs(runTimestamp);
        assertThat(reminders.getValue()).isSameAs(runTimestamp);
    }
}
