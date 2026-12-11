package com.otilm.core.tasks;

import com.otilm.core.dao.repository.acme.AcmeNonceRepository;
import com.otilm.core.service.ApprovalInternalService;
import com.otilm.core.service.CertificateInternalService;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneId;
import java.time.ZoneOffset;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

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
    void passesTheMinuteTheJobStartedInToEverySweep_whenTheClockCrossesAMinuteDuringTheJob() {
        // given
        var clock = new SteppingClock(Instant.parse("2026-12-07T10:59:59.900Z"));
        task.setClock(clock);
        when(certificateService.updateCertificatesStatusScheduled()).thenAnswer(invocation -> {
            clock.advance(Duration.ofMillis(200));
            return 0;
        });
        var minuteTheJobStartedIn = OffsetDateTime.parse("2026-12-07T10:59:00Z");

        // when
        task.performJob(null, null);

        // then
        verify(certificateService).handleExpiringCertificates(minuteTheJobStartedIn);
        verify(certificateService).handleRenewalDueCertificates(minuteTheJobStartedIn);
        verify(certificateService).handleNonCompliantCertificatesReminders(minuteTheJobStartedIn);
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    /** A UTC clock that stands still until the test moves it on. */
    private static final class SteppingClock extends Clock {

        private Instant now;

        private SteppingClock(Instant start) {
            this.now = start;
        }

        private void advance(Duration step) {
            now = now.plus(step);
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return now;
        }
    }
}
