package com.otilm.core.tasks;

import com.otilm.api.model.scheduler.SchedulerJobExecutionStatus;
import com.otilm.core.api.ScheduledJobSkippedException;
import com.otilm.core.model.ScheduledTaskResult;
import com.otilm.core.service.trust.ReconcileOutcome;
import com.otilm.core.service.trust.TrustedCertificateReconciler;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class TrustedCertificateReconcileTaskTest {

    @Mock
    private TrustedCertificateReconciler reconciler;

    private TrustedCertificateReconcileTask task;

    @BeforeEach
    void createTask() {
        task = new TrustedCertificateReconcileTask();
        task.setReconciler(reconciler);
    }

    @Test
    void reportsTheOutcome_whenTheComparisonRan() {
        // given
        when(reconciler.reconcile()).thenReturn(ReconcileOutcome.reconciled(0, 3, 1, 0));

        // when
        ScheduledTaskResult result = task.performJob(null, null);

        // then
        assertThat(result.getStatus()).isEqualTo(SchedulerJobExecutionStatus.SUCCESS);
        assertThat(result.getResultMessage()).isEqualTo("imported 0, observed 3, missing 1, removals settled 0");
    }

    @Test
    void skipsTheRun_whenPlatformTrustIsNotManaged() {
        // given
        when(reconciler.reconcile()).thenReturn(ReconcileOutcome.notManaged());

        // when
        ThrowingCallable run = () -> task.performJob(null, null);

        // then
        assertThatThrownBy(run)
                .isInstanceOf(ScheduledJobSkippedException.class)
                .hasMessageContaining("Platform trust is not managed in this deployment");
    }

    @Test
    void skipsTheRun_whenAnotherNodeIsComparing() {
        // given
        when(reconciler.reconcile()).thenReturn(ReconcileOutcome.lockedElsewhere());

        // when
        ThrowingCallable run = () -> task.performJob(null, null);

        // then
        assertThatThrownBy(run)
                .isInstanceOf(ScheduledJobSkippedException.class)
                .hasMessageContaining("Another node is comparing the trusted certificates with the platform");
    }

    @Test
    void failsTheRun_whenThePlatformCannotBeReached() {
        // given
        when(reconciler.reconcile()).thenReturn(ReconcileOutcome.platformUnreachable());

        // when
        ScheduledTaskResult result = task.performJob(null, null);

        // then
        assertThat(result.getStatus()).isEqualTo(SchedulerJobExecutionStatus.FAILED);
        assertThat(result.getResultMessage()).isEqualTo("The platform could not be reached");
    }

    @Test
    void failsTheRunWithFixedText_whenTheComparisonFails() {
        // given
        when(reconciler.reconcile()).thenThrow(new IllegalStateException("could not execute statement [SQL...]"));

        // when
        ScheduledTaskResult result = task.performJob(null, null);

        // then
        assertThat(result.getStatus()).isEqualTo(SchedulerJobExecutionStatus.FAILED);
        assertThat(result.getResultMessage())
                .isEqualTo("The comparison failed before it could report its outcome; see the application log");
    }
}
