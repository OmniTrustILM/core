package com.otilm.core.service.handler;

import com.otilm.api.model.core.certificate.CertificateDetail;
import com.otilm.api.model.core.certificate.CertificateValidationStatus;
import com.otilm.api.model.core.certificate.X509CertificateDetail;
import com.otilm.core.dao.repository.CertificateRepository;
import com.otilm.core.dao.repository.CertificateRepository.IssuedLeafValidation;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.transaction.PlatformTransactionManager;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.atLeast;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * Unit tests for {@link CertificateValidationStatusPoller#resolveOrKeep}. Open-in-view freshness of the reads is
 * covered by {@code CertificateValidationStatusPollerITest}.
 */
@ExtendWith(MockitoExtension.class)
class CertificateValidationStatusPollerTest {

    @Mock
    private CertificateRepository certificateRepository;
    @Mock
    private PlatformTransactionManager transactionManager;

    private CertificateValidationStatusPoller poller;

    @BeforeEach
    void wirePoller() {
        poller = new CertificateValidationStatusPoller();
        poller.setCertificateRepository(certificateRepository);
        poller.setTransactionManager(transactionManager);
    }

    @ParameterizedTest
    @CsvSource({
            "valid, failed, not_checked, true",
            "valid, failed, failed, true",
            "failed, failed, not_checked, false",
            "valid, failed, revoked, false",
            "valid, not_checked, not_checked, false"})
    void determinesDeliveryEligibility_whenValidationFailed(String chain, String crl, String ocsp, boolean expected) {
        // given
        UUID uuid = UUID.randomUUID();
        String checks = """
                {
                  "certificate_chain": {"status": "%s"},
                  "signature": {"status": "valid"},
                  "basic_constraints": {"status": "valid"},
                  "key_usage": {"status": "not_checked"},
                  "certificate_validity": {"status": "valid"},
                  "ocsp_verification": {"status": "%s"},
                  "crl_verification": {"status": "%s"}
                }
                """.formatted(chain, ocsp, crl);
        var failed = new IssuedLeafValidation(CertificateValidationStatus.FAILED, checks);
        when(certificateRepository.findIssuedLeafValidation(eq(uuid), any())).thenReturn(Optional.of(failed));

        // when
        Optional<CertificateValidationStatus> delivery = poller.resolveFailedLeafForDelivery(uuid);

        // then
        assertThat(delivery).isEqualTo(expected ? Optional.of(CertificateValidationStatus.FAILED) : Optional.empty());
    }

    @ParameterizedTest
    @ValueSource(strings = {"{", "null", "{}", "{\"crl_verification\":{\"status\":\"failed\"}}"})
    void rejectsDelivery_whenValidationChecksAreUnreadableOrIncomplete(String json) {
        // given
        UUID uuid = UUID.randomUUID();
        var failed = new IssuedLeafValidation(CertificateValidationStatus.FAILED, json);
        when(certificateRepository.findIssuedLeafValidation(eq(uuid), any())).thenReturn(Optional.of(failed));

        // when
        Optional<CertificateValidationStatus> delivery = poller.resolveFailedLeafForDelivery(uuid);

        // then
        assertThat(delivery).isEmpty();
    }

    @Test
    void returnsTheDtoStatusWithoutReading_whenAlreadyResolved() {
        // given
        CertificateDetail alreadyValid = detail(CertificateValidationStatus.VALID);

        // when
        CertificateValidationStatus resolved = poller.resolveOrKeep(alreadyValid);

        // then
        assertThat(resolved).isEqualTo(CertificateValidationStatus.VALID);
        verifyNoInteractions(certificateRepository);
    }

    @Test
    void readsTheStatusByUuid_whenGivenOnlyTheUuidOfANotCheckedCertificate() {
        // given
        UUID certificateUuid = UUID.randomUUID();
        when(certificateRepository.findValidationStatusByUuid(certificateUuid))
                .thenReturn(Optional.of(CertificateValidationStatus.VALID));

        // when
        CertificateValidationStatus resolved = poller
                .resolveOrKeep(certificateUuid, CertificateValidationStatus.NOT_CHECKED);

        // then
        assertThat(resolved).isEqualTo(CertificateValidationStatus.VALID);
    }

    @Test
    void returnsValid_whenValidationLandsDuringTheWait() {
        // given
        CertificateDetail notYetChecked = detail(CertificateValidationStatus.NOT_CHECKED);
        when(certificateRepository.findValidationStatusByUuid(any(UUID.class)))
                .thenReturn(Optional.of(CertificateValidationStatus.NOT_CHECKED))
                .thenReturn(Optional.of(CertificateValidationStatus.VALID));

        // when
        CertificateValidationStatus resolved = poller.resolveOrKeep(notYetChecked, 1_000L);

        // then
        assertThat(resolved).isEqualTo(CertificateValidationStatus.VALID);
    }

    @Test
    void returnsNotChecked_whenTheBudgetRunsOut() {
        // given
        CertificateDetail notYetChecked = detail(CertificateValidationStatus.NOT_CHECKED);
        when(certificateRepository.findValidationStatusByUuid(any(UUID.class)))
                .thenReturn(Optional.of(CertificateValidationStatus.NOT_CHECKED));

        // when
        CertificateValidationStatus resolved = poller.resolveOrKeep(notYetChecked, 10L);

        // then
        assertThat(resolved).isEqualTo(CertificateValidationStatus.NOT_CHECKED);
        verify(certificateRepository, atLeast(2)).findValidationStatusByUuid(any(UUID.class));
    }

    @Test
    void returnsNotChecked_whenTheCertificateIsGone() {
        // given
        CertificateDetail notYetChecked = detail(CertificateValidationStatus.NOT_CHECKED);
        when(certificateRepository.findValidationStatusByUuid(any(UUID.class))).thenReturn(Optional.empty());

        // when
        CertificateValidationStatus resolved = poller.resolveOrKeep(notYetChecked);

        // then
        assertThat(resolved).isEqualTo(CertificateValidationStatus.NOT_CHECKED);
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static CertificateDetail detail(CertificateValidationStatus status) {
        CertificateDetail detail = new X509CertificateDetail();
        detail.setUuid(UUID.randomUUID().toString());
        detail.setValidationStatus(status);
        return detail;
    }
}
