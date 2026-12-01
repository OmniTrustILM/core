package com.otilm.core.validation.certificate;

import com.otilm.api.model.core.certificate.CertificateValidationStatus;
import com.otilm.core.certificate.type.Validity;
import com.otilm.core.certificate.type.ValidityPrecision;
import com.otilm.core.dao.entity.CvcCertificateEntity;
import com.otilm.core.dao.entity.RaProfile;
import com.otilm.core.service.writer.CertificateValidationWriter;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import static org.assertj.core.api.Assertions.assertThat;

@ExtendWith(MockitoExtension.class)
class CvcCertificateValidatorTest {

    private static final int DAYS_LEFT = 20;

    @Mock
    private CertificateValidationWriter validationWriter;

    private final Instant today = Instant.now().truncatedTo(ChronoUnit.DAYS);
    private CvcCertificateValidator validator;

    @BeforeEach
    void createTheValidator() {
        validator = new CvcCertificateValidator();
        validator.setValidationWriter(validationWriter);
    }

    @Test
    void isExpiring_whenTheThresholdOfTheRaProfileIsLongerThanTheDaysLeft() throws Exception {
        // given
        CvcCertificateEntity certificate = createCertificateExpiringInDays(DAYS_LEFT,
                createRaProfileWithThreshold(DAYS_LEFT + 10));

        // when
        CertificateValidationStatus status = validator.validateCertificate(List.of(certificate), false);

        // then
        assertThat(status).isEqualTo(CertificateValidationStatus.EXPIRING);
    }

    @Test
    void isValid_whenTheThresholdOfTheRaProfileIsShorterThanTheDaysLeft() throws Exception {
        // given
        CvcCertificateEntity certificate = createCertificateExpiringInDays(DAYS_LEFT,
                createRaProfileWithThreshold(DAYS_LEFT - 10));

        // when
        CertificateValidationStatus status = validator.validateCertificate(List.of(certificate), false);

        // then
        assertThat(status).isEqualTo(CertificateValidationStatus.VALID);
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static RaProfile createRaProfileWithThreshold(int days) {
        RaProfile raProfile = new RaProfile();
        raProfile.setValidationEnabled(true);
        raProfile.setExpiringThreshold(days);
        return raProfile;
    }

    private CvcCertificateEntity createCertificateExpiringInDays(int days, RaProfile raProfile) {
        CvcCertificateEntity certificate = new CvcCertificateEntity();
        certificate.setUuid(UUID.randomUUID());
        certificate.setRaProfile(raProfile);
        certificate
                .applyValidity(new Validity(today.minus(100, ChronoUnit.DAYS), today.plus(days, ChronoUnit.DAYS),
                        ValidityPrecision.DATE));
        return certificate;
    }
}
