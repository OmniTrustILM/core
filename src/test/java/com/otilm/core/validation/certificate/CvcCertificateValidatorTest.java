package com.otilm.core.validation.certificate;

import com.otilm.api.model.core.certificate.CertificateValidationStatus;
import com.otilm.core.certificate.type.Validity;
import com.otilm.core.certificate.type.ValidityPrecision;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.entity.CvcCertificateEntity;
import com.otilm.core.dao.entity.RaProfile;
import com.otilm.core.service.writer.CertificateValidationWriter;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.TimeZone;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.verify;

@ExtendWith(MockitoExtension.class)
class CvcCertificateValidatorTest {

    private static final String INSPECTION_SYSTEM = "0.4.0.127.0.7.3.1.2.1";
    private static final int EXPIRING_THRESHOLD_DAYS = 30;

    @Mock
    private CertificateValidationWriter validationWriter;

    private final Instant today = Instant.now().truncatedTo(ChronoUnit.DAYS);
    private final TimeZone defaultZone = TimeZone.getDefault();
    private CvcCertificateValidator validator;
    private RaProfile raProfile;

    @BeforeEach
    void createTheValidator() {
        validator = new CvcCertificateValidator();
        validator.setValidationWriter(validationWriter);
        raProfile = new RaProfile();
        raProfile.setValidationEnabled(true);
        raProfile.setExpiringThreshold(EXPIRING_THRESHOLD_DAYS);
    }

    @AfterEach
    void restoreTheTimeZone() {
        TimeZone.setDefault(defaultZone);
    }

    @Test
    void isInvalid_whenTheTerminalHasARightItsDvDoesNot() throws Exception {
        // given
        Certificate dv = cvc("dv-domestic", "SEILMDV00001", "SEILMCVCA00001", "03", 10, 700);
        Certificate terminal = cvc("terminal", "SEILMTERM00001", "SEILMDV00001", "07", 10, 300);

        // when
        CertificateValidationStatus status = validator.validateCertificate(List.of(terminal, dv), true);

        // then
        assertThat(status).isEqualTo(CertificateValidationStatus.INVALID);
        verify(validationWriter)
                .applyValidationResult(eq(terminal.getUuid()), eq(CertificateValidationStatus.INVALID), any(), any());
    }

    @Test
    void isInvalid_whenTheTerminalExpiresAfterItsDv() throws Exception {
        // given
        Certificate dv = cvc("dv-domestic", "SEILMDV00001", "SEILMCVCA00001", "07", 10, 300);
        Certificate terminal = cvc("terminal", "SEILMTERM00001", "SEILMDV00001", "03", 10, 400);

        // when
        CertificateValidationStatus status = validator.validateCertificate(List.of(terminal, dv), true);

        // then
        assertThat(status).isEqualTo(CertificateValidationStatus.INVALID);
    }

    @Test
    void isValid_whenTheTerminalStaysWithinItsDv() throws Exception {
        // given
        Certificate dv = cvc("dv-domestic", "SEILMDV00001", "SEILMCVCA00001", "07", 10, 700);
        Certificate terminal = cvc("terminal", "SEILMTERM00001", "SEILMDV00001", "03", 10, 300);

        // when
        CertificateValidationStatus status = validator.validateCertificate(List.of(terminal, dv), true);

        // then
        assertThat(status).isEqualTo(CertificateValidationStatus.VALID);
    }

    @Test
    void isExpired_whenTheTerminalExpiredAndAlsoExceedsItsDv() throws Exception {
        // given
        Certificate dv = cvc("dv-domestic", "SEILMDV00001", "SEILMCVCA00001", "03", 100, 200);
        Certificate terminal = cvc("terminal", "SEILMTERM00001", "SEILMDV00001", "07", 100, -1);

        // when
        CertificateValidationStatus status = validator.validateCertificate(List.of(terminal, dv), true);

        // then
        assertThat(status).isEqualTo(CertificateValidationStatus.EXPIRED);
    }

    @Test
    void isValid_whenALinkCertificateHasExpired() throws Exception {
        // given
        Certificate link = cvc("cvca", "SEILMRCVCA00002", "SEILMRCVCA00001", "03", 400, -1);

        // when
        CertificateValidationStatus status = validator.validateCertificate(List.of(link), false);

        // then
        assertThat(status).isEqualTo(CertificateValidationStatus.VALID);
    }

    @Test
    void isExpired_whenARootCvcaHasExpired() throws Exception {
        // given
        Certificate root = cvc("cvca", "SEILMCVCA00001", "SEILMCVCA00001", "03", 400, -1);

        // when
        CertificateValidationStatus status = validator.validateCertificate(List.of(root), true);

        // then
        assertThat(status).isEqualTo(CertificateValidationStatus.EXPIRED);
    }

    @ParameterizedTest
    @ValueSource(strings = {"Pacific/Kiritimati", "America/Los_Angeles", "Pacific/Pago_Pago", "UTC"})
    void isValidOnTheExpirationDateAndExpiredTheDayAfter_inAnyTimeZone(String zone) throws Exception {
        // given
        TimeZone.setDefault(TimeZone.getTimeZone(zone));
        Certificate expiresToday = cvc("terminal", "SEILMTERM00001", "SEILMDV00001", "03", 100, 0);
        Certificate expiredYesterday = cvc("terminal", "SEILMTERM00002", "SEILMDV00001", "03", 100, -1);
        raProfile.setExpiringThreshold(0);

        // when
        CertificateValidationStatus onTheDay = validator.validateCertificate(List.of(expiresToday), false);
        CertificateValidationStatus theDayAfter = validator.validateCertificate(List.of(expiredYesterday), false);

        // then
        assertThat(onTheDay).isEqualTo(CertificateValidationStatus.VALID);
        assertThat(theDayAfter).isEqualTo(CertificateValidationStatus.EXPIRED);
    }

    /** A CVC that became effective the given days before today and whose expiration date is the given days from it. */
    private Certificate cvc(String role, String holder, String authority, String rights, int effectiveDaysAgo,
            int expirationDaysFromToday) {
        CvcCertificateEntity certificate = new CvcCertificateEntity();
        certificate.setUuid(UUID.randomUUID());
        certificate.setRaProfile(raProfile);
        certificate.setHolderReference(holder);
        certificate.setAuthorityReference(authority);
        certificate.setRole(role);
        certificate.setTerminalType(INSPECTION_SYSTEM);
        certificate.setAccessRights(rights);
        certificate
                .applyValidity(new Validity(today.minus(effectiveDaysAgo, ChronoUnit.DAYS),
                        today.plus(expirationDaysFromToday, ChronoUnit.DAYS), ValidityPrecision.DATE));
        return certificate;
    }
}
