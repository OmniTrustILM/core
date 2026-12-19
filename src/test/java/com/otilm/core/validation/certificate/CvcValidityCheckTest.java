package com.otilm.core.validation.certificate;

import com.otilm.api.model.core.certificate.CertificateValidationCheck;
import com.otilm.api.model.core.certificate.CertificateValidationCheckDto;
import com.otilm.api.model.core.certificate.CertificateValidationStatus;
import java.time.Instant;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class CvcValidityCheckTest {

    private static final Instant EFFECTIVE_DAY = Instant.parse("2026-10-30T00:00:00Z");
    // the stored end is the start of the day after the expiration date, which is 2027-01-28
    private static final Instant END = Instant.parse("2027-01-29T00:00:00Z");
    private static final int THRESHOLD_DAYS = 30;

    @Test
    void isValid_whenTheDateIsInsideTheValidityAndNotNearTheEnd() {
        // given
        Instant now = Instant.parse("2026-12-01T10:00:00Z");

        // when
        CertificateValidationCheckDto check = CvcValidityCheck.check(EFFECTIVE_DAY, END, now, THRESHOLD_DAYS);

        // then
        assertThat(check.getValidationCheck()).isEqualTo(CertificateValidationCheck.CERTIFICATE_VALIDITY);
        assertThat(check.getStatus()).isEqualTo(CertificateValidationStatus.VALID);
    }

    @Test
    void isInactive_whenTheEffectiveDayHasNotStarted() {
        // given
        Instant now = Instant.parse("2026-10-29T23:59:59Z");

        // when
        CertificateValidationCheckDto check = CvcValidityCheck.check(EFFECTIVE_DAY, END, now, THRESHOLD_DAYS);

        // then
        assertThat(check.getStatus()).isEqualTo(CertificateValidationStatus.INACTIVE);
    }

    @Test
    void isExpiring_whenTheExpirationDateIsWithinTheThreshold() {
        // given
        Instant now = Instant.parse("2027-01-10T08:00:00Z");

        // when
        CertificateValidationCheckDto check = CvcValidityCheck.check(EFFECTIVE_DAY, END, now, THRESHOLD_DAYS);

        // then
        assertThat(check.getStatus()).isEqualTo(CertificateValidationStatus.EXPIRING);
        assertThat(check.getMessage()).contains("will expire");
    }

    @Test
    void staysValidUntilTheLastSecondOfTheExpirationDate_whenTheDateIsTheLastDay() {
        // given
        Instant lastSecondOfTheLastDay = Instant.parse("2027-01-28T23:59:59Z");

        // when
        CertificateValidationCheckDto check = CvcValidityCheck
                .check(EFFECTIVE_DAY, END, lastSecondOfTheLastDay, THRESHOLD_DAYS);

        // then
        assertThat(check.getStatus()).isEqualTo(CertificateValidationStatus.EXPIRING);
    }

    @Test
    void isExpired_whenTheNextDayStarts() {
        // given
        Instant now = Instant.parse("2027-01-29T00:00:00Z");

        // when
        CertificateValidationCheckDto check = CvcValidityCheck.check(EFFECTIVE_DAY, END, now, THRESHOLD_DAYS);

        // then
        assertThat(check.getStatus()).isEqualTo(CertificateValidationStatus.EXPIRED);
    }

    @Test
    void isValidAfterTheEnd_whenTheCertificateIsALinkCertificate() {
        // given
        Instant afterTheEnd = Instant.parse("2027-03-01T00:00:00Z");

        // when
        CertificateValidationCheckDto check = CvcValidityCheck.checkLinkCertificate(EFFECTIVE_DAY, afterTheEnd);

        // then
        assertThat(check.getStatus()).isEqualTo(CertificateValidationStatus.VALID);
    }

    @Test
    void isValidNearTheEnd_whenTheCertificateIsALinkCertificate() {
        // given
        Instant lastDay = Instant.parse("2027-01-28T12:00:00Z");

        // when
        CertificateValidationCheckDto check = CvcValidityCheck.checkLinkCertificate(EFFECTIVE_DAY, lastDay);

        // then
        assertThat(check.getStatus()).isEqualTo(CertificateValidationStatus.VALID);
    }

    @Test
    void isInactive_whenALinkCertificateIsNotEffectiveYet() {
        // given
        Instant beforeTheEffectiveDay = Instant.parse("2026-10-29T23:59:59Z");

        // when
        CertificateValidationCheckDto check = CvcValidityCheck
                .checkLinkCertificate(EFFECTIVE_DAY, beforeTheEffectiveDay);

        // then
        assertThat(check.getStatus()).isEqualTo(CertificateValidationStatus.INACTIVE);
    }
}
