package com.otilm.core.validation.certificate;

import com.otilm.api.model.core.certificate.CertificateValidationCheck;
import com.otilm.api.model.core.certificate.CertificateValidationCheckDto;
import com.otilm.api.model.core.certificate.CertificateValidationStatus;
import java.time.Duration;
import java.time.Instant;

/** The validity check of a CVC, whose validity is in days and lasts through the whole expiration date. */
final class CvcValidityCheck {

    private CvcValidityCheck() {
    }

    /**
     * @param notBefore the start of the effective day
     * @param end the moment the validity ends, which is the start of the day after the expiration date
     * @param thresholdDays how many days before the end a certificate counts as expiring
     */
    static CertificateValidationCheckDto check(Instant notBefore, Instant end, Instant now, int thresholdDays) {
        if (now.isBefore(notBefore)) {
            return result(CertificateValidationStatus.INACTIVE, "Certificate is inactive (not valid yet).");
        }
        if (!now.isBefore(end)) {
            return result(CertificateValidationStatus.EXPIRED, "Certificate is expired.");
        }
        Duration remaining = Duration.between(now, end);
        if (remaining.compareTo(Duration.ofDays(thresholdDays)) < 0) {
            return result(CertificateValidationStatus.EXPIRING,
                    "Certificate will expire in %d days %d hours %d minutes %d seconds"
                            .formatted(remaining.toDays(), remaining.toHoursPart(), remaining.toMinutesPart(),
                                    remaining.toSecondsPart()));
        }
        return result(CertificateValidationStatus.VALID, "Certificate is valid.");
    }

    private static CertificateValidationCheckDto result(CertificateValidationStatus status, String message) {
        return new CertificateValidationCheckDto(CertificateValidationCheck.CERTIFICATE_VALIDITY, status, message);
    }
}
