package com.otilm.core.service.trust;

import com.otilm.api.model.core.certificate.CertificateSubjectType;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.entity.X509CertificateEntity;
import com.otilm.core.util.builders.CertificateBuilder;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.Date;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import static com.otilm.core.util.builders.CertificateBuilder.aCertificate;
import static org.assertj.core.api.Assertions.assertThat;

@ExtendWith(MockitoExtension.class)
class TrustCandidateValidatorTest {

    private static final OffsetDateTime NOW = OffsetDateTime.of(2026, 11, 28, 12, 0, 0, 0, ZoneOffset.UTC);

    @Mock
    private Certificate certificateOfAnotherType;

    @Test
    void refusesTheCertificate_whenItIsNotX509() {
        // given — a certificate that is not an X.509 entity

        // when
        Optional<String> refusal = TrustCandidateValidator.check(certificateOfAnotherType, false, NOW);

        // then
        assertThat(refusal).contains("Certificate is not an X.509 certificate");
    }

    @Test
    void refusesTheCertificate_whenItIsArchived() {
        // given
        X509CertificateEntity archivedRootCa = aRootCaValidFor(Validity.TWO_YEARS).withArchived(true).build();

        // when
        Optional<String> refusal = TrustCandidateValidator.check(archivedRootCa, false, NOW);

        // then
        assertThat(refusal).contains("Certificate is archived");
    }

    @Test
    void refusesTheCertificate_whenItIsAnEndEntity() {
        // given
        X509CertificateEntity endEntity = aRootCaValidFor(Validity.TWO_YEARS)
                .withSubjectType(CertificateSubjectType.END_ENTITY)
                .build();

        // when
        Optional<String> refusal = TrustCandidateValidator.check(endEntity, false, NOW);

        // then
        assertThat(refusal).contains("Certificate is not a CA or self-signed certificate");
    }

    @Test
    void refusesTheCertificate_whenItHasExpired() {
        // given
        X509CertificateEntity expiredRootCa = aRootCaValidFor(Validity.EXPIRED_A_DAY_AGO).build();

        // when
        Optional<String> refusal = TrustCandidateValidator.check(expiredRootCa, false, NOW);

        // then
        assertThat(refusal).contains("Certificate has expired");
    }

    @Test
    void refusesTheCertificate_whenItExpiresWithinAnHour() {
        // given
        X509CertificateEntity rootCaExpiringSoon = aRootCaValidFor(Validity.THIRTY_MINUTES).build();

        // when
        Optional<String> refusal = TrustCandidateValidator.check(rootCaExpiringSoon, false, NOW);

        // then
        assertThat(refusal).contains("Certificate must be valid for at least one more hour");
    }

    @Test
    void refusesTheCertificate_whenItIsAlreadyTrusted() {
        // given
        X509CertificateEntity rootCa = aRootCaValidFor(Validity.TWO_YEARS).build();

        // when
        Optional<String> refusal = TrustCandidateValidator.check(rootCa, true, NOW);

        // then
        assertThat(refusal).contains("Certificate is already trusted");
    }

    @Test
    void acceptsTheCertificate_whenItIsARootCaValidForTwoYears() {
        // given
        X509CertificateEntity rootCa = aRootCaValidFor(Validity.TWO_YEARS).build();

        // when
        Optional<String> refusal = TrustCandidateValidator.check(rootCa, false, NOW);

        // then
        assertThat(refusal).isEmpty();
    }

    @Test
    void acceptsTheCertificate_whenItIsASelfSignedEndEntity() {
        // given
        X509CertificateEntity selfSigned = aRootCaValidFor(Validity.TWO_YEARS)
                .withSubjectType(CertificateSubjectType.SELF_SIGNED_END_ENTITY)
                .build();

        // when
        Optional<String> refusal = TrustCandidateValidator.check(selfSigned, false, NOW);

        // then
        assertThat(refusal).isEmpty();
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private enum Validity {
        EXPIRED_A_DAY_AGO(-24 * 60),
        THIRTY_MINUTES(30),
        TWO_YEARS(2 * 365 * 24 * 60);

        private final long minutesFromNow;

        Validity(long minutesFromNow) {
            this.minutesFromNow = minutesFromNow;
        }
    }

    private static CertificateBuilder aRootCaValidFor(Validity validity) {
        return aCertificate()
                .withSubjectType(CertificateSubjectType.ROOT_CA)
                .withNotBefore(Date.from(NOW.minusYears(1).toInstant()))
                .withNotAfter(Date.from(NOW.plusMinutes(validity.minutesFromNow).toInstant()));
    }
}
