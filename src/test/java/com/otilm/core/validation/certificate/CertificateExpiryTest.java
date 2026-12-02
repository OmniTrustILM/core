package com.otilm.core.validation.certificate;

import com.otilm.api.model.core.settings.CertificateValidationSettingsDto;
import com.otilm.core.dao.entity.RaProfile;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class CertificateExpiryTest {

    private static final Instant NOW = Instant.parse("2026-11-30T12:00:00Z");

    // ── ExpiringThresholdDays ─────────────────────────────────────────────────
    @Nested
    class ExpiringThresholdDays {

        @Test
        void takesTheRaProfileThreshold_whenTheProfileHasValidationSettingsOfItsOwn() {
            // given
            RaProfile withOwnSettings = anRaProfile(true, 120);

            // when
            Integer threshold = CertificateExpiry.expiringThresholdDays(withOwnSettings, platformValidation(30));

            // then
            assertThat(threshold).isEqualTo(120);
        }

        @Test
        void takesThePlatformThreshold_whenTheProfileHasNoValidationSettings() {
            // given
            RaProfile withoutOwnSettings = anRaProfile(null, null);

            // when
            Integer threshold = CertificateExpiry.expiringThresholdDays(withoutOwnSettings, platformValidation(30));

            // then
            assertThat(threshold).isEqualTo(30);
        }

        @Test
        void takesThePlatformThreshold_whenTheCertificateHasNoRaProfile() {
            // given — no RA profile

            // when
            Integer threshold = CertificateExpiry.expiringThresholdDays(null, platformValidation(45));

            // then
            assertThat(threshold).isEqualTo(45);
        }

        @Test
        void takesNoThreshold_whenTheProfileTurnedItsValidationOff() {
            // given — turning validation off clears the profile's threshold, and its certificates are not validated
            RaProfile validationOff = anRaProfile(false, null);

            // when
            Integer threshold = CertificateExpiry.expiringThresholdDays(validationOff, platformValidation(30));

            // then
            assertThat(threshold).isNull();
        }
    }

    // ── IsExpiring ────────────────────────────────────────────────────────────
    @Nested
    class IsExpiring {

        @Test
        void isExpiring_whenTheCertificateExpiresWithinTheThreshold() {
            // given
            Date inTenDays = Date.from(NOW.plus(Duration.ofDays(10)));

            // when
            boolean expiring = CertificateExpiry.isExpiring(inTenDays, NOW, 30);

            // then
            assertThat(expiring).isTrue();
        }

        @Test
        void isNotExpiring_whenTheCertificateExpiresAfterTheThreshold() {
            // given
            Date inNinetyDays = Date.from(NOW.plus(Duration.ofDays(90)));

            // when
            boolean expiring = CertificateExpiry.isExpiring(inNinetyDays, NOW, 30);

            // then
            assertThat(expiring).isFalse();
        }

        @Test
        void isNotExpiring_whenTheCertificateHasAlreadyExpired() {
            // given
            Date yesterday = Date.from(NOW.minus(Duration.ofDays(1)));

            // when
            boolean expiring = CertificateExpiry.isExpiring(yesterday, NOW, 30);

            // then
            assertThat(expiring).isFalse();
        }
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static RaProfile anRaProfile(Boolean validationEnabled, Integer expiringThreshold) {
        RaProfile raProfile = new RaProfile();
        raProfile.setValidationEnabled(validationEnabled);
        raProfile.setExpiringThreshold(expiringThreshold);
        return raProfile;
    }

    private static CertificateValidationSettingsDto platformValidation(int expiringThreshold) {
        CertificateValidationSettingsDto validation = new CertificateValidationSettingsDto();
        validation.setEnabled(true);
        validation.setExpiringThreshold(expiringThreshold);
        return validation;
    }
}
