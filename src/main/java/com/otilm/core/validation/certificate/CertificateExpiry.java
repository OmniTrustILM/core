package com.otilm.core.validation.certificate;

import com.otilm.api.model.core.settings.CertificateSettingsDto;
import com.otilm.api.model.core.settings.CertificateValidationSettingsDto;
import com.otilm.api.model.core.settings.PlatformSettingsDto;
import com.otilm.api.model.core.settings.SettingsSection;
import com.otilm.core.dao.entity.RaProfile;
import com.otilm.core.settings.SettingsCache;
import java.time.Instant;
import java.util.Date;
import java.util.concurrent.TimeUnit;

/** When certificate validation calls a certificate expiring, for every place that shows it. */
public final class CertificateExpiry {

    private CertificateExpiry() {
    }

    /** The platform's certificate validation settings; {@code null} when none are cached. */
    public static CertificateValidationSettingsDto platformValidationSettings() {
        PlatformSettingsDto platform = SettingsCache.getSettings(SettingsSection.PLATFORM);
        CertificateSettingsDto certificates = platform == null ? null : platform.getCertificates();
        return certificates == null ? null : certificates.getValidation();
    }

    /**
     * The expiring threshold, in days, for a certificate of the RA profile: the profile's own when it has validation
     * settings of its own, otherwise the platform's.
     *
     * @return the threshold; {@code null} when the one that applies is not set, as where validation is off
     */
    public static Integer expiringThresholdDays(RaProfile raProfile,
            CertificateValidationSettingsDto platformValidation) {
        if (raProfile == null || raProfile.getValidationEnabled() == null) {
            return platformValidation == null ? null : platformValidation.getExpiringThreshold();
        }
        return raProfile.getExpiringThreshold();
    }

    /** Whether a certificate expires within the threshold. One that has already expired is expired, never expiring. */
    public static boolean isExpiring(Date notAfter, Instant now, int thresholdDays) {
        Instant expiry = notAfter.toInstant();
        return !now.isAfter(expiry)
                && expiry.toEpochMilli() - now.toEpochMilli() < TimeUnit.DAYS.toMillis(thresholdDays);
    }
}
