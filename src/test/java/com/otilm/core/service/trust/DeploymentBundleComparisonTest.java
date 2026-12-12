package com.otilm.core.service.trust;

import com.otilm.api.model.client.trustedcertificate.TrustedCertificatePlatformState;
import com.otilm.core.model.trust.BundleSyncRow;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class DeploymentBundleComparisonTest {

    @Test
    void importsABundleCertificate_whenNoRowTrustsIt() {
        // given
        var newToTrust = "aa01";

        // when
        DeploymentBundleComparison comparison = DeploymentBundleComparison.compute(List.of(newToTrust), List.of());

        // then
        assertThat(comparison.toImport()).containsExactly(newToTrust);
        assertThat(comparison.toAddPlatform()).isEmpty();
        assertThat(comparison.toDropPlatform()).isEmpty();
    }

    @Test
    void importsOnce_whenTheBundleCarriesACertificateTwice() {
        // given
        var carriedTwice = "aa01";

        // when
        DeploymentBundleComparison comparison = DeploymentBundleComparison
                .compute(List.of(carriedTwice, "bb02", carriedTwice), List.of());

        // then
        assertThat(comparison.toImport()).containsExactly(carriedTwice, "bb02");
    }

    @Test
    void addsThePlatformPurpose_whenABundleCertificateIsTrustedForValidationOnly() {
        // given
        BundleSyncRow validationOnly = createSyncRow("aa01", false);

        // when
        DeploymentBundleComparison comparison = DeploymentBundleComparison
                .compute(List.of("aa01"), List.of(validationOnly));

        // then
        assertThat(comparison.toAddPlatform()).containsExactly(validationOnly.uuid());
        assertThat(comparison.toImport()).isEmpty();
    }

    @Test
    void changesNothing_whenTheRowsMatchTheBundle() {
        // given
        BundleSyncRow inBundle = createSyncRow("aa01", true);
        BundleSyncRow outsideWithoutPlatform = createSyncRow("bb02", false);

        // when
        DeploymentBundleComparison comparison = DeploymentBundleComparison
                .compute(List.of("aa01"), List.of(inBundle, outsideWithoutPlatform));

        // then
        assertThat(comparison.toImport()).isEmpty();
        assertThat(comparison.toAddPlatform()).isEmpty();
        assertThat(comparison.toDropPlatform()).isEmpty();
    }

    @Test
    void dropsThePlatformPurpose_whenTheCertificateLeftTheBundle() {
        // given
        BundleSyncRow leftTheBundle = createSyncRow("aa01", true);

        // when
        DeploymentBundleComparison comparison = DeploymentBundleComparison
                .compute(List.of("bb02"), List.of(leftTheBundle));

        // then
        assertThat(comparison.toDropPlatform()).containsExactly(leftTheBundle.uuid());
        assertThat(comparison.toImport()).containsExactly("bb02");
    }

    @Test
    void dropsEveryPlatformPurpose_whenTheBundleIsEmpty() {
        // given
        BundleSyncRow first = createSyncRow("aa01", true);
        BundleSyncRow second = createSyncRow("bb02", true);

        // when
        DeploymentBundleComparison comparison = DeploymentBundleComparison.compute(List.of(), List.of(first, second));

        // then
        assertThat(comparison.toDropPlatform()).containsExactly(first.uuid(), second.uuid());
    }

    @Test
    void clearsAManagedRow_whenItsCertificateIsStillInTheBundle() {
        // given
        var leftByManagedTrust = new BundleSyncRow(UUID.randomUUID(), "aa01", true, false, "p1",
                TrustedCertificatePlatformState.APPLIED);

        // when
        DeploymentBundleComparison comparison = DeploymentBundleComparison
                .compute(List.of("aa01"), List.of(leftByManagedTrust));

        // then
        assertThat(comparison.toAddPlatform()).containsExactly(leftByManagedTrust.uuid());
    }

    @Test
    void dropsAPendingRemoval_whenItsCertificateIsOutsideTheBundle() {
        // given
        var removalLeftPending = new BundleSyncRow(UUID.randomUUID(), "aa01", false, true, "p1",
                TrustedCertificatePlatformState.REMOVING);

        // when
        DeploymentBundleComparison comparison = DeploymentBundleComparison
                .compute(List.of(), List.of(removalLeftPending));

        // then
        assertThat(comparison.toDropPlatform()).containsExactly(removalLeftPending.uuid());
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static BundleSyncRow createSyncRow(String fingerprint, boolean platform) {
        return new BundleSyncRow(UUID.randomUUID(), fingerprint, platform, false, null, null);
    }
}
