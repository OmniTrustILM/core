package com.otilm.core.service.trust;

import com.otilm.api.model.client.trustedcertificate.TrustedCertificatePlatformState;
import com.otilm.core.model.trust.TrustRow;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import static org.assertj.core.api.Assertions.assertThat;

class ReconciliationPlanTest {

    private static final String FINGERPRINT = "aa11";
    private static final String OTHER_FINGERPRINT = "bb22";

    @Test
    void importsTheRecord_whenCoreHasNoRowForIt() {
        // given
        PlatformRecord unknownToCore = createPlatformRecord("p1", FINGERPRINT, TrustedCertificatePlatformState.APPLIED);

        // when
        ReconciliationPlan plan = ReconciliationPlan.compute(List.of(), List.of(unknownToCore));

        // then
        assertThat(plan.toImport()).containsExactly(unknownToCore);
        assertThat(plan.toMarkMissing()).isEmpty();
        assertThat(plan.toObserve()).isEmpty();
    }

    @ParameterizedTest
    @EnumSource(value = TrustedCertificatePlatformState.class, names = {"REMOVING", "REMOVAL_FAILED"})
    void importsNothing_whenThePlatformIsRemovingACertificateCoreHasNoRowFor(TrustedCertificatePlatformState state) {
        // given
        PlatformRecord beingRemoved = createPlatformRecord("p1", FINGERPRINT, state);

        // when
        ReconciliationPlan plan = ReconciliationPlan.compute(List.of(), List.of(beingRemoved));

        // then
        assertThat(plan.toImport()).isEmpty();
    }

    @Test
    void importsNothing_whenThePlatformContentIsNotACertificate() {
        // given
        PlatformRecord unparseable = createPlatformRecord("p1", null, TrustedCertificatePlatformState.APPLIED);

        // when
        ReconciliationPlan plan = ReconciliationPlan.compute(List.of(), List.of(unparseable));

        // then
        assertThat(plan.toImport()).isEmpty();
        assertThat(plan.unreadable()).containsExactly(unparseable);
    }

    @Test
    void importsOnce_whenThePlatformListsOneCertificateTwice() {
        // given
        PlatformRecord first = createPlatformRecord("p1", FINGERPRINT, TrustedCertificatePlatformState.APPLIED);
        PlatformRecord second = createPlatformRecord("p2", FINGERPRINT, TrustedCertificatePlatformState.APPLIED);

        // when
        ReconciliationPlan plan = ReconciliationPlan.compute(List.of(), List.of(first, second));

        // then
        assertThat(plan.toImport()).containsExactly(first);
    }

    @Test
    void marksTheRowMissing_whenThePlatformNoLongerListsIt() {
        // given
        TrustRow platformRow = createPlatformRow("p1", FINGERPRINT, true);

        // when
        ReconciliationPlan plan = ReconciliationPlan.compute(List.of(platformRow), List.of());

        // then
        assertThat(plan.toMarkMissing()).containsExactly(platformRow.uuid());
        assertThat(plan.toImport()).isEmpty();
    }

    @ParameterizedTest
    @EnumSource(value = TrustedCertificatePlatformState.class, names = {"REMOVING", "REMOVAL_FAILED"})
    void marksTheRowMissing_whenThePlatformIsRemovingACertificateCoreStillTrusts(
            TrustedCertificatePlatformState state) {
        // given
        TrustRow platformRow = createPlatformRow("p1", FINGERPRINT, false);

        // when
        ReconciliationPlan plan = ReconciliationPlan
                .compute(List.of(platformRow), List.of(createPlatformRecord("p1", FINGERPRINT, state)));

        // then
        assertThat(plan.toMarkMissing()).containsExactly(platformRow.uuid());
        assertThat(plan.toObserve()).isEmpty();
    }

    @Test
    void observesTheReportedState_whenThePlatformListsThePlatformRow() {
        // given
        TrustRow platformRow = createPlatformRow("p1", FINGERPRINT, false);
        PlatformRecord applied = createPlatformRecord("p1", FINGERPRINT, TrustedCertificatePlatformState.APPLIED);

        // when
        ReconciliationPlan plan = ReconciliationPlan.compute(List.of(platformRow), List.of(applied));

        // then
        assertThat(plan.toObserve()).containsExactlyEntriesOf(Map.of(platformRow.uuid(), applied));
        assertThat(plan.toImport()).isEmpty();
    }

    @Test
    void treatsTheRowAsMissingAndForgetsItsUuid_whenThePlatformReplacedTheCertificateUnderThatUuid() {
        // given — an operator replaced the certificate's content on the platform, keeping its uuid
        TrustRow platformRow = createPlatformRow("p1", FINGERPRINT, false);
        PlatformRecord replacement = createPlatformRecord("p1", OTHER_FINGERPRINT,
                TrustedCertificatePlatformState.APPLIED);

        // when
        ReconciliationPlan plan = ReconciliationPlan.compute(List.of(platformRow), List.of(replacement));

        // then
        assertThat(plan.toMarkMissing()).containsExactly(platformRow.uuid());
        assertThat(plan.toObserve()).doesNotContainKey(platformRow.uuid());
        assertThat(plan.toCorrectPlatformUuid())
                .containsExactly(new ReconciliationPlan.PlatformUuidCorrection(platformRow.uuid(), "p1", null));
        assertThat(plan.toImport()).containsExactly(replacement);
    }

    @Test
    void matchesByPlatformUuid_whenThePlatformContentIsUnreadable() {
        // given
        TrustRow platformRow = createPlatformRow("p1", FINGERPRINT, false);
        PlatformRecord unreadable = createPlatformRecord("p1", null, TrustedCertificatePlatformState.APPLIED);

        // when
        ReconciliationPlan plan = ReconciliationPlan.compute(List.of(platformRow), List.of(unreadable));

        // then
        assertThat(plan.toObserve()).containsKey(platformRow.uuid());
        assertThat(plan.toImport()).isEmpty();
    }

    @Test
    void deletesTheRow_whenARemovalWithoutPurposeIsGoneFromThePlatform() {
        // given
        TrustRow removal = createPendingRemoval("p1", FINGERPRINT, false);

        // when
        ReconciliationPlan plan = ReconciliationPlan.compute(List.of(removal), List.of());

        // then
        assertThat(plan.toDelete()).containsExactly(removal.uuid());
        assertThat(plan.toClearRemoval()).isEmpty();
    }

    @Test
    void clearsTheRemoval_whenARemovalThatKeptValidationIsGoneFromThePlatform() {
        // given
        TrustRow removal = createPendingRemoval("p1", FINGERPRINT, true);

        // when
        ReconciliationPlan plan = ReconciliationPlan.compute(List.of(removal), List.of());

        // then
        assertThat(plan.toClearRemoval()).containsExactly(removal.uuid());
        assertThat(plan.toDelete()).isEmpty();
    }

    @ParameterizedTest
    @EnumSource(value = TrustedCertificatePlatformState.class, names = {"REMOVING", "UNKNOWN"})
    void marksTheRowRemoving_whenThePlatformIsStillRemovingIt(TrustedCertificatePlatformState state) {
        // given
        TrustRow removal = createPendingRemoval("p1", FINGERPRINT, false);

        // when
        ReconciliationPlan plan = ReconciliationPlan
                .compute(List.of(removal), List.of(createPlatformRecord("p1", FINGERPRINT, state)));

        // then
        assertThat(plan.toMarkRemoving()).containsExactly(removal.uuid());
        assertThat(plan.toMarkRemovalFailed()).isEmpty();
    }

    @ParameterizedTest
    @EnumSource(value = TrustedCertificatePlatformState.class,
            names = {"REMOVAL_FAILED", "APPLIED", "PENDING", "APPLYING", "FAILED"})
    void marksTheRemovalFailed_whenThePlatformFailedOrNeverStartedIt(TrustedCertificatePlatformState state) {
        // given
        TrustRow removal = createPendingRemoval("p1", FINGERPRINT, false);

        // when
        ReconciliationPlan plan = ReconciliationPlan
                .compute(List.of(removal), List.of(createPlatformRecord("p1", FINGERPRINT, state)));

        // then
        assertThat(plan.toMarkRemovalFailed()).containsExactly(removal.uuid());
        assertThat(plan.toMarkRemoving()).isEmpty();
    }

    @Test
    void ignoresARowWithoutPlatformIntent_whenComparing() {
        // given — a validation-only row: its certificate on the platform is an import that adds the platform purpose
        TrustRow validationOnly = new TrustRow(UUID.randomUUID(), FINGERPRINT, true, false, false, null);
        PlatformRecord onThePlatform = createPlatformRecord("p1", FINGERPRINT, TrustedCertificatePlatformState.APPLIED);

        // when
        ReconciliationPlan plan = ReconciliationPlan.compute(List.of(validationOnly), List.of(onThePlatform));

        // then
        assertThat(plan.toImport()).containsExactly(onThePlatform);
        assertThat(plan.toMarkMissing()).isEmpty();
    }

    @Test
    void correctsThePlatformUuid_whenThePlatformListsTheCertificateUnderAnotherUuid() {
        // given
        TrustRow platformRow = createPlatformRow("p1", FINGERPRINT, false);
        PlatformRecord readded = createPlatformRecord("p2", FINGERPRINT, TrustedCertificatePlatformState.APPLIED);

        // when
        ReconciliationPlan plan = ReconciliationPlan.compute(List.of(platformRow), List.of(readded));

        // then
        assertThat(plan.toCorrectPlatformUuid())
                .containsExactly(new ReconciliationPlan.PlatformUuidCorrection(platformRow.uuid(), "p1", "p2"));
        assertThat(plan.toObserve()).containsKey(platformRow.uuid());
    }

    @Test
    void recordsThePlatformUuid_whenTheRowNeverLearnedIt() {
        // given
        TrustRow removal = createPendingRemoval(null, FINGERPRINT, false);
        PlatformRecord onThePlatform = createPlatformRecord("p1", FINGERPRINT, TrustedCertificatePlatformState.APPLIED);

        // when
        ReconciliationPlan plan = ReconciliationPlan.compute(List.of(removal), List.of(onThePlatform));

        // then
        assertThat(plan.toCorrectPlatformUuid())
                .containsExactly(new ReconciliationPlan.PlatformUuidCorrection(removal.uuid(), null, "p1"));
    }

    @Test
    void keepsThePlatformUuid_whenThePlatformListsTheCertificateTwice() {
        // given — the record under another uuid comes first
        TrustRow platformRow = createPlatformRow("p1", FINGERPRINT, false);
        PlatformRecord duplicate = createPlatformRecord("p2", FINGERPRINT, TrustedCertificatePlatformState.APPLIED);
        PlatformRecord own = createPlatformRecord("p1", FINGERPRINT, TrustedCertificatePlatformState.APPLIED);

        // when
        ReconciliationPlan plan = ReconciliationPlan.compute(List.of(platformRow), List.of(duplicate, own));

        // then
        assertThat(plan.toCorrectPlatformUuid()).isEmpty();
        assertThat(plan.toObserve()).containsEntry(platformRow.uuid(), own);
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static PlatformRecord createPlatformRecord(String platformUuid, String fingerprint,
            TrustedCertificatePlatformState state) {
        return new PlatformRecord(platformUuid, fingerprint, new byte[]{1}, state, null);
    }

    private static TrustRow createPlatformRow(String platformUuid, String fingerprint, boolean validation) {
        return new TrustRow(UUID.randomUUID(), fingerprint, validation, true, false, platformUuid);
    }

    private static TrustRow createPendingRemoval(String platformUuid, String fingerprint, boolean validation) {
        return new TrustRow(UUID.randomUUID(), fingerprint, validation, false, true, platformUuid);
    }
}
