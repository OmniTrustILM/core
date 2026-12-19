package com.otilm.core.service.trust;

import com.otilm.api.model.client.trustedcertificate.TrustedCertificatePlatformState;
import com.otilm.core.model.trust.TrustRow;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.function.Predicate;

/**
 * What a comparison of Core's trust rows with the platform's records changes. Only observed state changes, except that
 * a certificate the platform trusts and Core does not is imported.
 *
 * @param toImport platform records Core has no platform row for; imported as platform trust
 * @param unreadable platform records Core cannot import because their content is not a certificate it can read
 * @param toCorrectPlatformUuid rows matched by fingerprint to a record the platform keeps under another uuid, or under
 * one the row never learned, and rows whose uuid the platform now lists another certificate under, which lose it
 * @param toMarkMissing rows with the platform purpose the platform no longer carries or is removing
 * @param toObserve rows with the platform purpose and the record whose state they take
 * @param toMarkRemoving pending removals the platform is still removing
 * @param toMarkRemovalFailed pending removals the platform failed to remove or still trusts as if never asked
 * @param toDelete pending removals the platform finished, on rows left without a purpose
 * @param toClearRemoval pending removals the platform finished, on rows that keep validation
 */
public record ReconciliationPlan(List<PlatformRecord> toImport, List<PlatformRecord> unreadable,
        List<PlatformUuidCorrection> toCorrectPlatformUuid, List<UUID> toMarkMissing,
        Map<UUID, PlatformRecord> toObserve, List<UUID> toMarkRemoving, List<UUID> toMarkRemovalFailed,
        List<UUID> toDelete, List<UUID> toClearRemoval) {

    private static final Set<TrustedCertificatePlatformState> BEING_REMOVED = Set
            .of(TrustedCertificatePlatformState.REMOVING, TrustedCertificatePlatformState.REMOVAL_FAILED);

    /**
     * The platform's uuid of a row's certificate, read with the platform's records.
     *
     * @param trustUuid the trust row
     * @param seen the platform uuid the row held when the rows were read; {@code null} when it held none
     * @param platformUuid the uuid the platform lists the certificate under; {@code null} when it lists another
     * certificate under the one the row held
     */
    public record PlatformUuidCorrection(UUID trustUuid, String seen, String platformUuid) {
    }

    /**
     * Compares the rows with the platform purpose or a pending removal with the platform's records, matched by
     * fingerprint, then, for content the platform lists unreadably, by platform uuid. A row without either is not
     * compared: a record of its certificate is an import, which adds the platform purpose to it.
     */
    public static ReconciliationPlan compute(List<TrustRow> coreRows, List<PlatformRecord> platformRecords) {
        List<PlatformRecord> unmatched = new ArrayList<>(platformRecords);
        List<PlatformUuidCorrection> toCorrectPlatformUuid = new ArrayList<>();
        List<UUID> toMarkMissing = new ArrayList<>();
        Map<UUID, PlatformRecord> toObserve = new LinkedHashMap<>();
        List<UUID> toMarkRemoving = new ArrayList<>();
        List<UUID> toMarkRemovalFailed = new ArrayList<>();
        List<UUID> toDelete = new ArrayList<>();
        List<UUID> toClearRemoval = new ArrayList<>();

        for (TrustRow row : coreRows) {
            if (!row.platform() && !row.platformRemovalPending()) {
                continue;
            }
            Optional<PlatformRecord> platformRecord = takeMatch(unmatched, row);
            platformRecord
                    .filter(matched -> !Objects.equals(matched.uuid(), row.platformUuid()))
                    .ifPresent(matched -> toCorrectPlatformUuid
                            .add(new PlatformUuidCorrection(row.uuid(), row.platformUuid(), matched.uuid())));
            if (platformRecord.isEmpty() && listsAnotherCertificateUnder(row, platformRecords)) {
                toCorrectPlatformUuid.add(new PlatformUuidCorrection(row.uuid(), row.platformUuid(), null));
            }
            if (row.platformRemovalPending()) {
                List<UUID> toSettle = row.validation() ? toClearRemoval : toDelete;
                compareRemoval(row, platformRecord.orElse(null), toMarkRemoving, toMarkRemovalFailed, toSettle);
            } else if (platformRecord.isEmpty() || BEING_REMOVED.contains(platformRecord.get().state())) {
                toMarkMissing.add(row.uuid());
            } else {
                toObserve.put(row.uuid(), platformRecord.get());
            }
        }
        List<PlatformRecord> trusted = unmatched
                .stream()
                .filter(platformRecord -> !BEING_REMOVED.contains(platformRecord.state()))
                .toList();
        List<PlatformRecord> unreadable = trusted
                .stream()
                .filter(platformRecord -> platformRecord.fingerprintSha256() == null)
                .toList();
        return new ReconciliationPlan(importable(trusted), unreadable, toCorrectPlatformUuid, toMarkMissing, toObserve,
                toMarkRemoving, toMarkRemovalFailed, toDelete, toClearRemoval);
    }

    /**
     * A removal the platform reports as removing, or without a known state, is still under way. Any other state means
     * the removal failed or never arrived, so it is marked failed for Re-apply to send again.
     */
    private static void compareRemoval(TrustRow row, PlatformRecord platformRecord, List<UUID> toMarkRemoving,
            List<UUID> toMarkRemovalFailed, List<UUID> toSettle) {
        if (platformRecord == null) {
            toSettle.add(row.uuid());
            return;
        }
        switch (platformRecord.state()) {
            case REMOVING, UNKNOWN -> toMarkRemoving.add(row.uuid());
            default -> toMarkRemovalFailed.add(row.uuid());
        }
    }

    /**
     * The platform's record of a row. The record under the row's own platform uuid wins when the platform lists the
     * certificate more than once, so a duplicate never moves a row to another uuid. The uuid alone matches only content
     * the platform lists unreadably: a certificate the platform replaced under the row's uuid is another certificate.
     */
    public static Optional<PlatformRecord> matchOf(List<PlatformRecord> platformRecords, TrustRow row) {
        Predicate<PlatformRecord> sameCertificate = platformRecord -> row.fingerprint() != null
                && row.fingerprint().equals(platformRecord.fingerprintSha256());
        Predicate<PlatformRecord> sameUuid = platformRecord -> row.platformUuid() != null
                && row.platformUuid().equals(platformRecord.uuid());
        Predicate<PlatformRecord> unreadable = platformRecord -> platformRecord.fingerprintSha256() == null;
        return firstOf(platformRecords, sameCertificate.and(sameUuid))
                .or(() -> firstOf(platformRecords, sameCertificate))
                .or(() -> firstOf(platformRecords, sameUuid.and(unreadable)));
    }

    private static Optional<PlatformRecord> takeMatch(List<PlatformRecord> unmatched, TrustRow row) {
        Optional<PlatformRecord> match = matchOf(unmatched, row);
        match.ifPresent(unmatched::remove);
        return match;
    }

    private static Optional<PlatformRecord> firstOf(List<PlatformRecord> platformRecords,
            Predicate<PlatformRecord> condition) {
        return platformRecords.stream().filter(condition).findFirst();
    }

    /** Whether the platform lists another certificate under the row's uuid, so the row's uuid no longer names it. */
    private static boolean listsAnotherCertificateUnder(TrustRow row, List<PlatformRecord> platformRecords) {
        return row.platformUuid() != null && platformRecords
                .stream()
                .anyMatch(platformRecord -> row.platformUuid().equals(platformRecord.uuid())
                        && platformRecord.fingerprintSha256() != null
                        && !platformRecord.fingerprintSha256().equals(row.fingerprint()));
    }

    /** A record whose content is not a certificate cannot be imported; a certificate listed twice is imported once. */
    private static List<PlatformRecord> importable(List<PlatformRecord> trusted) {
        Set<String> seen = new HashSet<>();
        return trusted
                .stream()
                .filter(platformRecord -> Objects.nonNull(platformRecord.fingerprintSha256()))
                .filter(platformRecord -> seen.add(platformRecord.fingerprintSha256()))
                .toList();
    }
}
