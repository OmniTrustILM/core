package com.otilm.core.service.trust;

import com.otilm.core.model.trust.BundleSyncRow;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;

/**
 * What a sync of the deployment bundle into the trust rows changes, matched by SHA-256 fingerprint. The bundle is the
 * intent of the platform purpose; validation is never touched.
 *
 * @param toImport fingerprints of bundle certificates without a trust row, once each; linked to the inventory or
 * imported into it, then trusted for the platform
 * @param toAddPlatform rows of bundle certificates without the platform purpose, or with state left by managed platform
 * trust
 * @param toDropPlatform rows of certificates outside the bundle with the platform purpose, or with state left by
 * managed platform trust
 */
public record DeploymentBundleComparison(List<String> toImport, List<UUID> toAddPlatform, List<UUID> toDropPlatform) {

    /**
     * Compares the bundle with the rows. A bundle that carries a certificate twice imports it once; an empty bundle
     * drops the platform purpose from every row.
     */
    public static DeploymentBundleComparison compute(Collection<String> bundleFingerprints, List<BundleSyncRow> rows) {
        Set<String> bundle = new LinkedHashSet<>(bundleFingerprints);
        Set<String> withRow = new HashSet<>();
        List<UUID> toAddPlatform = new ArrayList<>();
        List<UUID> toDropPlatform = new ArrayList<>();
        for (BundleSyncRow row : rows) {
            withRow.add(row.fingerprint());
            boolean inBundle = bundle.contains(row.fingerprint());
            if (inBundle && (!row.platform() || row.hasManagedPlatformState())) {
                toAddPlatform.add(row.uuid());
            } else if (!inBundle && (row.platform() || row.hasManagedPlatformState())) {
                toDropPlatform.add(row.uuid());
            }
        }
        List<String> toImport = bundle.stream().filter(fingerprint -> !withRow.contains(fingerprint)).toList();
        return new DeploymentBundleComparison(toImport, List.copyOf(toAddPlatform), List.copyOf(toDropPlatform));
    }
}
