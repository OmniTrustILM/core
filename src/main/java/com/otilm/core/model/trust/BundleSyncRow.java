package com.otilm.core.model.trust;

import com.otilm.api.model.client.trustedcertificate.TrustedCertificatePlatformState;
import java.util.UUID;

/**
 * A trusted certificate row as the sync of the deployment bundle needs it, read as values so that reading it keeps no
 * entity managed that later writes would leave stale.
 *
 * @param uuid the trust row
 * @param fingerprint SHA-256 fingerprint of the inventory certificate
 * @param platform whether the row has the platform purpose
 * @param platformRemovalPending whether managed platform trust left a removal pending on the row
 * @param platformUuid the platform's identifier, left by managed platform trust
 * @param platformState the platform state, left by managed platform trust
 */
public record BundleSyncRow(UUID uuid, String fingerprint, boolean platform, boolean platformRemovalPending,
        String platformUuid, TrustedCertificatePlatformState platformState) {

    /** Whether managed platform trust, from before the deployment configuration owned it, left state on the row. */
    public boolean hasManagedPlatformState() {
        return platformRemovalPending || platformUuid != null || platformState != null;
    }
}
