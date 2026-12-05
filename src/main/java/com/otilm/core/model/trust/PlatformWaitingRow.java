package com.otilm.core.model.trust;

import java.util.UUID;

/**
 * A trusted certificate row waiting for the platform, read as values so that reading it keeps no entity managed that
 * later writes would leave stale.
 *
 * @param uuid the trust row
 * @param fingerprint SHA-256 fingerprint of the inventory certificate
 * @param platformUuid the platform's identifier, once the platform named it
 * @param platform whether the row has the platform purpose
 * @param platformRemovalPending whether the platform was asked to drop the certificate
 */
public record PlatformWaitingRow(UUID uuid, String fingerprint, String platformUuid, boolean platform,
        boolean platformRemovalPending) {
}
