package com.otilm.core.model.trust;

import java.util.UUID;

/**
 * A trusted certificate row as the comparison with the platform needs it, read as values so that reading it keeps no
 * entity managed that later writes would leave stale.
 *
 * @param uuid the trust row
 * @param fingerprint SHA-256 fingerprint of the inventory certificate
 * @param validation whether the row keeps the validation purpose
 * @param platform whether the row has the platform purpose
 * @param platformRemovalPending whether the platform was asked to drop the certificate
 * @param platformUuid the platform's identifier, once the platform named it
 */
public record TrustRow(UUID uuid, String fingerprint, boolean validation, boolean platform,
        boolean platformRemovalPending, String platformUuid) {
}
