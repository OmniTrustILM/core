package com.otilm.core.model.trust;

import java.util.UUID;

/**
 * An inventory certificate found by its fingerprint, with its validation trust, read as values so that reading it keeps
 * no entity managed.
 *
 * @param fingerprint SHA-256 fingerprint of the inventory certificate
 * @param certificateUuid the inventory certificate
 * @param validation whether the certificate is trusted for validation; false when it has no trusted certificate row
 */
public record InventoryTrustMatch(String fingerprint, UUID certificateUuid, boolean validation) {
}
