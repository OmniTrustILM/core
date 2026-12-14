package com.otilm.core.service.trust;

/**
 * What one sync of the deployment bundle into the trust rows did.
 *
 * @param status how the run ended
 * @param imported bundle certificates newly trusted for the platform
 * @param updated rows whose platform purpose or managed state changed
 * @param deleted rows deleted because they were left without a purpose
 * @param failed certificates whose change failed; the next start retries them
 */
public record BundleSyncOutcome(Status status, int imported, int updated, int deleted, int failed) {

    public enum Status {
        /** Platform trust is managed here; the comparison with the platform runs instead. */
        NOT_APPLICABLE,
        SYNCED,
        /** Some certificates failed; the others are synced. */
        PARTLY_FAILED,
        /** The run failed before it could finish; what it committed stays. */
        FAILED,
        /** Another Core instance held the sync longer than this one waits; this one syncs at its next start. */
        LOCK_NOT_ACQUIRED
    }

    static BundleSyncOutcome of(Status status) {
        return new BundleSyncOutcome(status, 0, 0, 0, 0);
    }

    public String summary() {
        return "%s, %d imported, %d updated, %d deleted, %d failed"
                .formatted(status.name().toLowerCase(), imported, updated, deleted, failed);
    }
}
