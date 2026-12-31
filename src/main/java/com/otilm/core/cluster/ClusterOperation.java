package com.otilm.core.cluster;

/**
 * Work that one cluster node does at a time. Each constant names an advisory lock, so its key must stay stable across
 * releases and unique across the application.
 */
public enum ClusterOperation {
    SIGNING_RECORD_RETENTION(0x51_67_4E_43_52_45_43_00L),
    SIGNING_RECORD_DELETE_AFTER_RETRIEVAL(0x51_67_4E_43_52_44_52_00L),
    SIGNING_RECORD_OUTBOX_DRAIN(0x51_67_4E_43_4F_42_44_52L),
    PROVIDER_STATUS_POLL_SWEEP(0x50_52_4F_56_50_4F_4C_4CL),
    DISCOVERY_WORK_SWEEP(0x44_49_53_43_57_4B_53_50L),
    CRYPTO_ASSET_PQC_SWEEP(0x43_41_50_51_43_53_57_50L),
    CBOM_SYNC_SKIP_RETENTION(0x43_42_53_4B_52_45_54_4EL),
    KEY_IMPORT_SWEEP(0x4B_49_4D_50_53_57_45_50L),
    RENEWAL_INFO_REFRESH_SWEEP(0x52_45_4E_49_4E_46_53_57L),
    TRUSTED_CERTIFICATE_RECONCILE(0x54_43_52_45_43_4F_4E_43L);

    private final long lockKey;

    ClusterOperation(long lockKey) {
        this.lockKey = lockKey;
    }

    long lockKey() {
        return lockKey;
    }
}
