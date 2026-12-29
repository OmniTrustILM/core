package com.otilm.core.service.store;

import java.util.UUID;

/**
 * Advisory-lock keys that the CBOM writers share with the ingest and withdrawal of a CBOM's assets. A transaction takes
 * the ones it needs before its first {@code crypto_asset} row lock, in this order: {@link #assetSyncOfSerialNumber},
 * {@link #assetSync}, {@link #ALIAS_DECISIONS}.
 */
public final class CbomLockKeys {

    /** Serializes alias and guard decisions, which contradict each other when both name one asset. */
    public static final String ALIAS_DECISIONS = "crypto-asset-alias-decisions";

    private CbomLockKeys() {
    }

    /** Shared by every version of one CBOM, so only one of them completes its asset sync at a time. */
    public static String assetSyncOfSerialNumber(String serialNumber) {
        return "cbom-asset-sync-serial:" + serialNumber;
    }

    /**
     * Taken by every write to one CBOM's assets. A single key for all CBOMs would turn away nodes that have already
     * fetched and extracted another document.
     */
    public static String assetSync(UUID cbomUuid) {
        return "cbom-asset-sync:" + cbomUuid;
    }
}
