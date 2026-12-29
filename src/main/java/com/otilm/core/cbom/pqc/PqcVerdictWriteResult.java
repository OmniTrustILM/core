package com.otilm.core.cbom.pqc;

import com.otilm.api.model.common.events.data.CryptoAssetPqcNotReadyEventData;
import java.util.Optional;
import java.util.UUID;

/**
 * An asset row that has received a new verdict.
 *
 * @param notReadyEventData the data of the event to send after the verdict's commit, if one is due
 */
public record PqcVerdictWriteResult(UUID assetUuid, Optional<CryptoAssetPqcNotReadyEventData> notReadyEventData) {
}
