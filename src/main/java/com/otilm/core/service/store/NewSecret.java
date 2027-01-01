package com.otilm.core.service.store;

import com.otilm.api.model.connector.secrets.SecretType;
import java.util.UUID;

/** The values of a secret to save. Its CREATE action runs as the owner. */
public record NewSecret(String name, SecretType type, String fingerprint, UUID sourceVaultProfileUuid, UUID ownerUuid,
        String ownerUsername) {

    /** The fingerprint is derived from the secret content, so it stays out of logs. */
    @Override
    public String toString() {
        return "NewSecret[name=" + name + ", type=" + type + ", sourceVaultProfileUuid=" + sourceVaultProfileUuid
                + ", ownerUuid=" + ownerUuid + ", ownerUsername=" + ownerUsername + "]";
    }
}
