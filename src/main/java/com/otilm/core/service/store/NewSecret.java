package com.otilm.core.service.store;

import com.otilm.api.model.connector.secrets.SecretType;
import java.util.UUID;

public record NewSecret(String name, SecretType type, String fingerprint, UUID sourceVaultProfileUuid, UUID ownerUuid,
        String ownerUsername) {
}
