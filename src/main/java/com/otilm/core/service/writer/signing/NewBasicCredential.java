package com.otilm.core.service.writer.signing;

import java.util.UUID;

public record NewBasicCredential(UUID tspProfileUuid, String username, UUID mappedUserUuid) {
}
