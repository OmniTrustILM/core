package com.otilm.core.service.writer.signing;

import java.util.UUID;

public record CreatedBasicCredential(UUID credentialUuid, UUID secretUuid) {
}
