package com.otilm.core.service;

import com.otilm.core.service.store.NewSecret;

/**
 * The values for saving a secret and then publishing its CREATE action.
 *
 * @param encryptedContent the content that the CREATE action carries, encrypted for the message queue
 */
public record PreparedSecret(NewSecret secret, String encryptedContent) {
}
