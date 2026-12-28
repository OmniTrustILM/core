package com.otilm.core.service;

import com.otilm.core.service.store.NewSecret;

/** The values for saving a secret and then publishing its CREATE action, which carries the encrypted content. */
public record PreparedSecret(NewSecret secret, String encryptedContent) {

    /** The content is secret even when encrypted, so only the secret's own details are printed. */
    @Override
    public String toString() {
        return "PreparedSecret[secret=" + secret + "]";
    }
}
