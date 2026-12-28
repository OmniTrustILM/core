package com.otilm.core.service;

import com.otilm.api.model.connector.secrets.SecretType;
import com.otilm.core.service.store.NewSecret;
import java.util.UUID;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class PreparedSecretTest {

    @Test
    void printsNoSecretMaterial() {
        // given
        var fingerprint = "fingerprint-of-the-password";
        var encryptedContent = "encrypted-password";
        var secret = new NewSecret("tsa-secret", SecretType.BASIC_AUTH, fingerprint, UUID.randomUUID(),
                UUID.randomUUID(), "requester");
        var preparedSecret = new PreparedSecret(secret, encryptedContent);

        // when
        String printed = preparedSecret.toString();

        // then
        assertThat(printed).contains("tsa-secret").doesNotContain(fingerprint, encryptedContent);
    }
}
