package com.otilm.core.util;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.otilm.api.model.connector.secrets.content.ApiKeySecretContent;
import com.otilm.api.model.connector.secrets.content.BasicAuthSecretContent;
import com.otilm.api.model.connector.secrets.content.GenericSecretContent;
import com.otilm.api.model.connector.secrets.content.JwtTokenSecretContent;
import com.otilm.api.model.connector.secrets.content.KeyStoreSecretContent;
import com.otilm.api.model.connector.secrets.content.KeyStoreType;
import com.otilm.api.model.connector.secrets.content.KeyValueSecretContent;
import com.otilm.api.model.connector.secrets.content.PrivateKeySecretContent;
import com.otilm.api.model.connector.secrets.content.SecretKeySecretContent;
import java.security.NoSuchAlgorithmException;
import java.security.Security;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class SecretsUtilTest {

    private static final String ENCRYPTION_KEY = "test123";
    private static final String PLAINTEXT = "correct horse battery staple ✓";

    @BeforeAll
    static void configureEncryption() {
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
        new SecretsUtil().setEncryptionKeyStatic(ENCRYPTION_KEY);
    }

    @Test
    void testFingerprintCalculation() throws NoSuchAlgorithmException, JsonProcessingException {

        BasicAuthSecretContent basicAuthSecretContent = new BasicAuthSecretContent("testUsername", "testPassword");
        BasicAuthSecretContent basicAuthSecretContentWithExtraProperty = new BasicAuthSecretContent("testUsername",
                "testPassword");
        Assertions
                .assertEquals(SecretsUtil.calculateSecretContentFingerprint(basicAuthSecretContent),
                        SecretsUtil.calculateSecretContentFingerprint(basicAuthSecretContentWithExtraProperty));

        Map<String, Object> key1 = new HashMap<>(Map.of("key1", "value1", "key2", "value2"));
        key1.put("key3", null);
        KeyValueSecretContent keyValueSecretContent1 = new KeyValueSecretContent(key1);
        Map<String, Object> key2 = new HashMap<>(Map.of("key2", "value2", "key1", "value1"));
        key2.put("key3", null);
        KeyValueSecretContent keyValueSecretContent2 = new KeyValueSecretContent(key2);
        KeyValueSecretContent keyValueSecretContent3 = new KeyValueSecretContent(
                Map.of("key2", "value2", "key1", "value1"));
        Assertions
                .assertEquals(SecretsUtil.calculateSecretContentFingerprint(keyValueSecretContent1),
                        SecretsUtil.calculateSecretContentFingerprint(keyValueSecretContent2));
        Assertions
                .assertNotEquals(SecretsUtil.calculateSecretContentFingerprint(keyValueSecretContent1),
                        SecretsUtil.calculateSecretContentFingerprint(keyValueSecretContent3));

        KeyStoreSecretContent keyStoreSecretContent = new KeyStoreSecretContent(KeyStoreType.PKCS12, "content",
                "password");
        KeyStoreSecretContent keyStoreSecretContent2 = new KeyStoreSecretContent(KeyStoreType.PKCS12, "content",
                "password2");
        Assertions
                .assertEquals(SecretsUtil.calculateSecretContentFingerprint(keyStoreSecretContent),
                        SecretsUtil.calculateSecretContentFingerprint(keyStoreSecretContent2));

        ApiKeySecretContent apiKeySecretContent = new ApiKeySecretContent("apiKeyValue");
        ApiKeySecretContent apiKeySecretContent2 = new ApiKeySecretContent("apiKeyValue");
        Assertions
                .assertEquals(SecretsUtil.calculateSecretContentFingerprint(apiKeySecretContent),
                        SecretsUtil.calculateSecretContentFingerprint(apiKeySecretContent2));

        PrivateKeySecretContent privateKeySecretContent = new PrivateKeySecretContent("privateKeyValue");
        PrivateKeySecretContent privateKeySecretContent2 = new PrivateKeySecretContent("privateKeyValue");
        Assertions
                .assertEquals(SecretsUtil.calculateSecretContentFingerprint(privateKeySecretContent),
                        SecretsUtil.calculateSecretContentFingerprint(privateKeySecretContent2));

        SecretKeySecretContent secretKeySecretContent = new SecretKeySecretContent("secretKeyValue");
        SecretKeySecretContent secretKeySecretContent2 = new SecretKeySecretContent("secretKeyValue");
        Assertions
                .assertEquals(SecretsUtil.calculateSecretContentFingerprint(secretKeySecretContent),
                        SecretsUtil.calculateSecretContentFingerprint(secretKeySecretContent2));

        JwtTokenSecretContent jwtTokenSecretContent = new JwtTokenSecretContent("jwtTokenValue");
        JwtTokenSecretContent jwtTokenSecretContent2 = new JwtTokenSecretContent("jwtTokenValue");
        Assertions
                .assertEquals(SecretsUtil.calculateSecretContentFingerprint(jwtTokenSecretContent),
                        SecretsUtil.calculateSecretContentFingerprint(jwtTokenSecretContent2));

        GenericSecretContent genericSecretContent = new GenericSecretContent("genericValue");
        GenericSecretContent genericSecretContent2 = new GenericSecretContent("genericValue");
        Assertions
                .assertEquals(SecretsUtil.calculateSecretContentFingerprint(genericSecretContent),
                        SecretsUtil.calculateSecretContentFingerprint(genericSecretContent2));

    }

    @Test
    void writesV1Encoding_whenNoVersionIsGiven() {
        // given — earlier releases read only v1, so this release still writes it

        // when
        String encoded = SecretsUtil.encryptAndEncodeSecretString(PLAINTEXT);

        // then
        assertThat(encoded).startsWith("v1|");
        assertThat(SecretsUtil.decodeAndDecryptSecretString(encoded)).isEqualTo(PLAINTEXT);
    }

    @Test
    void decryptsV2Encoding() {
        // given
        var encoded = SecretsUtil.encryptAndEncodeSecretString(PLAINTEXT, SecretEncodingVersion.V2);

        // when
        String decrypted = SecretsUtil.decodeAndDecryptSecretString(encoded);

        // then
        assertThat(encoded).startsWith("v2|");
        assertThat(encoded.split("\\|")).hasSize(5);
        assertThat(decrypted).isEqualTo(PLAINTEXT);
    }

    @Test
    void decryptsV1Encoding() {
        // given
        var encoded = SecretsUtil.encryptAndEncodeSecretString(PLAINTEXT, SecretEncodingVersion.V1);

        // when
        String decrypted = SecretsUtil.decodeAndDecryptSecretString(encoded);

        // then
        assertThat(decrypted).isEqualTo(PLAINTEXT);
    }

    @Test
    void drawsFreshTwelveByteNonce_whenEncryptingTheSameSecretTwice() {
        // given — the same plaintext under the same key

        // when
        String first = SecretsUtil.encryptAndEncodeSecretString(PLAINTEXT, SecretEncodingVersion.V2);
        String second = SecretsUtil.encryptAndEncodeSecretString(PLAINTEXT, SecretEncodingVersion.V2);

        // then
        byte[] firstNonce = nonceOf(first);
        byte[] secondNonce = nonceOf(second);
        assertThat(firstNonce).hasSize(12);
        assertThat(secondNonce).hasSize(12).isNotEqualTo(firstNonce);
    }

    @Test
    void returnsNull_whenSecretIsNull() {
        // given — no secret

        // when
        String encoded = SecretsUtil.encryptAndEncodeSecretString(null);

        // then
        assertThat(encoded).isNull();
    }

    @Test
    void throwsIllegalState_whenV2CiphertextIsTampered() {
        // given
        String[] parts = SecretsUtil.encryptAndEncodeSecretString(PLAINTEXT, SecretEncodingVersion.V2).split("\\|");
        byte[] ciphertext = Base64.getDecoder().decode(parts[2]);
        ciphertext[0] ^= 1;
        parts[2] = Base64.getEncoder().encodeToString(ciphertext);
        var tampered = String.join("|", parts);

        // when
        ThrowingCallable decrypt = () -> SecretsUtil.decodeAndDecryptSecretString(tampered);

        // then
        assertThatThrownBy(decrypt).isInstanceOf(IllegalStateException.class);
    }

    @ParameterizedTest
    @ValueSource(strings = {"plain-text-secret", "v3|a|b|c|1000", "v2|a|b|c"})
    void throwsIllegalArgument_whenValueIsNotASupportedEncoding(String unsupported) {
        // given — a value no encoding version names

        // when
        ThrowingCallable decrypt = () -> SecretsUtil.decodeAndDecryptSecretString(unsupported);

        // then
        assertThatThrownBy(decrypt).isInstanceOf(IllegalArgumentException.class);
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static byte[] nonceOf(String v2Encoded) {
        return Base64.getDecoder().decode(v2Encoded.split("\\|")[1]);
    }
}
