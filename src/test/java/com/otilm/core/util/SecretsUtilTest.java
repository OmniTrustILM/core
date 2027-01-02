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
import java.nio.charset.StandardCharsets;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.security.Security;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import javax.crypto.Cipher;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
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
    private static final String EARLIER_RELEASE_ALGORITHM = "PBEWithSHA256And256BitAES-CBC-BC";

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
    void writesV1ThatEarlierReleasesRead_whenNoVersionIsGiven() throws Exception {
        // given — pods of the earlier release read only v1 and may run beside this one

        // when
        String encoded = SecretsUtil.encryptAndEncodeSecretString(PLAINTEXT);

        // then
        assertThat(encoded).startsWith("v1|");
        assertThat(decryptAsEarlierReleases(encoded)).isEqualTo(PLAINTEXT);
    }

    @Test
    void returnsPlaintext_whenValueIsV1WrittenByAnEarlierRelease() throws Exception {
        // given
        String storedByEarlierRelease = encryptAsEarlierReleases(PLAINTEXT);

        // when
        String decrypted = SecretsUtil.decodeAndDecryptSecretString(storedByEarlierRelease);

        // then
        assertThat(decrypted).isEqualTo(PLAINTEXT);
    }

    @Test
    void returnsPlaintext_whenValueIsV2Encoded() {
        // given
        String encoded = SecretsUtil.encryptAndEncodeSecretString(PLAINTEXT, SecretEncodingVersion.V2);

        // when
        String decrypted = SecretsUtil.decodeAndDecryptSecretString(encoded);

        // then
        assertThat(encoded).startsWith("v2|");
        assertThat(encoded.split("\\|")).hasSize(5);
        assertThat(decrypted).isEqualTo(PLAINTEXT);
    }

    @Test
    void returnsPlaintext_whenV2ValueStoresAnotherIterationCount() throws Exception {
        // given
        int raisedIterations = 2500;
        String storedByLaterRelease = encryptAsV2Reference(PLAINTEXT, raisedIterations);

        // when
        String decrypted = SecretsUtil.decodeAndDecryptSecretString(storedByLaterRelease);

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
        byte[] firstNonce = decodeNonce(first);
        byte[] secondNonce = decodeNonce(second);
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
        // given — a value that is not a well-formed v1 or v2 encoding

        // when
        ThrowingCallable decrypt = () -> SecretsUtil.decodeAndDecryptSecretString(unsupported);

        // then
        assertThatThrownBy(decrypt).isInstanceOf(IllegalArgumentException.class);
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static byte[] decodeNonce(String v2Encoded) {
        return Base64.getDecoder().decode(v2Encoded.split("\\|")[1]);
    }

    // The v1 format as releases before v2 wrote and read it, kept independent of SecretsUtil.
    private static String encryptAsEarlierReleases(String plaintext) throws Exception {
        byte[] salt = new byte[32];
        new SecureRandom().nextBytes(salt);
        byte[] ciphertext = createEarlierReleaseCipher(Cipher.ENCRYPT_MODE, salt, 1000)
                .doFinal(plaintext.getBytes(StandardCharsets.UTF_8));
        Base64.Encoder encoder = Base64.getEncoder();
        return "v1|" + encoder.encodeToString(ciphertext) + "|" + encoder.encodeToString(salt) + "|1000";
    }

    private static String decryptAsEarlierReleases(String encoded) throws Exception {
        String[] parts = encoded.split("\\|");
        assertThat(parts).hasSize(4).startsWith("v1");
        byte[] ciphertext = Base64.getDecoder().decode(parts[1]);
        byte[] salt = Base64.getDecoder().decode(parts[2]);
        Cipher cipher = createEarlierReleaseCipher(Cipher.DECRYPT_MODE, salt, Integer.parseInt(parts[3]));
        return new String(cipher.doFinal(ciphertext), StandardCharsets.UTF_8);
    }

    private static Cipher createEarlierReleaseCipher(int mode, byte[] salt, int iterations) throws Exception {
        var keySpec = new PBEKeySpec(ENCRYPTION_KEY.toCharArray(), salt, iterations);
        var key = SecretKeyFactory
                .getInstance(EARLIER_RELEASE_ALGORITHM, BouncyCastleProvider.PROVIDER_NAME)
                .generateSecret(keySpec);
        Cipher cipher = Cipher.getInstance(EARLIER_RELEASE_ALGORITHM, BouncyCastleProvider.PROVIDER_NAME);
        cipher.init(mode, key);
        return cipher;
    }

    // The documented v2 format, kept independent of SecretsUtil: this release must read what a later one writes.
    private static String encryptAsV2Reference(String plaintext, int iterations) throws Exception {
        var random = new SecureRandom();
        byte[] salt = new byte[16];
        random.nextBytes(salt);
        byte[] nonce = new byte[12];
        random.nextBytes(nonce);
        byte[] key = SecretKeyFactory
                .getInstance("PBKDF2WithHmacSHA256")
                .generateSecret(new PBEKeySpec(ENCRYPTION_KEY.toCharArray(), salt, iterations, 256))
                .getEncoded();
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
        byte[] ciphertext = cipher.doFinal(plaintext.getBytes(StandardCharsets.UTF_8));
        Base64.Encoder encoder = Base64.getEncoder();
        return "v2|" + encoder.encodeToString(nonce) + "|" + encoder.encodeToString(ciphertext) + "|"
                + encoder.encodeToString(salt) + "|" + iterations;
    }
}
