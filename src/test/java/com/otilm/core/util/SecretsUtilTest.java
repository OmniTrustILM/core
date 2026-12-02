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
import javax.crypto.spec.PBEKeySpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

class SecretsUtilTest {

    private static final String ENCRYPTION_KEY = "test123";
    private static final String LEGACY_V1_ALGORITHM = "PBEWithSHA256And256BitAES-CBC-BC";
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
    void encryptedSecretRoundTripsInTheV2Encoding() {
        String encoded = SecretsUtil.encryptAndEncodeSecretString(PLAINTEXT);

        Assertions.assertTrue(encoded.startsWith("v2|"), encoded);
        Assertions.assertEquals(5, encoded.split("\\|").length);
        Assertions.assertEquals(PLAINTEXT, SecretsUtil.decodeAndDecryptSecretString(encoded));
    }

    @Test
    void encryptingTheSameSecretTwiceGivesDifferentCiphertexts() {
        Assertions
                .assertNotEquals(SecretsUtil.encryptAndEncodeSecretString(PLAINTEXT),
                        SecretsUtil.encryptAndEncodeSecretString(PLAINTEXT));
    }

    @Test
    void nullSecretEncryptsToNull() {
        Assertions.assertNull(SecretsUtil.encryptAndEncodeSecretString(null));
    }

    @Test
    void secretStoredInTheLegacyV1EncodingStillDecrypts() throws Exception {
        Assertions.assertEquals(PLAINTEXT, SecretsUtil.decodeAndDecryptSecretString(encryptLegacyV1(PLAINTEXT)));
    }

    @Test
    void tamperedV2CiphertextFailsAuthentication() {
        String[] parts = SecretsUtil.encryptAndEncodeSecretString(PLAINTEXT).split("\\|");
        byte[] ciphertext = Base64.getDecoder().decode(parts[2]);
        ciphertext[0] ^= 1;
        parts[2] = Base64.getEncoder().encodeToString(ciphertext);
        String tampered = String.join("|", parts);

        Assertions.assertThrows(IllegalStateException.class, () -> SecretsUtil.decodeAndDecryptSecretString(tampered));
    }

    @Test
    void valueWithoutASupportedEncodingIsRejected() {
        Assertions
                .assertThrows(IllegalArgumentException.class,
                        () -> SecretsUtil.decodeAndDecryptSecretString("plain-text-secret"));
        Assertions
                .assertThrows(IllegalArgumentException.class,
                        () -> SecretsUtil.decodeAndDecryptSecretString("v3|a|b|c|1000"));
    }

    private static String encryptLegacyV1(String plaintext) throws Exception {
        byte[] salt = new byte[32];
        new SecureRandom().nextBytes(salt);
        PBEKeySpec keySpec = new PBEKeySpec(ENCRYPTION_KEY.toCharArray(), salt, 1000);
        Cipher cipher = Cipher.getInstance(LEGACY_V1_ALGORITHM, BouncyCastleProvider.PROVIDER_NAME);
        cipher
                .init(Cipher.ENCRYPT_MODE,
                        SecretKeyFactory
                                .getInstance(LEGACY_V1_ALGORITHM, BouncyCastleProvider.PROVIDER_NAME)
                                .generateSecret(keySpec));
        byte[] ciphertext = cipher.doFinal(plaintext.getBytes(StandardCharsets.UTF_8));
        return String
                .join("|", "v1", Base64.getEncoder().encodeToString(ciphertext),
                        Base64.getEncoder().encodeToString(salt), "1000");
    }
}
