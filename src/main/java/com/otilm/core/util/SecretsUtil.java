package com.otilm.core.util;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.otilm.api.model.connector.secrets.content.ApiKeySecretContent;
import com.otilm.api.model.connector.secrets.content.BasicAuthSecretContent;
import com.otilm.api.model.connector.secrets.content.GenericSecretContent;
import com.otilm.api.model.connector.secrets.content.JwtTokenSecretContent;
import com.otilm.api.model.connector.secrets.content.KeyStoreSecretContent;
import com.otilm.api.model.connector.secrets.content.KeyValueSecretContent;
import com.otilm.api.model.connector.secrets.content.PrivateKeySecretContent;
import com.otilm.api.model.connector.secrets.content.SecretContent;
import com.otilm.api.model.connector.secrets.content.SecretKeySecretContent;
import com.otilm.core.serialization.ObjectMapperFactory;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

@Component
public class SecretsUtil {

    private static String encryptionKey;

    private static final SecureRandom random = new SecureRandom();

    @Value("${secrets.encryption.key}")
    public void setEncryptionKeyStatic(String key) {
        SecretsUtil.encryptionKey = key;
    }

    private static final String SEPARATOR = "|";
    private static final String SEPARATOR_PATTERN = "\\|";

    private static final String KEY_DERIVATION_ALGORITHM = "PBKDF2WithHmacSHA256";
    private static final String CIPHER_TRANSFORMATION = "AES/GCM/NoPadding";
    private static final int KEY_LENGTH_BITS = 256;
    private static final int GCM_TAG_LENGTH_BITS = 128;
    private static final int GCM_NONCE_LENGTH_BYTES = 12;
    private static final int SALT_LENGTH_BYTES = 16;
    private static final int ITERATIONS = 1000;

    private static final String LEGACY_V1_ALGORITHM = "PBEWithSHA256And256BitAES-CBC-BC";
    private static final int LEGACY_V1_SALT_LENGTH_BYTES = 32;

    // Earlier releases cannot read v2, so writes stay on v1 until no replica runs one; a rolling update mixes them.
    private static final SecretEncodingVersion WRITE_VERSION = SecretEncodingVersion.V1;

    private static final ObjectMapper objectMapper = ObjectMapperFactory.secretThumbprint();

    /**
     * Encrypts the secret under the platform encryption key, in the encoding version this release writes.
     *
     * @param secret the secret to encrypt, or {@code null}
     * @return the encoded ciphertext, or {@code null} when {@code secret} is {@code null}
     */
    public static String encryptAndEncodeSecretString(String secret) {
        return encryptAndEncodeSecretString(secret, WRITE_VERSION);
    }

    static String encryptAndEncodeSecretString(String secret, SecretEncodingVersion version) {
        if (secret == null) {
            return null;
        }
        return switch (version) {
            case V1 -> encryptLegacyV1(secret);
            case V2 -> encryptV2(secret);
        };
    }

    /**
     * Encodes {@code v2|base64(nonce)|base64(ciphertext)|base64(salt)|iterations}: AES-256-GCM under a key derived from
     * the platform encryption key with PBKDF2-HMAC-SHA256.
     */
    private static String encryptV2(String secret) {
        byte[] salt = randomBytes(SALT_LENGTH_BYTES);
        byte[] nonce = randomBytes(GCM_NONCE_LENGTH_BYTES);
        byte[] ciphertext;
        try {
            Cipher cipher = Cipher.getInstance(CIPHER_TRANSFORMATION);
            cipher
                    .init(Cipher.ENCRYPT_MODE, deriveAesKey(salt, ITERATIONS),
                            new GCMParameterSpec(GCM_TAG_LENGTH_BITS, nonce));
            ciphertext = cipher.doFinal(secret.getBytes(StandardCharsets.UTF_8));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Secret encryption with " + CIPHER_TRANSFORMATION + " failed", e);
        }

        Base64.Encoder encoder = Base64.getEncoder();
        return String
                .join(SEPARATOR, SecretEncodingVersion.V2.getVersion(), encoder.encodeToString(nonce),
                        encoder.encodeToString(ciphertext), encoder.encodeToString(salt), Integer.toString(ITERATIONS));
    }

    /**
     * Decrypts a secret produced by {@link #encryptAndEncodeSecretString(String)}, in the encoding version its prefix
     * names.
     *
     * @param secret the encoded ciphertext
     * @return the plaintext secret
     * @throws IllegalArgumentException when the value is not an encoded secret of a supported version
     * @throws IllegalStateException when decryption fails, including a ciphertext that fails authentication
     */
    public static String decodeAndDecryptSecretString(String secret) {
        String[] parts = secret.split(SEPARATOR_PATTERN, -1);
        if (parts.length == 5 && parts[0].equals(SecretEncodingVersion.V2.getVersion())) {
            return decryptV2(parts);
        }
        if (parts.length == 4 && parts[0].equals(SecretEncodingVersion.V1.getVersion())) {
            return decryptLegacyV1(parts);
        }
        throw new IllegalArgumentException("Secret string is not in the correct format");
    }

    private static String decryptV2(String[] parts) {
        Base64.Decoder decoder = Base64.getDecoder();
        byte[] nonce = decoder.decode(parts[1]);
        byte[] ciphertext = decoder.decode(parts[2]);
        byte[] salt = decoder.decode(parts[3]);
        int iterations = Integer.parseInt(parts[4]);
        try {
            Cipher cipher = Cipher.getInstance(CIPHER_TRANSFORMATION);
            cipher
                    .init(Cipher.DECRYPT_MODE, deriveAesKey(salt, iterations),
                            new GCMParameterSpec(GCM_TAG_LENGTH_BITS, nonce));
            return new String(cipher.doFinal(ciphertext), StandardCharsets.UTF_8);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Secret decryption with " + CIPHER_TRANSFORMATION + " failed", e);
        }
    }

    private static String encryptLegacyV1(String secret) {
        byte[] salt = randomBytes(LEGACY_V1_SALT_LENGTH_BYTES);
        byte[] ciphertext;
        try {
            ciphertext = legacyV1Cipher(Cipher.ENCRYPT_MODE, salt, ITERATIONS)
                    .doFinal(secret.getBytes(StandardCharsets.UTF_8));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Secret encryption with " + LEGACY_V1_ALGORITHM + " failed", e);
        }

        Base64.Encoder encoder = Base64.getEncoder();
        return String
                .join(SEPARATOR, SecretEncodingVersion.V1.getVersion(), encoder.encodeToString(ciphertext),
                        encoder.encodeToString(salt), Integer.toString(ITERATIONS));
    }

    private static String decryptLegacyV1(String[] parts) {
        Base64.Decoder decoder = Base64.getDecoder();
        byte[] ciphertext = decoder.decode(parts[1]);
        byte[] salt = decoder.decode(parts[2]);
        int iterations = Integer.parseInt(parts[3]);
        try {
            return new String(legacyV1Cipher(Cipher.DECRYPT_MODE, salt, iterations).doFinal(ciphertext),
                    StandardCharsets.UTF_8);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Secret decryption with " + LEGACY_V1_ALGORITHM + " failed", e);
        }
    }

    // CBC stays on purpose: v1 is the format of every stored secret and the write format until WRITE_VERSION moves.
    private static Cipher legacyV1Cipher(int mode, byte[] salt, int iterations) throws GeneralSecurityException {
        PBEKeySpec keySpec = new PBEKeySpec(encryptionKey.toCharArray(), salt, iterations);
        try {
            Cipher cipher = Cipher.getInstance(LEGACY_V1_ALGORITHM, BouncyCastleProvider.PROVIDER_NAME); // NOSONAR
            SecretKeyFactory factory = SecretKeyFactory
                    .getInstance(LEGACY_V1_ALGORITHM, BouncyCastleProvider.PROVIDER_NAME);
            cipher.init(mode, factory.generateSecret(keySpec));
            return cipher;
        } finally {
            keySpec.clearPassword();
        }
    }

    private static SecretKey deriveAesKey(byte[] salt, int iterations) throws GeneralSecurityException {
        PBEKeySpec keySpec = new PBEKeySpec(encryptionKey.toCharArray(), salt, iterations, KEY_LENGTH_BITS);
        try {
            byte[] keyBytes = SecretKeyFactory
                    .getInstance(KEY_DERIVATION_ALGORITHM)
                    .generateSecret(keySpec)
                    .getEncoded();
            return new SecretKeySpec(keyBytes, "AES");
        } finally {
            keySpec.clearPassword();
        }
    }

    private static byte[] randomBytes(int length) {
        byte[] bytes = new byte[length];
        random.nextBytes(bytes);
        return bytes;
    }

    public static String calculateSecretContentFingerprint(SecretContent secretContent)
            throws JsonProcessingException, NoSuchAlgorithmException {
        switch (secretContent.getType()) {
            case BASIC_AUTH -> {
                BasicAuthSecretContent basicAuthSecretContent = (BasicAuthSecretContent) secretContent;
                return CertificateUtil
                        .getThumbprint(
                                (basicAuthSecretContent.getUsername() + "|" + basicAuthSecretContent.getPassword())
                                        .getBytes(StandardCharsets.UTF_8));
            }
            case API_KEY -> {
                ApiKeySecretContent apiKeySecretContent = (ApiKeySecretContent) secretContent;
                return CertificateUtil.getThumbprint(apiKeySecretContent.getContent().getBytes(StandardCharsets.UTF_8));
            }
            case JWT_TOKEN -> {
                JwtTokenSecretContent jwtTokenSecretContent = (JwtTokenSecretContent) secretContent;
                return CertificateUtil
                        .getThumbprint(jwtTokenSecretContent.getContent().getBytes(StandardCharsets.UTF_8));
            }
            case PRIVATE_KEY -> {
                PrivateKeySecretContent privateKeySecretContent = (PrivateKeySecretContent) secretContent;
                return CertificateUtil
                        .getThumbprint(privateKeySecretContent.getContent().getBytes(StandardCharsets.UTF_8));
            }
            case SECRET_KEY -> {
                SecretKeySecretContent secretKeySecretContent = (SecretKeySecretContent) secretContent;
                return CertificateUtil
                        .getThumbprint(secretKeySecretContent.getContent().getBytes(StandardCharsets.UTF_8));
            }
            case GENERIC -> {
                GenericSecretContent genericSecretContent = (GenericSecretContent) secretContent;
                return CertificateUtil
                        .getThumbprint(genericSecretContent.getContent().getBytes(StandardCharsets.UTF_8));
            }
            case KEY_STORE -> {
                KeyStoreSecretContent keyStoreSecretContent = (KeyStoreSecretContent) secretContent;
                return CertificateUtil
                        .getThumbprint(keyStoreSecretContent.getContent().getBytes(StandardCharsets.UTF_8));
            }
            case KEY_VALUE -> {
                KeyValueSecretContent keyValueSecretContent = (KeyValueSecretContent) secretContent;
                return CertificateUtil
                        .getThumbprint(objectMapper.writeValueAsBytes(keyValueSecretContent.getContent()));
            }
            default ->
                throw new IllegalArgumentException("Unsupported secret content type: " + secretContent.getType());
        }
    }

}
