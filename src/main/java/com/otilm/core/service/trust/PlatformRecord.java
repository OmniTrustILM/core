package com.otilm.core.service.trust;

import com.otilm.api.model.client.trustedcertificate.TrustedCertificatePlatformState;
import com.otilm.core.certificate.type.X509CertificateTypeHandler;
import com.otilm.core.util.CertificateUtil;
import java.io.IOException;
import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.Objects;
import java.util.Optional;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.util.encoders.DecoderException;
import org.bouncycastle.util.io.pem.PemObject;

/**
 * A certificate as the platform holds it.
 *
 * @param uuid the platform's identifier of the certificate
 * @param fingerprintSha256 SHA-256 fingerprint Core computed from {@code content}, the key it matches inventory
 * certificates by
 * @param content the certificate as the platform returned it
 * @param state the platform state
 * @param message why the state is what it is, shaped by Core; {@code null} when there is nothing to add
 */
public record PlatformRecord(String uuid, String fingerprintSha256, byte[] content,
        TrustedCertificatePlatformState state, String message) {

    /**
     * Parses a certificate given as PEM or DER, told apart as the certificate upload tells them apart. PEM is read as
     * the platform reads it: the first PEM block counts, wherever it starts, so text before it and blocks after it are
     * ignored.
     *
     * @return the certificate, empty when the content is absent or not a certificate
     */
    public static Optional<X509Certificate> parse(byte[] content) {
        if (content == null) {
            return Optional.empty();
        }
        if (X509CertificateTypeHandler.readsAsPem(content)) {
            return firstPemBlock(new String(content, StandardCharsets.US_ASCII)).flatMap(PlatformRecord::certificateOf);
        }
        return certificateOf(content);
    }

    private static Optional<byte[]> firstPemBlock(String text) {
        try (PEMParser parser = new PEMParser(new StringReader(text))) {
            PemObject block = parser.readPemObject();
            return block == null ? Optional.empty() : Optional.of(block.getContent());
        } catch (IOException | DecoderException e) {
            return Optional.empty();
        }
    }

    private static Optional<X509Certificate> certificateOf(byte[] der) {
        try {
            return Optional.ofNullable(CertificateUtil.getX509Certificate(der));
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            return Optional.empty();
        }
    }

    // Overridden so the content is compared by value and kept out of logs.
    @Override
    public boolean equals(Object other) {
        return other instanceof PlatformRecord(String otherUuid, String otherFingerprintSha256, byte[] otherContent, TrustedCertificatePlatformState otherState, String otherMessage)
                && Objects.equals(uuid, otherUuid) && Objects.equals(fingerprintSha256, otherFingerprintSha256)
                && Arrays.equals(content, otherContent) && state == otherState && Objects.equals(message, otherMessage);
    }

    @Override
    public int hashCode() {
        return 31 * Objects.hash(uuid, fingerprintSha256, state, message) + Arrays.hashCode(content);
    }

    @Override
    public String toString() {
        return "PlatformRecord[uuid=%s, fingerprintSha256=%s, state=%s, message=%s]"
                .formatted(uuid, fingerprintSha256, state, message);
    }
}
