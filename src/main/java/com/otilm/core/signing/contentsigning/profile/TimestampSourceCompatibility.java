package com.otilm.core.signing.contentsigning.profile;

import com.otilm.api.model.common.enums.IPlatformEnum;
import com.otilm.api.model.common.enums.cryptography.DigestAlgorithm;
import com.otilm.api.model.common.enums.cryptography.SignatureAlgorithm;
import com.otilm.api.model.common.signature.SignatureLevel;
import com.otilm.api.model.connector.signatures.formatting.v2.declaration.SignatureFamilyDeclarationDto;
import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.function.Supplier;
import java.util.stream.Collectors;

/**
 * Checks a timestamp source against the declaration Core stored for a content-signing family. Each check runs only for
 * a set the family declares.
 */
public final class TimestampSourceCompatibility {

    private TimestampSourceCompatibility() {
    }

    /**
     * @param tokenSignatureAlgorithm resolves the algorithm the source signs its tokens with, or empty when it cannot
     * be resolved; it is called only for a family that restricts the algorithm
     * @param allowedImprintDigests the digests the source accepts an imprint under, empty when it accepts every digest
     * @return the first declared incompatibility, or empty when the declaration permits the source
     */
    public static Optional<String> violation(SignatureFamilyDeclarationDto family,
            Supplier<Optional<SignatureAlgorithm>> tokenSignatureAlgorithm,
            List<DigestAlgorithm> allowedImprintDigests) {
        if (!embedsTimestamps(family)) {
            return Optional.empty();
        }
        return tokenSignatureViolation(family, tokenSignatureAlgorithm)
                .or(() -> imprintDigestViolation(family, allowedImprintDigests));
    }

    private static boolean embedsTimestamps(SignatureFamilyDeclarationDto family) {
        return family.getLevels().stream().anyMatch(declared -> declared.getLevel() != SignatureLevel.SIGNED);
    }

    private static Optional<String> tokenSignatureViolation(SignatureFamilyDeclarationDto family,
            Supplier<Optional<SignatureAlgorithm>> tokenSignatureAlgorithm) {
        Set<SignatureAlgorithm> embedded = family.getTimestampSignatureAlgorithms();
        if (embedded == null) {
            return Optional.empty();
        }
        String embeddedOnly = "the %s family embeds only timestamps signed with %s"
                .formatted(family.getLabel(), codesOf(embedded));
        Optional<SignatureAlgorithm> signedWith = tokenSignatureAlgorithm.get();
        if (signedWith.isEmpty()) {
            return Optional.of("its signature algorithm cannot be resolved, and " + embeddedOnly);
        }
        if (embedded.contains(signedWith.get())) {
            return Optional.empty();
        }
        return Optional
                .of("it signs its timestamps with %s, and %s".formatted(signedWith.get().getCode(), embeddedOnly));
    }

    /** The connector picks the digest for each request. The source must therefore accept every digest it may pick. */
    private static Optional<String> imprintDigestViolation(SignatureFamilyDeclarationDto family,
            List<DigestAlgorithm> allowedImprintDigests) {
        Set<DigestAlgorithm> askedFor = family.getTimestampImprintDigestAlgorithms();
        boolean sourceAcceptsEveryImprintDigest = allowedImprintDigests.isEmpty();
        if (askedFor == null || sourceAcceptsEveryImprintDigest) {
            return Optional.empty();
        }
        List<DigestAlgorithm> refused = askedFor
                .stream()
                .filter(digest -> !allowedImprintDigests.contains(digest))
                .toList();
        if (refused.isEmpty()) {
            return Optional.empty();
        }
        return Optional
                .of("it does not accept the %s imprints the %s family asks for"
                        .formatted(codesOf(refused), family.getLabel()));
    }

    private static String codesOf(Collection<? extends IPlatformEnum> algorithms) {
        return algorithms.stream().map(IPlatformEnum::getCode).sorted().collect(Collectors.joining(", "));
    }
}
