package com.otilm.core.signing.engine.signer;

import com.otilm.api.model.common.enums.cryptography.DigestAlgorithm;
import com.otilm.api.model.common.enums.cryptography.KeyAlgorithm;
import com.otilm.api.model.common.enums.cryptography.SignatureAlgorithm;
import java.util.EnumSet;
import java.util.Set;

/**
 * The signature algorithms that may sign a client-supplied digest: RSA PKCS#1 v1.5, RSA-PSS and ECDSA over SHA-2. Each
 * fixes its digest and can be verified with the signing key's public key, which every prehashed signature must be.
 */
public final class PrehashedSigning {

    private static final Set<SignatureAlgorithm> ADMITTED = EnumSet
            .of(SignatureAlgorithm.SHA256_WITH_RSA, SignatureAlgorithm.SHA384_WITH_RSA,
                    SignatureAlgorithm.SHA512_WITH_RSA, SignatureAlgorithm.SHA256_WITH_RSA_PSS,
                    SignatureAlgorithm.SHA384_WITH_RSA_PSS, SignatureAlgorithm.SHA512_WITH_RSA_PSS,
                    SignatureAlgorithm.SHA256_WITH_ECDSA, SignatureAlgorithm.SHA384_WITH_ECDSA,
                    SignatureAlgorithm.SHA512_WITH_ECDSA);

    /** The key algorithms of the {@link #ADMITTED} signature algorithms. */
    private static final Set<KeyAlgorithm> ADMITTED_KEY_ALGORITHMS = EnumSet.of(KeyAlgorithm.RSA, KeyAlgorithm.ECDSA);

    private PrehashedSigning() {
    }

    public static boolean admits(SignatureAlgorithm algorithm) {
        return algorithm != null && ADMITTED.contains(algorithm);
    }

    /**
     * Whether a key of the algorithm can sign under an admitted signature algorithm, for callers that know the key but
     * not yet the signing attributes that pick the signature algorithm.
     */
    public static boolean admitsKeyAlgorithm(KeyAlgorithm keyAlgorithm) {
        return ADMITTED_KEY_ALGORITHMS.contains(keyAlgorithm);
    }

    /**
     * @throws IllegalArgumentException if the algorithm is outside the bound
     */
    public static DigestAlgorithm digestAlgorithm(SignatureAlgorithm algorithm) {
        if (!admits(algorithm)) {
            throw new IllegalArgumentException("Signature algorithm %s cannot sign a data digest"
                    .formatted(algorithm == null ? null : algorithm.getCode()));
        }
        return DigestAlgorithm.findByOid(algorithm.getDigestAlgorithmIdentifier().getAlgorithm().getId());
    }
}
