package com.otilm.core.cbom.pqc;

import com.otilm.api.model.core.cryptoasset.CryptographicAssetType;
import com.otilm.api.model.core.cryptoasset.PqcVerdict;
import com.otilm.core.model.cbom.CryptoAssetReferenceKind;
import java.util.List;
import java.util.UUID;
import java.util.stream.Collectors;

/**
 * What the elected payload references, with each target's stored verdict and the names of TLS offers. Reference roles
 * allow algorithms to inform keys, and keys to inform certificates.
 *
 * @param cipherSuites every suite the protocol records, labelled as {@code AssetReferences#suiteLabel} labels them
 * @param basis every target, with the verdict and the primitive it held when read -- everything the rules read of it --
 * in the order the sweep's staleness arm rebuilds it; null when nothing is referenced. Stored with the verdict, so a
 * target restamped since reads as a change
 */
public record PqcReferences(List<Reference> subjectKeys, List<Reference> signatureAlgorithms,
        List<Reference> suiteAlgorithms, List<Reference> keyAlgorithms, List<Reference> protocolAlgorithms,
        List<String> cipherSuites, List<TlsOffer> tlsOffers, String basis) {

    public static final PqcReferences NONE = PqcReferences.of(List.of(), List.of());

    public PqcReferences {
        subjectKeys = List.copyOf(subjectKeys);
        signatureAlgorithms = List.copyOf(signatureAlgorithms);
        suiteAlgorithms = List.copyOf(suiteAlgorithms);
        keyAlgorithms = List.copyOf(keyAlgorithms);
        protocolAlgorithms = List.copyOf(protocolAlgorithms);
        cipherSuites = List.copyOf(cipherSuites);
        tlsOffers = List.copyOf(tlsOffers);
    }

    public record TlsOffer(String name, String suite, boolean group) {
    }

    /**
     * @param target null when the reference named nothing that became an asset
     * @param targetType null when the target is gone
     * @param targetVerdict null when the target was never evaluated
     * @param targetPrimitive the target's CycloneDX primitive as stored, which tells a key exchange from a cipher
     */
    public record Reference(CryptoAssetReferenceKind kind, String ref, String suite, UUID target,
            CryptographicAssetType targetType, PqcVerdict targetVerdict, String targetRuleId, String targetPrimitive) {

        public Reference(CryptoAssetReferenceKind kind, String ref, String suite, UUID target,
                CryptographicAssetType targetType, PqcVerdict targetVerdict, String targetRuleId) {
            this(kind, ref, suite, target, targetType, targetVerdict, targetRuleId, null);
        }

        /** The expected target type has an applicable verdict. */
        public boolean resolved() {
            CryptographicAssetType expected = kind == CryptoAssetReferenceKind.SUBJECT_PUBLIC_KEY
                    ? CryptographicAssetType.RELATED_CRYPTO_MATERIAL
                    : CryptographicAssetType.ALGORITHM;
            return target != null && targetVerdict != null && targetVerdict != PqcVerdict.NOT_APPLICABLE
                    && targetType == expected;
        }
    }

    /** @param references in the order {@code CryptoAssetReferenceRepository#findElectedReferences} returns them */
    public static PqcReferences of(List<Reference> references, List<String> cipherSuites) {
        return of(references, cipherSuites, List.of());
    }

    static PqcReferences of(List<Reference> references, List<String> cipherSuites, List<TlsOffer> offers) {
        return new PqcReferences(ofKind(references, CryptoAssetReferenceKind.SUBJECT_PUBLIC_KEY),
                ofKind(references, CryptoAssetReferenceKind.SIGNATURE_ALGORITHM),
                ofKind(references, CryptoAssetReferenceKind.CIPHER_SUITE_ALGORITHM),
                ofKind(references, CryptoAssetReferenceKind.KEY_ALGORITHM),
                references
                        .stream()
                        .filter(reference -> reference.kind() == CryptoAssetReferenceKind.PROTOCOL_ALGORITHM
                                || reference.kind() == CryptoAssetReferenceKind.IKEV2_KEY_EXCHANGE)
                        .toList(),
                cipherSuites, offers, basisOf(references));
    }

    /**
     * The string {@code CryptoAssetRepository}'s staleness arm builds in SQL; the two must agree character for
     * character.
     */
    private static String basisOf(List<Reference> references) {
        if (references.isEmpty()) {
            return null;
        }
        return references
                .stream()
                .map(reference -> textOf(reference.target()) + ":" + textOf(reference.targetVerdict()) + ":"
                        + textOf(reference.targetRuleId()) + ":" + textOf(reference.targetPrimitive()))
                .collect(Collectors.joining(","));
    }

    private static String textOf(Object value) {
        if (value instanceof Enum<?> constant) {
            return constant.name();
        }
        return value == null ? "" : value.toString();
    }

    private static List<Reference> ofKind(List<Reference> references, CryptoAssetReferenceKind kind) {
        return references.stream().filter(reference -> reference.kind() == kind).toList();
    }
}
