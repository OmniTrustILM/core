package com.otilm.core.cbom.asset.identity;

import com.fasterxml.jackson.databind.JsonNode;
import com.otilm.core.model.cbom.CryptoAssetReferenceKind;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;

/**
 * The document-internal references a certificate, key or protocol makes to the components its PQC verdict is read from:
 * the certified key and signing algorithm, a key's algorithm, and a protocol's algorithms. A bom-ref names a component
 * only within its document, so these are resolved at ingest.
 *
 * <p>
 * For singular certificate and key roles, a role-specific 1.7 {@code relatedCryptographicAssets} entry takes precedence
 * over the deprecated 1.6 field. Multiple entries for a singular role are recorded as ambiguous. Protocols collect
 * algorithms from both forms.
 *
 * <p>
 * A reference with no UTF-8 encoding is dropped rather than refusing the component: it cannot be stored, and the
 * component's own row does not depend on it.
 */
public final class AssetReferences {

    private static final String ALGORITHM = "algorithm";

    private static final String PUBLIC_KEY = "publickey";

    private static final String SIGNATURE_ALGORITHM = "signaturealgorithm";

    private AssetReferences() {
    }

    /**
     * @param suite the cipher suite that named the algorithm, as {@link #suiteLabel} spells it; null outside cipher
     * suites
     */
    public record Reference(CryptoAssetReferenceKind kind, String ref, String suite) {
    }

    /** The references the component makes, in document order; empty for every other asset type. */
    static List<Reference> of(JsonNode component, String assetType) {
        JsonNode properties = component.path("cryptoProperties");
        return switch (assetType) {
            case CbomNames.ASSET_TYPE_CERTIFICATE -> certificateRefs(properties.path("certificateProperties"));
            case CbomNames.ASSET_TYPE_RELATED_CRYPTO_MATERIAL ->
                singularRefs(properties.path("relatedCryptoMaterialProperties"), ALGORITHM, "algorithmRef")
                        .stream()
                        .map(ref -> new Reference(CryptoAssetReferenceKind.KEY_ALGORITHM, ref, null))
                        .toList();
            case CbomNames.ASSET_TYPE_PROTOCOL -> protocolRefs(properties.path("protocolProperties"));
            default -> List.of();
        };
    }

    private static List<Reference> certificateRefs(JsonNode certificate) {
        List<Reference> references = new ArrayList<>();
        singularRefs(certificate, PUBLIC_KEY, "subjectPublicKeyRef")
                .forEach(ref -> references.add(new Reference(CryptoAssetReferenceKind.SUBJECT_PUBLIC_KEY, ref, null)));
        singularRefs(certificate, SIGNATURE_ALGORITHM, "signatureAlgorithmRef")
                .forEach(ref -> references.add(new Reference(CryptoAssetReferenceKind.SIGNATURE_ALGORITHM, ref, null)));
        return List.copyOf(references);
    }

    /**
     * How a suite is named in evidence: its IANA code when the identifiers yield one, else its name as written, else
     * its one-based position.
     */
    public static String suiteLabel(JsonNode suite, int index) {
        String code = CipherSuites.code(suite.get("identifiers"));
        if (code != null) {
            return "0x" + code;
        }
        return textOf(suite.get("name")).orElse("#" + (index + 1));
    }

    /**
     * Every role-specific entry counts, whatever its ref looks like. As with the certificate tier's key slot, once the
     * array states the role, the 1.6 field is not consulted, and two entries are ambiguous. One entry with no usable
     * ref leaves the kind unrecorded; among several, it is kept as {@link #UNUSABLE_REF} so the count still reads as
     * ambiguous rather than letting a sibling stand in for the whole kind. The CycloneDX 1.7 certificate example uses
     * the generic {@code algorithm} type for its signature. That type does not say what role the algorithm has, so a
     * dedicated signature reference takes precedence.
     */
    private static List<String> singularRefs(JsonNode properties, String relatedType, String legacyField) {
        JsonNode related = properties.get("relatedCryptographicAssets");
        List<Optional<String>> typed = relatedRefsOfTypes(related, Set.of(relatedType));
        if (typed.isEmpty()) {
            Optional<String> legacy = textOf(properties.get(legacyField));
            if (legacy.isPresent()) {
                return List.of(legacy.get());
            }
            if (SIGNATURE_ALGORITHM.equals(relatedType)) {
                typed = relatedRefsOfTypes(related, Set.of(ALGORITHM));
            }
        }
        if (typed.size() == 1) {
            return typed.get(0).map(List::of).orElse(List.of());
        }
        return typed.stream().map(ref -> ref.orElse(UNUSABLE_REF)).toList();
    }

    private static List<Optional<String>> relatedRefsOfTypes(JsonNode related, Set<String> relatedTypes) {
        List<Optional<String>> typed = new ArrayList<>();
        if (related != null && related.isArray()) {
            for (JsonNode entry : related) {
                JsonNode type = entry.isObject() ? entry.get("type") : null;
                if (type != null && type.isTextual() && relatedTypes.contains(AsciiText.lookupKey(type.textValue()))) {
                    typed.add(textOf(entry.get("ref")));
                }
            }
        }
        return typed;
    }

    /** Stands in for a typed entry whose ref is missing, blank or unstorable, among several of its kind. */
    static final String UNUSABLE_REF = "(an entry with no usable bom-ref)";

    private static List<Reference> protocolRefs(JsonNode protocol) {
        List<Reference> references = new ArrayList<>(cipherSuiteRefs(protocol));
        relatedRefsOfTypes(protocol.get("relatedCryptographicAssets"), Set.of(ALGORITHM, SIGNATURE_ALGORITHM))
                .stream()
                .map(ref -> ref.orElse(UNUSABLE_REF))
                .forEach(ref -> references.add(new Reference(CryptoAssetReferenceKind.PROTOCOL_ALGORITHM, ref, null)));
        appendRefs(references, protocol.path("cryptoRefArray"), CryptoAssetReferenceKind.PROTOCOL_ALGORITHM);
        appendRefs(references, protocol.path("ikev2TransformTypes").path("ke"),
                CryptoAssetReferenceKind.IKEV2_KEY_EXCHANGE);
        return references.stream().distinct().toList();
    }

    private static void appendRefs(List<Reference> references, JsonNode array, CryptoAssetReferenceKind kind) {
        if (array.isArray()) {
            for (JsonNode node : array) {
                JsonNode reference = kind == CryptoAssetReferenceKind.IKEV2_KEY_EXCHANGE && node.isObject()
                        ? node.get("algorithm")
                        : node;
                textOf(reference).ifPresent(ref -> references.add(new Reference(kind, ref, null)));
            }
        }
    }

    /** One reference per distinct algorithm, attributed to the first suite that names it. */
    private static List<Reference> cipherSuiteRefs(JsonNode protocol) {
        JsonNode suites = protocol == null ? null : protocol.get("cipherSuites");
        if (suites == null || !suites.isArray()) {
            return List.of();
        }
        List<Reference> references = new ArrayList<>();
        Set<String> seen = new LinkedHashSet<>();
        for (int i = 0; i < suites.size(); i++) {
            JsonNode suite = suites.get(i);
            JsonNode algorithms = suite.isObject() ? suite.get("algorithms") : null;
            if (algorithms == null || !algorithms.isArray()) {
                continue;
            }
            String label = suiteLabel(suite, i);
            for (JsonNode algorithm : algorithms) {
                textOf(algorithm)
                        .filter(seen::add)
                        .ifPresent(ref -> references
                                .add(new Reference(CryptoAssetReferenceKind.CIPHER_SUITE_ALGORITHM, ref, label)));
            }
        }
        return List.copyOf(references);
    }

    private static Optional<String> textOf(JsonNode node) {
        if (node == null || !node.isTextual() || AsciiText.isBlank(node.textValue())) {
            return Optional.empty();
        }
        try {
            IdentityDigests.requireWellFormedUnicode(node.textValue());
            return Optional.of(node.textValue());
        } catch (IllegalArgumentException e) {
            return Optional.empty();
        }
    }
}
