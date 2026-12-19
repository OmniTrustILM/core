package com.otilm.core.cbom.asset.identity;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.otilm.core.model.cbom.CryptoAssetReferenceKind;
import java.util.List;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.tuple;

class AssetReferencesTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    @Test
    void readsLegacyReferences_whenCertificateUsesDeprecatedFields() {
        assertThat(referencesOf(certificate("\"subjectPublicKeyRef\":\"k\",\"signatureAlgorithmRef\":\"s\"")))
                .extracting(AssetReferences.Reference::kind, AssetReferences.Reference::ref)
                .containsExactly(tuple(CryptoAssetReferenceKind.SUBJECT_PUBLIC_KEY, "k"),
                        tuple(CryptoAssetReferenceKind.SIGNATURE_ALGORITHM, "s"));
    }

    /**
     * One kind at a time: the 1.7 key entry replaces the 1.6 key field, and leaves the 1.6 signature field standing.
     */
    @Test
    void prefersTypedReferences_whenCertificateFieldsOverlap() {
        assertThat(referencesOf(certificate("\"subjectPublicKeyRef\":\"old\",\"signatureAlgorithmRef\":\"s\","
                + "\"relatedCryptographicAssets\":[{\"type\":\"PublicKey\",\"ref\":\"new\"}]")))
                .extracting(AssetReferences.Reference::kind, AssetReferences.Reference::ref)
                .containsExactly(tuple(CryptoAssetReferenceKind.SUBJECT_PUBLIC_KEY, "new"),
                        tuple(CryptoAssetReferenceKind.SIGNATURE_ALGORITHM, "s"));
        assertThat(referencesOf(certificate(
                "\"relatedCryptographicAssets\":[{\"type\":\"signature-algorithm\",\"ref\":\"sig\"},{\"type\":\"algorithm\",\"ref\":\"x\"}]")))
                .extracting(AssetReferences.Reference::kind, AssetReferences.Reference::ref)
                .containsExactly(tuple(CryptoAssetReferenceKind.SIGNATURE_ALGORITHM, "sig"));
    }

    @Test
    void usesGenericAlgorithmAsSignature_whenNoDedicatedReferenceExists() {
        // given
        var signatureRef = "sig";
        var publicKeyRef = "key";
        var certificate = certificate("""
                "relatedCryptographicAssets": [
                    {"type": "algorithm", "ref": "%s"},
                    {"type": "publicKey", "ref": "%s"}
                ]""".formatted(signatureRef, publicKeyRef));

        // when
        List<AssetReferences.Reference> references = referencesOf(certificate);

        // then
        assertThat(references)
                .extracting(AssetReferences.Reference::kind, AssetReferences.Reference::ref)
                .containsExactly(tuple(CryptoAssetReferenceKind.SUBJECT_PUBLIC_KEY, publicKeyRef),
                        tuple(CryptoAssetReferenceKind.SIGNATURE_ALGORITHM, signatureRef));
    }

    @Test
    void prefersLegacySignatureReference_whenGenericAlgorithmIsAlsoPresent() {
        // given
        var legacySignatureRef = "legacy";
        var genericAlgorithmRef = "generic";
        var certificate = certificate("""
                "signatureAlgorithmRef": "%s",
                "relatedCryptographicAssets": [{"type": "algorithm", "ref": "%s"}]"""
                .formatted(legacySignatureRef, genericAlgorithmRef));

        // when
        List<AssetReferences.Reference> references = referencesOf(certificate);

        // then
        assertThat(references)
                .extracting(AssetReferences.Reference::kind, AssetReferences.Reference::ref)
                .containsExactly(tuple(CryptoAssetReferenceKind.SIGNATURE_ALGORITHM, legacySignatureRef));
    }

    @Test
    void recordsAmbiguousSignatureReferences_whenOneOfTwoGenericAlgorithmsHasNoRef() {
        // given
        var signatureRef = "sig";
        var certificate = certificate("""
                "relatedCryptographicAssets": [
                    {"type": "algorithm", "ref": "%s"},
                    {"type": "algorithm"}
                ]""".formatted(signatureRef));

        // when
        List<AssetReferences.Reference> references = referencesOf(certificate);

        // then
        assertThat(references)
                .extracting(AssetReferences.Reference::kind, AssetReferences.Reference::ref)
                .containsExactly(tuple(CryptoAssetReferenceKind.SIGNATURE_ALGORITHM, signatureRef),
                        tuple(CryptoAssetReferenceKind.SIGNATURE_ALGORITHM, AssetReferences.UNUSABLE_REF));
    }

    /**
     * Counted the way the certificate tier's key slot counts: a typed entry states the kind whatever its ref looks
     * like, so the deprecated field is not consulted, and two entries stay ambiguous even when one ref is unusable.
     */
    @Test
    void honorsTypedKeySlots_whenReferencesAreUnusable() {
        assertThat(referencesOf(certificate(
                "\"relatedCryptographicAssets\":[{\"type\":\"publicKey\",\"ref\":\"k1\"},{\"type\":\"publicKey\",\"ref\":\"\"}]")))
                .extracting(AssetReferences.Reference::ref)
                .containsExactly("k1", AssetReferences.UNUSABLE_REF);
        assertThat(referencesOf(certificate(
                "\"subjectPublicKeyRef\":\"legacy\",\"relatedCryptographicAssets\":[{\"type\":\"publicKey\"}]")))
                .describedAs("the array stated the key, so the legacy field does not stand in for it")
                .isEmpty();
    }

    @Test
    void attributesAlgorithmsToFirstSuite_whenSuitesRepeatThem() {
        JsonNode protocol = component("{\"assetType\":\"protocol\",\"protocolProperties\":{\"cipherSuites\":["
                + "{\"identifiers\":[\"0x13\",\"0x01\"],\"algorithms\":[\"aes\",\"sha\"]},"
                + "{\"name\":\"LEGACY\",\"algorithms\":[\"sha\",\"rsa\"]},{\"algorithms\":[\"des\"]},{\"name\":\"EMPTY\"}]}}");

        assertThat(referencesOf(protocol))
                .extracting(AssetReferences.Reference::ref, AssetReferences.Reference::suite)
                .containsExactly(tuple("aes", "0x1301"), tuple("sha", "0x1301"), tuple("rsa", "LEGACY"),
                        tuple("des", "#3"));
    }

    @Test
    void returnsNoReferences_whenComponentHasNoUsableReference() {
        assertThat(referencesOf(certificate("\"subjectPublicKeyRef\":\"bad\\uD800\",\"signatureAlgorithmRef\":\" \"")))
                .isEmpty();
        assertThat(referencesOf(component("{\"assetType\":\"algorithm\",\"algorithmProperties\":{}}"))).isEmpty();
    }

    private static JsonNode certificate(String members) {
        return component("{\"assetType\":\"certificate\",\"certificateProperties\":{" + members + "}}");
    }

    @Test
    void mergesProtocolReferences_whenBothFormatsArePresent() {
        JsonNode legacy = component("""
                {"assetType":"protocol","protocolProperties":{"cryptoRefArray":["legacy","legacy"]}}
                """);
        JsonNode current = component(
                """
                        {"assetType":"protocol","relatedCryptoMaterialProperties":{"algorithmRef":"stray"},"protocolProperties":{"cryptoRefArray":["legacy","typed","legacy"],
                         "relatedCryptographicAssets":[{"type":"algorithm","ref":"typed"},{"type":"signatureAlgorithm","ref":"signature"},
                           {"type":"public-key","ref":"key"}],
                         "ikev2TransformTypes":{"ke":["kex","legacy"]}}}
                        """);

        assertThat(referencesOf(legacy))
                .containsExactly(
                        new AssetReferences.Reference(CryptoAssetReferenceKind.PROTOCOL_ALGORITHM, "legacy", null));
        assertThat(referencesOf(current))
                .containsExactly(
                        new AssetReferences.Reference(CryptoAssetReferenceKind.PROTOCOL_ALGORITHM, "typed", null),
                        new AssetReferences.Reference(CryptoAssetReferenceKind.PROTOCOL_ALGORITHM, "signature", null),
                        new AssetReferences.Reference(CryptoAssetReferenceKind.PROTOCOL_ALGORITHM, "legacy", null),
                        new AssetReferences.Reference(CryptoAssetReferenceKind.IKEV2_KEY_EXCHANGE, "kex", null),
                        new AssetReferences.Reference(CryptoAssetReferenceKind.IKEV2_KEY_EXCHANGE, "legacy", null));
    }

    @Test
    void readsStructuredAlgorithmReferences_whenTransformIsIkev2KeyExchange() {
        // given
        JsonNode protocol = component("""
                {"assetType":"protocol","protocolProperties":{"type":"ike","version":"2",
                 "ikev2TransformTypes":{"ke":[{"algorithm":"kex"},{"group":31},{"algorithm":"kex"}]}}}
                """);

        // when
        List<AssetReferences.Reference> references = referencesOf(protocol);

        // then
        assertThat(references)
                .containsExactly(
                        new AssetReferences.Reference(CryptoAssetReferenceKind.IKEV2_KEY_EXCHANGE, "kex", null));
    }

    @Test
    void ignoresStructuredAlgorithmReferences_whenProtocolUsesLegacyArray() {
        // given
        JsonNode protocol = component("""
                {"assetType":"protocol","protocolProperties":{"type":"ike","version":"2",
                 "cryptoRefArray":["legacy",{"algorithm":"ignored"}]}}
                """);

        // when
        List<AssetReferences.Reference> references = referencesOf(protocol);

        // then
        assertThat(references)
                .containsExactly(
                        new AssetReferences.Reference(CryptoAssetReferenceKind.PROTOCOL_ALGORITHM, "legacy", null));
    }

    private static List<AssetReferences.Reference> referencesOf(JsonNode component) {
        return AssetReferences.of(component, component.path("cryptoProperties").path("assetType").asText());
    }

    private static JsonNode component(String cryptoProperties) {
        try {
            return MAPPER.readTree("{\"type\":\"cryptographic-asset\",\"cryptoProperties\":" + cryptoProperties + "}");
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }
}
