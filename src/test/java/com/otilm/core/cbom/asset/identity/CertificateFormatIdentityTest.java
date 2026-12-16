package com.otilm.core.cbom.asset.identity;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.otilm.core.model.cbom.CryptoAssetIdentityGuard;
import java.io.IOException;
import java.io.InputStream;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.assertj.core.api.Assertions.assertThat;

class CertificateFormatIdentityTest {

    private static final String DER_SHA_256 = "8c4430a164add2be452238a0a3e9b806e718ffc76d74aa9b13705a24e3193042";
    private static final String DIFFERENT_SHA_256 = "baed73c6df013b88674032c7fbbc3146c3fd4fbe85a611dd2ac7104b38a59723";
    private static final String FINGERPRINT_PROPERTY = "cdx:crypto:fingerprint";
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private final AssetNormalizer normalizer = new AssetNormalizer(IdentityTables.load());
    private final CryptoAssetIdentity identity = new CryptoAssetIdentity(normalizer);
    private final CbomAssetExtractor extractor = new CbomAssetExtractor(identity);

    @Test
    void theSameCertificateHasOneIdentityAcrossCycloneDxFormats() throws IOException {
        JsonNode cycloneDx16 = fixture("1.6");
        JsonNode cycloneDx17 = fixture("1.7");

        CbomAssetExtractor.ExtractedAsset from16 = certificate(cycloneDx16);
        CbomAssetExtractor.ExtractedAsset from17 = certificate(cycloneDx17);
        assertThat(from16.reportedOccurrences()).isEqualTo(2);
        assertThat(from17.reportedOccurrences()).isEqualTo(2);

        JsonNode componentHashControl = cycloneDx16.deepCopy();
        component(componentHashControl)
                .putArray("hashes")
                .addObject()
                .put("alg", "SHA-256")
                .put("content", DER_SHA_256);
        assertThat(certificate(componentHashControl).identityKey()).isEqualTo(from17.identityKey());

        assertThat(from16.identityKey())
                .as("CycloneDX 1.6 and 1.7 use one certificate identity for matching DER SHA-256")
                .isEqualTo(from17.identityKey());
    }

    @Test
    void acceptsRepeatedEquivalentValuesWithoutExporterMetadata() throws IOException {
        ObjectNode document = (ObjectNode) fixture("1.6");
        document.remove("metadata");
        ObjectNode certificate = component(document);
        certificate
                .withArray("properties")
                .addObject()
                .put("name", FINGERPRINT_PROPERTY)
                .put("value", " " + DER_SHA_256.toUpperCase(Locale.ROOT) + " ");

        assertThat(certificate(document).identityKey()).isEqualTo(certificate(fixture("1.7")).identityKey());
    }

    @Test
    void differentFingerprintsKeepCertificatesWithTheSameSubjectAndPublicKeyApart() throws IOException {
        JsonNode first = fixture("1.6");
        JsonNode second = first.deepCopy();
        property(component(second)).put("value", DIFFERENT_SHA_256);

        assertThat(certificate(first).identityKey()).isNotEqualTo(certificate(second).identityKey());
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "true",
            "42",
            "null",
            "[]",
            "\"\"",
            "\"abcd\"",
            "\"sha256:" + DER_SHA_256 + "\"",
            "\"8g4430a164add2be452238a0a3e9b806e718ffc76d74aa9b13705a24e3193042\""})
    void malformedPropertyValuesLeaveTheExistingIdentityInPlace(String value) throws IOException {
        ObjectNode certificate = component(fixture("1.6"));
        property(certificate).set("value", MAPPER.readTree(value));

        assertThat(identity.of(certificate).step()).isEqualTo("crt:dn-composite");
    }

    @Test
    void acceptsOnlyTheExactNameOnCertificateComponents() throws IOException {
        ObjectNode document = (ObjectNode) fixture("1.6");
        ObjectNode certificate = component(document);
        property(certificate).put("name", "other:crypto:fingerprint");
        document.putArray("properties").addObject().put("name", FINGERPRINT_PROPERTY).put("value", DER_SHA_256);

        assertThat(identity.of(certificate).step()).isEqualTo("crt:dn-composite");

        property(certificate, "other:crypto:fingerprint").put("name", FINGERPRINT_PROPERTY);
        ((ObjectNode) certificate.path("cryptoProperties")).put("assetType", "algorithm");
        assertThat(identity.of(certificate).step()).isEqualTo("alg:name");
    }

    @Test
    void refusesContradictoryProperties() throws IOException {
        ObjectNode certificate = component(fixture("1.6"));
        certificate
                .withArray("properties")
                .addObject()
                .put("name", FINGERPRINT_PROPERTY)
                .put("value", DIFFERENT_SHA_256);

        assertThat(identity.of(certificate).step()).isEqualTo("crt:dn-composite");
    }

    @Test
    void aConflictingPropertyCannotOverrideOrReplaceARefutedStandardFingerprint() throws IOException {
        ObjectNode certificate = component(fixture("1.7"));
        property(certificate).put("value", DIFFERENT_SHA_256);
        String standardDigest = "sha-256:" + DER_SHA_256;

        assertThat(CertificateDigests
                .claimed(certificate, certificate.path("cryptoProperties").path("certificateProperties")))
                .containsExactly(standardDigest);
        assertThat(identity.of(certificate).key()).isEqualTo(identity.of(component(fixture("1.7"))).key());
        var fallback = identity.of(certificate, DocumentScope.none(), Set.of(standardDigest));
        assertThat(fallback.step()).isEqualTo("crt:serial+issuer");
        assertThat(fallback.guard()).isEqualTo(CryptoAssetIdentityGuard.REFUTED_CERTIFICATE_DIGEST);
    }

    @Test
    void aPropertyCannotRestoreAContradictedStandardComponentHash() throws IOException {
        ObjectNode certificate = component(fixture("1.6"));
        var hashes = certificate.putArray("hashes");
        hashes.addObject().put("alg", "SHA-256").put("content", DER_SHA_256);
        hashes.addObject().put("alg", "SHA256").put("content", DIFFERENT_SHA_256);
        String secondaryDigest = "a".repeat(96);
        hashes.addObject().put("alg", "SHA-384").put("content", secondaryDigest);

        assertThat(identity.of(certificate).step()).isEqualTo("crt:component-hash");
        var fallback = identity.of(certificate, DocumentScope.none(), Set.of("sha-384:" + secondaryDigest));
        assertThat(fallback.step()).isEqualTo("crt:dn-composite");
    }

    @Test
    void aNamespacedDigestCanBeRefutedWithinADocumentOrAcrossABatch() throws IOException {
        JsonNode first = fixture("1.6");
        JsonNode second = first.deepCopy();
        ObjectNode certificateProperties = (ObjectNode) component(second)
                .path("cryptoProperties")
                .path("certificateProperties");
        certificateProperties.put("subjectName", "CN=other.example");
        component(second).put("bom-ref", "other-cert");
        String claim = "sha-256:" + DER_SHA_256;
        ObjectNode together = first.deepCopy();
        together.withArray("components").add(component(second));

        DocumentScope scope = DocumentScope.of(together, normalizer);
        Set<String> batchRefuted = DocumentScope.refutedAcross(List.of(first, second), normalizer);
        assertThat(scope.refutedCertificateDigests()).containsExactly(claim);
        assertThat(batchRefuted).containsExactly(claim);

        var left = identity.of(component(first), scope, Set.of());
        var right = identity.of(component(second), DocumentScope.none(), batchRefuted);
        assertThat(left.guard()).isEqualTo(CryptoAssetIdentityGuard.REFUTED_CERTIFICATE_DIGEST);
        assertThat(right.guard()).isEqualTo(CryptoAssetIdentityGuard.REFUTED_CERTIFICATE_DIGEST);
        assertThat(left.key()).isNotEqualTo(right.key());
    }

    private static ObjectNode component(JsonNode document) {
        for (JsonNode component : document.path("components")) {
            if ("certificate".equals(component.path("cryptoProperties").path("assetType").asText())) {
                return (ObjectNode) component;
            }
        }
        throw new IllegalArgumentException("Expected a certificate component");
    }

    private static ObjectNode property(ObjectNode certificate) {
        return property(certificate, FINGERPRINT_PROPERTY);
    }

    private static ObjectNode property(ObjectNode certificate, String name) {
        for (JsonNode property : certificate.path("properties")) {
            if (name.equals(property.path("name").textValue())) {
                return (ObjectNode) property;
            }
        }
        throw new IllegalArgumentException("Expected a certificate fingerprint property");
    }

    private static JsonNode fixture(String version) throws IOException {
        String resource = "/cbom/certificate-identity/cdxgen-" + version + ".cdx.json";
        try (InputStream input = Objects
                .requireNonNull(CertificateFormatIdentityTest.class.getResourceAsStream(resource), resource)) {
            return MAPPER.readTree(input);
        }
    }

    private CbomAssetExtractor.ExtractedAsset certificate(JsonNode document) {
        var certificates = extractor
                .extract(document)
                .assets()
                .stream()
                .filter(asset -> "certificate".equals(asset.normalized().assetType()))
                .toList();
        assertThat(certificates).hasSize(1);
        return certificates.getFirst();
    }
}
