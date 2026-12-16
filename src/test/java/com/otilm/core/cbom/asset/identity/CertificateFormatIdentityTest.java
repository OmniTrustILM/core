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
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import static org.assertj.core.api.Assertions.assertThat;

class CertificateFormatIdentityTest {

    private static final String DER_SHA_256 = "8c4430a164add2be452238a0a3e9b806e718ffc76d74aa9b13705a24e3193042";
    private static final String DER_SHA_384 = "c04500d1d9207da1b7aea9d7aa9556024d751ea9c7afb81e43ed76ceeb36e9fc69f68a14f77f975a876d5a116dd47bcd";
    private static final String DIFFERENT_SHA_256 = "baed73c6df013b88674032c7fbbc3146c3fd4fbe85a611dd2ac7104b38a59723";
    private static final String FINGERPRINT_PROPERTY = "cdx:crypto:fingerprint";
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private final AssetNormalizer normalizer = new AssetNormalizer(IdentityTables.load());
    private final CryptoAssetIdentity identity = new CryptoAssetIdentity(normalizer);
    private final CbomAssetExtractor extractor = new CbomAssetExtractor(identity);

    @ParameterizedTest(name = "standard component hash present: {0}")
    @ValueSource(booleans = {false, true})
    void sharesIdentity_whenCycloneDxFormatsAssertTheSameDerDigest(boolean includeComponentHash) throws Exception {
        // given
        JsonNode cycloneDx16 = loadFixture("1.6");
        JsonNode cycloneDx17 = loadFixture("1.7");
        if (includeComponentHash) {
            findCertificateComponent(cycloneDx16)
                    .putArray("hashes")
                    .addObject()
                    .put("alg", "SHA-256")
                    .put("content", DER_SHA_256);
        }

        // when
        CbomAssetExtractor.ExtractedAsset from16 = extractCertificate(cycloneDx16);
        CbomAssetExtractor.ExtractedAsset from17 = extractCertificate(cycloneDx17);

        // then
        assertThat(from16.reportedOccurrences()).isEqualTo(2);
        assertThat(from17.reportedOccurrences()).isEqualTo(2);
        assertThat(from16.identityKey()).isEqualTo(from17.identityKey());
    }

    @Test
    void sharesIdentity_whenEquivalentPropertiesRepeatWithoutExporterMetadata() throws Exception {
        // given
        ObjectNode document = loadFixture("1.6");
        document.remove("metadata");
        String repeatedFingerprint = " " + DER_SHA_256.toUpperCase(Locale.ROOT) + " ";
        findCertificateComponent(document)
                .withArray("properties")
                .addObject()
                .put("name", FINGERPRINT_PROPERTY)
                .put("value", repeatedFingerprint);
        JsonNode standardDocument = loadFixture("1.7");

        // when
        CbomAssetExtractor.ExtractedAsset fromProperty = extractCertificate(document);
        CbomAssetExtractor.ExtractedAsset fromStandard = extractCertificate(standardDocument);

        // then
        assertThat(fromProperty.identityKey()).isEqualTo(fromStandard.identityKey());
    }

    @Test
    void keepsIdentitiesSeparate_whenCertificatesShareSubjectAndPublicKeyButHaveDifferentFingerprints()
            throws Exception {
        // given
        JsonNode first = loadFixture("1.6");
        JsonNode second = first.deepCopy();
        findFingerprintProperty(findCertificateComponent(second)).put("value", DIFFERENT_SHA_256);

        // when
        CbomAssetExtractor.ExtractedAsset firstCertificate = extractCertificate(first);
        CbomAssetExtractor.ExtractedAsset secondCertificate = extractCertificate(second);

        // then
        assertThat(firstCertificate.identityKey()).isNotEqualTo(secondCertificate.identityKey());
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
    void usesDnComposite_whenPropertyValueIsMalformed(String malformedValue) throws Exception {
        // given
        ObjectNode certificate = findCertificateComponent(loadFixture("1.6"));
        findFingerprintProperty(certificate).set("value", MAPPER.readTree(malformedValue));

        // when
        CryptoAssetIdentity.Identity result = identity.of(certificate);

        // then
        assertThat(result.step()).isEqualTo("crt:dn-composite");
    }

    @Test
    void usesDnComposite_whenNoComponentPropertyHasTheExactFingerprintName() throws Exception {
        // given
        ObjectNode document = loadFixture("1.6");
        ObjectNode certificate = findCertificateComponent(document);
        String unsupportedPropertyName = "other:crypto:fingerprint";
        findFingerprintProperty(certificate).put("name", unsupportedPropertyName);
        document.putArray("properties").addObject().put("name", FINGERPRINT_PROPERTY).put("value", DER_SHA_256);

        // when
        CbomAssetExtractor.ExtractedAsset result = extractCertificate(document);

        // then
        assertThat(result.chainStep()).isEqualTo("crt:dn-composite");
    }

    @Test
    void usesAlgorithmIdentity_whenNonCertificateSuppliesTheFingerprintProperty() throws Exception {
        // given
        ObjectNode component = findCertificateComponent(loadFixture("1.6"));
        ((ObjectNode) component.path("cryptoProperties")).put("assetType", "algorithm");

        // when
        CryptoAssetIdentity.Identity result = identity.of(component);

        // then
        assertThat(result.step()).isEqualTo("alg:name");
    }

    @Test
    void usesDnComposite_whenFingerprintPropertiesContradictEachOther() throws Exception {
        // given
        ObjectNode certificate = findCertificateComponent(loadFixture("1.6"));
        certificate
                .withArray("properties")
                .addObject()
                .put("name", FINGERPRINT_PROPERTY)
                .put("value", DIFFERENT_SHA_256);

        // when
        CryptoAssetIdentity.Identity result = identity.of(certificate);

        // then
        assertThat(result.step()).isEqualTo("crt:dn-composite");
    }

    @Test
    void usesStandardFingerprint_whenPropertyDisagreesWithItsSha256() throws Exception {
        // given
        ObjectNode standardCertificate = findCertificateComponent(loadFixture("1.7"));
        ObjectNode certificate = standardCertificate.deepCopy();
        findFingerprintProperty(certificate).put("value", DIFFERENT_SHA_256);
        String standardDigest = "sha-256:" + DER_SHA_256;
        String standardIdentity = identity.of(standardCertificate).key();

        // when
        List<String> claims = CertificateDigests
                .claimed(certificate, certificate.path("cryptoProperties").path("certificateProperties"));
        CryptoAssetIdentity.Identity result = identity.of(certificate);

        // then
        assertThat(claims).containsExactly(standardDigest);
        assertThat(result.key()).isEqualTo(standardIdentity);
    }

    @Test
    void usesSerialAndIssuer_whenStandardSha256IsRefutedDespiteTheProperty() throws Exception {
        // given
        ObjectNode certificate = findCertificateComponent(loadFixture("1.7"));
        findFingerprintProperty(certificate).put("value", DIFFERENT_SHA_256);
        Set<String> refuted = Set.of("sha-256:" + DER_SHA_256);

        // when
        CryptoAssetIdentity.Identity result = identity.of(certificate, DocumentScope.none(), refuted);

        // then
        assertThat(result.step()).isEqualTo("crt:serial+issuer");
        assertThat(result.guard()).isEqualTo(CryptoAssetIdentityGuard.REFUTED_CERTIFICATE_DIGEST);
    }

    @Test
    void usesComponentSha384_whenBothItAndTheNamespacedSha256AreEligible() throws Exception {
        // given
        ObjectNode certificate = findCertificateComponent(loadFixture("1.6"));
        certificate.putArray("hashes").addObject().put("alg", "SHA-384").put("content", DER_SHA_384);

        // when
        CryptoAssetIdentity.Identity result = identity.of(certificate);

        // then
        assertThat(result.step()).isEqualTo("crt:component-hash");
        assertThat(result.preImage()).endsWith("|sha-384:" + DER_SHA_384);
    }

    @Test
    void usesNamespacedSha256_whenTheOnlyStandardDigestIsRefutedSha384() throws Exception {
        // given
        ObjectNode propertyOnlyCertificate = findCertificateComponent(loadFixture("1.6"));
        ObjectNode certificate = propertyOnlyCertificate.deepCopy();
        certificate.putArray("hashes").addObject().put("alg", "SHA-384").put("content", DER_SHA_384);
        Set<String> refuted = Set.of("sha-384:" + DER_SHA_384);
        String propertyIdentity = identity.of(propertyOnlyCertificate).key();

        // when
        CryptoAssetIdentity.Identity result = identity.of(certificate, DocumentScope.none(), refuted);

        // then
        assertThat(result.step()).isEqualTo("crt:fingerprint");
        assertThat(result.key()).isEqualTo(propertyIdentity);
        assertThat(result.guard()).isEqualTo(CryptoAssetIdentityGuard.REFUTED_CERTIFICATE_DIGEST);
    }

    @ParameterizedTest(name = "secondary SHA-384 refuted: {0}")
    @CsvSource({"false,crt:component-hash", "true,crt:dn-composite"})
    void ignoresNamespacedSha256_whenStandardComponentSha256ClaimsContradict(boolean refuteSecondaryHash,
            String expectedStep) throws Exception {
        // given
        ObjectNode certificate = findCertificateComponent(loadFixture("1.6"));
        var hashes = certificate.putArray("hashes");
        hashes.addObject().put("alg", "SHA-256").put("content", DER_SHA_256);
        hashes.addObject().put("alg", "SHA256").put("content", DIFFERENT_SHA_256);
        String secondaryDigest = "a".repeat(96);
        hashes.addObject().put("alg", "SHA-384").put("content", secondaryDigest);
        Set<String> refuted = refuteSecondaryHash ? Set.of("sha-384:" + secondaryDigest) : Set.of();

        // when
        CryptoAssetIdentity.Identity result = identity.of(certificate, DocumentScope.none(), refuted);

        // then
        assertThat(result.step()).isEqualTo(expectedStep);
    }

    @ParameterizedTest(name = "refutation across two documents: {0}")
    @ValueSource(booleans = {false, true})
    void refutesNamespacedSha256_whenTheSameDigestDescribesDifferentSubjects(boolean acrossDocuments) throws Exception {
        // given
        ObjectNode first = loadFixture("1.6");
        ObjectNode second = first.deepCopy();
        ObjectNode firstCertificate = findCertificateComponent(first);
        ObjectNode secondCertificate = findCertificateComponent(second);
        ObjectNode certificateProperties = (ObjectNode) secondCertificate
                .path("cryptoProperties")
                .path("certificateProperties");
        String differentSubject = "CN=other.example";
        certificateProperties.put("subjectName", differentSubject);
        secondCertificate.put("bom-ref", "other-cert");
        ObjectNode together = first.deepCopy();
        together.withArray("components").add(secondCertificate);
        String digestToRefute = "sha-256:" + DER_SHA_256;
        DocumentScope scope = acrossDocuments ? DocumentScope.none() : DocumentScope.of(together, normalizer);
        Set<String> batchRefuted = acrossDocuments
                ? DocumentScope.refutedAcross(List.of(first, second), normalizer)
                : Set.of();

        // when
        CryptoAssetIdentity.Identity left = identity.of(firstCertificate, scope, batchRefuted);
        CryptoAssetIdentity.Identity right = identity.of(secondCertificate, scope, batchRefuted);

        // then
        assertThat(acrossDocuments ? batchRefuted : scope.refutedCertificateDigests()).containsExactly(digestToRefute);
        assertThat(left.guard()).isEqualTo(CryptoAssetIdentityGuard.REFUTED_CERTIFICATE_DIGEST);
        assertThat(right.guard()).isEqualTo(CryptoAssetIdentityGuard.REFUTED_CERTIFICATE_DIGEST);
        assertThat(left.key()).isNotEqualTo(right.key());
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static ObjectNode findCertificateComponent(JsonNode document) {
        for (JsonNode component : document.path("components")) {
            if ("certificate".equals(component.path("cryptoProperties").path("assetType").asText())) {
                return (ObjectNode) component;
            }
        }
        throw new IllegalArgumentException("Expected a certificate component");
    }

    private static ObjectNode findFingerprintProperty(ObjectNode certificate) {
        for (JsonNode property : certificate.path("properties")) {
            if (FINGERPRINT_PROPERTY.equals(property.path("name").textValue())) {
                return (ObjectNode) property;
            }
        }
        throw new IllegalArgumentException("Expected a certificate fingerprint property");
    }

    private static ObjectNode loadFixture(String version) throws IOException {
        String resource = "/cbom/certificate-identity/cdxgen-" + version + ".cdx.json";
        try (InputStream input = Objects
                .requireNonNull(CertificateFormatIdentityTest.class.getResourceAsStream(resource), resource)) {
            return (ObjectNode) MAPPER.readTree(input);
        }
    }

    private CbomAssetExtractor.ExtractedAsset extractCertificate(JsonNode document) {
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
