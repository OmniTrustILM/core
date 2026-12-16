package com.otilm.core.cbom.asset.identity;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.util.List;
import java.util.stream.IntStream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.assertj.core.api.Assertions.assertThat;

class OccurrenceSearchProjectionTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final CbomAssetExtractor EXTRACTOR = new CbomAssetExtractor(
            new CryptoAssetIdentity(new AssetNormalizer(IdentityTables.load())));

    @ParameterizedTest
    @ValueSource(strings = {"1.6", "1.7"})
    void projectsObservedEndpoints_whenProducerHasNoExtensions(String specVersion) throws Exception {
        // given
        JsonNode document = MAPPER.readTree("""
                {
                    "bomFormat":"CycloneDX","specVersion":"%s",
                    "metadata":{"component":{"type":"application","name":"orders-app"},
                        "tools":{"components":[{"type":"application","name":"independent-exporter"}]},
                        "properties":[{"name":"unfamiliar:producer:host","value":"invalid-host.test"}]},
                    "services":[
                        {"name":"checkout-tls","endpoints":["tcp://listener.test:8443"]},
                        {"name":"reporting","endpoints":["https://reports.test:9443/API"]},
                        {"name":"unrelated-service","endpoints":["tcp://elsewhere.test:10443"]}
                    ],
                    "components":[
                        {"type":"cryptographic-asset","bom-ref":"test-algorithm","name":"certificate.test",
                         "cryptoProperties":{"assetType":"algorithm"},
                         "evidence":{"occurrences":[
                            {"location":"tcp://listener.test:8443", "additionalContext":"private producer text"},
                            {"location":"https://reports.test:9443/API"},
                            {"location":"tcp://another-listener.test:12443"},
                            {"location":"tcp://default-port.test"},
                            {"location":"file://server.test:6443/location"},
                            {"location":"file:///var/config/detection.pem"}
                         ]}}
                    ]
                }
                """.formatted(specVersion));

        // when
        CbomAssetExtractor.ExtractedAsset extracted = EXTRACTOR.extract(document).assets().getFirst();

        // then
        assertThat(extracted.application()).isEqualTo("orders-app");
        assertThat(extracted.searchOccurrences())
                .containsExactly(
                        new OccurrenceSearchProjection.Observation(0, "test-algorithm", 0, "tcp://listener.test:8443",
                                null, "checkout-tls", 8443),
                        new OccurrenceSearchProjection.Observation(1, "test-algorithm", 1,
                                "https://reports.test:9443/API", null, "reporting", 9443),
                        new OccurrenceSearchProjection.Observation(2, "test-algorithm", 2,
                                "tcp://another-listener.test:12443", null, null, 12443));
        assertThat(extracted.evidence().getFirst()).doesNotContainKey("additionalContext");
    }

    @Test
    void projectsLensFacts_whenStructuredEvidenceMatches() throws Exception {
        // given
        var document = lensDocument("build-host.test", true);

        // when
        CbomAssetExtractor.ExtractedAsset extracted = EXTRACTOR.extract(document).assets().getFirst();

        // then
        assertThat(extracted.application()).isNull();
        assertThat(extracted.searchOccurrences())
                .containsExactly(
                        new OccurrenceSearchProjection.Observation(0, "asset", 0, "tcp://endpoint.test:8443",
                                "build-host.test", "listener-tls", 8443),
                        new OccurrenceSearchProjection.Observation(1, "asset", 1, "file:///leaf.pem", "build-host.test",
                                null, null),
                        new OccurrenceSearchProjection.Observation(2, "asset", 2, "tcp://endpoint.test:9443", null,
                                null, 9443),
                        new OccurrenceSearchProjection.Observation(3, "asset", 3, "tcp://endpoint.test:8443", null,
                                null, 8443));
    }

    @Test
    void projectsReferencedService_whenLensDeclaresNoSourceIds() throws Exception {
        // given
        ObjectNode document = lensDocument("build-host.test", true);
        ((ObjectNode) document.path("metadata")).remove("properties");

        // when
        CbomAssetExtractor.ExtractedAsset extracted = EXTRACTOR.extract(document).assets().getFirst();

        // then
        assertThat(extracted.searchOccurrences())
                .containsExactly(
                        new OccurrenceSearchProjection.Observation(0, "asset", 0, "tcp://endpoint.test:8443", null,
                                "listener-tls", 8443),
                        new OccurrenceSearchProjection.Observation(2, "asset", 2, "tcp://endpoint.test:9443", null,
                                null, 9443),
                        new OccurrenceSearchProjection.Observation(3, "asset", 3, "tcp://endpoint.test:8443", null,
                                null, 8443));
    }

    @Test
    void projectsMatchingHosts_whenLensDeclaresMultipleSourceIds() throws Exception {
        // given
        ObjectNode document = lensDocument("Build-Host.test", true);
        var properties = (ArrayNode) document.path("metadata").path("properties");
        properties.addObject().put("name", "cbom-lens:source:id").put("value", "BUILD-HOST.TEST");
        properties.addObject().put("name", "cbom-lens:source:id").put("value", "worker-b.test");
        var occurrences = (ArrayNode) document.path("components").get(0).path("evidence").path("occurrences");
        ((ObjectNode) occurrences.get(1)).put("additionalContext", """
                {"origin":{"kind":"file","source":"WORKER-B.test"}}
                """);

        // when
        CbomAssetExtractor.ExtractedAsset extracted = EXTRACTOR.extract(document).assets().getFirst();

        // then
        assertThat(extracted.searchOccurrences())
                .extracting(OccurrenceSearchProjection.Observation::producerHost)
                .containsExactly("Build-Host.test", "worker-b.test", null, null);
    }

    @Test
    void omitsAmbiguousFacts_whenProducerMetadataIsUnfamiliar() throws Exception {
        // given
        var document = lensDocument("build-host.test", false);

        // when
        CbomAssetExtractor.ExtractedAsset extracted = EXTRACTOR.extract(document).assets().getFirst();

        // then
        assertThat(extracted.application()).isNull();
        assertThat(extracted.searchOccurrences()).hasSize(3).allSatisfy(observation -> {
            assertThat(observation.producerHost()).isNull();
            assertThat(observation.service()).isNull();
        });
        assertThat(extracted.reportedOccurrences()).isEqualTo(4);
    }

    @Test
    void omitsSearchFacts_whenOptionalMetadataIsInvalid() throws Exception {
        // given
        JsonNode document = MAPPER.readTree("""
                {"metadata":{"component":{"type":"application","name":"ignored"},
                  "properties":[{"name":"unknown:observation:v1","value":"arbitrary"}]},
                  "components":[{"type":"cryptographic-asset","name":"known-asset",
                    "cryptoProperties":{"assetType":"algorithm"}}]}
                """);
        ((ObjectNode) document.path("metadata").path("component")).put("name", "a\0b");

        // when
        CbomAssetExtractor.ExtractedAsset extracted = EXTRACTOR.extract(document).assets().getFirst();

        // then
        assertThat(extracted.componentName()).isEqualTo("known-asset");
        assertThat(extracted.application()).isNull();
        assertThat(extracted.searchOccurrences()).isEmpty();
    }

    @Test
    void preservesOccurrencePointers_whenEvidenceIsCappedAndCoalesced() throws Exception {
        // given
        var document = (ObjectNode) MAPPER.readTree("""
                {"components":[
                  {"type":"cryptographic-asset","name":"AES-256-GCM","bom-ref":"first",
                   "cryptoProperties":{"assetType":"algorithm"},
                   "evidence":{"occurrences":[{"location":"tcp://endpoint.test:8443"}]}},
                  {"type":"cryptographic-asset","name":"AES-256-GCM","bom-ref":"second",
                   "cryptoProperties":{"assetType":"algorithm"}}
                ]}
                """);
        var occurrences = ((ObjectNode) document.path("components").get(1))
                .putObject("evidence")
                .putArray("occurrences");
        occurrences.addNull();
        IntStream
                .range(0, 51)
                .forEach(index -> occurrences.addObject().put("location", "tcp://endpoint.test:" + (9000 + index)));

        // when
        List<CbomAssetExtractor.ExtractedAsset> assets = EXTRACTOR.extract(document).assets();
        CbomAssetExtractor.ExtractedAsset coalesced = CbomAssetExtractor.ExtractedAsset
                .coalesceByIdentity(assets, asset -> 0)
                .getFirst();
        List<OccurrenceSearchProjection.Observation> search = coalesced.searchOccurrences();

        // then
        assertThat(search).hasSize(52);
        assertThat(search.get(1))
                .isEqualTo(new OccurrenceSearchProjection.Observation(1, "second", 1, "tcp://endpoint.test:9000", null,
                        null, 9000));
        assertThat(search.get(50).withinEvidence(50).evidenceIndex()).isNull();
        assertThat(search.getLast())
                .isEqualTo(new OccurrenceSearchProjection.Observation(null, "second", 51, "tcp://endpoint.test:9050",
                        null, null, 9050));
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 3})
    void boundsProjectedObservations_whenComponentReachesTheLimit(int extra) {
        // given
        int limit = OccurrenceSearchProjection.MAX_INDEXED_OBSERVATIONS;
        ObjectNode document = MAPPER.createObjectNode();
        var components = document.putArray("components");
        appendAlgorithm(components.addObject(), "first", limit + extra);

        // when
        CbomAssetExtractor.ExtractedAsset extracted = EXTRACTOR.extract(document).assets().getFirst();

        // then
        assertThat(extracted.reportedOccurrences()).isEqualTo(limit + extra);
        int collected = limit + Math.min(extra, 1);
        assertThat(extracted.searchOccurrences()).hasSize(collected);
        assertThat(extracted.searchOccurrences().getLast().occurrenceIndex()).isEqualTo(collected - 1);
    }

    @Test
    void preservesDocumentOrder_whenCoalescingBeyondTheLimit() {
        // given
        int limit = OccurrenceSearchProjection.MAX_INDEXED_OBSERVATIONS;
        int firstCount = limit / 2;
        ObjectNode document = MAPPER.createObjectNode();
        var components = document.putArray("components");
        appendAlgorithm(components.addObject(), "first", firstCount);
        appendAlgorithm(components.addObject(), "second", limit);
        appendAlgorithm(components.addObject(), "third", 2);

        // when
        List<CbomAssetExtractor.ExtractedAsset> assets = EXTRACTOR.extract(document).assets();
        CbomAssetExtractor.ExtractedAsset coalesced = CbomAssetExtractor.ExtractedAsset
                .coalesceByIdentity(assets, asset -> 0)
                .getFirst();

        // then
        assertThat(coalesced.reportedOccurrences()).isEqualTo(firstCount + limit + 2);
        List<OccurrenceSearchProjection.Observation> search = coalesced.searchOccurrences();
        assertThat(search).hasSize(limit + 1);
        assertThat(search.get(firstCount - 1).componentRef()).isEqualTo("first");
        assertThat(search.get(firstCount).componentRef()).isEqualTo("second");
        assertThat(search.getLast().componentRef()).isEqualTo("second");
        assertThat(search.getLast().occurrenceIndex()).isEqualTo(limit - firstCount);
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static void appendAlgorithm(ObjectNode component, String ref, int occurrences) {
        component.put("type", "cryptographic-asset").put("name", "AES-256-GCM").put("bom-ref", ref);
        component.putObject("cryptoProperties").put("assetType", "algorithm");
        var locations = component.putObject("evidence").putArray("occurrences");
        IntStream
                .range(0, occurrences)
                .forEach(index -> locations.addObject().put("location", "tcp://endpoint.test:8443/" + index));
    }

    private static ObjectNode lensDocument(String sourceId, boolean lensTool) throws JsonProcessingException {
        var document = (ObjectNode) MAPPER.readTree("""
                {
                    "metadata":{"component":{"type":"library","name":"library-subject"},
                        "tools":{"components":[{"type":"application","name":"%s"}]},
                        "properties":[{"name":"cbom-lens:source:id","value":"%s"}]},
                    "services":[
                        {"bom-ref":"another-ref","name":"ambiguous-service","endpoints":["tcp://endpoint.test:8443"]},
                        {"bom-ref":"listener-ref","name":"listener-tls","endpoints":["tcp://endpoint.test:8443"]},
                        {"bom-ref":"unrelated-ref","name":"unrelated-service","endpoints":["tcp://elsewhere.test:9443"]}
                    ],
                    "components":[{"type":"cryptographic-asset","bom-ref":"asset","name":"certificate.test",
                        "cryptoProperties":{"assetType":"algorithm"}}]
                }
                """.formatted(lensTool ? "CBOM-Lens" : "another-exporter", sourceId));
        var occurrences = ((ObjectNode) document.path("components").get(0))
                .putObject("evidence")
                .putArray("occurrences");
        occurrences
                .addObject()
                .put("location", "tcp://user:pass@endpoint.test:8443?token=hidden")
                .put("additionalContext", """
                        {"serviceRef":"listener-ref","origin":{"kind":"network","source":"build-host.test"},
                         "target":{"endpoint":"tcp://endpoint.test:8443","service":"invented"}}
                        """);
        occurrences.addObject().put("location", "file:///leaf.pem").put("additionalContext", """
                {"origin":{"kind":"file","source":"build-host.test"}}
                """);
        occurrences.addObject().put("location", "tcp://endpoint.test:9443").put("additionalContext", """
                {"serviceRef":"unrelated-ref","origin":{"kind":"network","source":"conflicting.test"}}
                """);
        occurrences
                .addObject()
                .put("location", "tcp://endpoint.test:8443")
                .put("additionalContext", "a free-form source snippet");
        return document;
    }
}
