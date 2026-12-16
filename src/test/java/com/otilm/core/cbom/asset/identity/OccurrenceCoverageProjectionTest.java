package com.otilm.core.cbom.asset.identity;

import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.otilm.api.model.core.cbom.CbomScanCoverageOccurrenceLinkDto;
import com.otilm.core.cbom.ingest.CbomScanCoverageDetail;
import com.otilm.core.serialization.ObjectMapperFactory;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import static org.assertj.core.api.Assertions.assertThat;

class OccurrenceCoverageProjectionTest {

    private static final String SCAN = "cbom-lens:scan:coverage:v1";
    private static final String SOURCE = "cbom-lens:source:id";
    private static final String NATIVE = "cbom-lens:enrichment:native-evidence:v1";
    private static final String FILE = "filesystem:///scanned/readable.jceks";
    private static final String LOOPBACK = "tcp://127.0.0.1:443";
    private static final String FILE_ORIGIN = origin("keystore", "/scanned", "worker.test");
    private static final String NETWORK_ORIGIN = origin("network", "127.0.0.1", "imported.test");

    @ParameterizedTest
    @ValueSource(strings = {"1.6", "1.7"})
    void linksNestedObservationsToSeparateGroupsWithTheSameLocalId(String specVersion) {
        var document = document(specVersion, "filesystem", "filesystem_root", "partial");
        String nativeScan = incoming("imported.test", "network", "loopback", "complete").toString();
        property(properties(document), NATIVE, nativeScan);
        var nested = component(document.withArray("components"), "parent").putArray("components");
        var certificate = component(nested, "readable-certificate");
        occurrence(certificate, FILE, FILE_ORIGIN);
        occurrence(certificate, LOOPBACK, NETWORK_ORIGIN);
        var original = document.deepCopy();

        var links = CbomScanCoverageDetail.read(document).occurrenceLinks();

        assertThat(links.items())
                .containsExactly(new CbomScanCoverageOccurrenceLinkDto("readable-certificate", 0, 0, 0),
                        new CbomScanCoverageOccurrenceLinkDto("readable-certificate", 1, 1, 0));
        assertThat(links.truncated()).isFalse();
        assertThat(document).isEqualTo(original);

        property(properties(document), NATIVE, nativeScan);
        document.put("version", 4);
        assertThat(CbomScanCoverageDetail.read(document).occurrenceLinks()).isEqualTo(links);
    }

    @ParameterizedTest
    @ValueSource(strings = {"failed", "unknown", "complete"})
    void leavesSameProducerAndKindUnassignedRegardlessOfCompetingOutcome(String outcome) {
        var document = document("1.7", "network", "loopback", "complete");
        var cert = component(document.withArray("components"), "certificate");
        occurrence(cert, LOOPBACK, origin("network", "127.0.0.1", "worker.test"));
        assertThat(CbomScanCoverageDetail.read(document).occurrenceLinks().items()).hasSize(1);

        property(properties(document), NATIVE, incoming("worker.test", "network", "loopback", outcome).toString());

        assertThat(CbomScanCoverageDetail.read(document).occurrenceLinks().items()).isEmpty();
    }

    @Test
    void treatsSourceWithNoCoverageAsAmbiguousForThatProducer() {
        var document = document("1.7", "filesystem", "filesystem_root", "partial");
        var candidate = incoming("worker.test", "filesystem", "filesystem_root", "complete");
        candidate.withArray("properties").remove(1);
        property(properties(document), NATIVE, candidate.toString());
        occurrence(component(document.withArray("components"), "certificate"), FILE, FILE_ORIGIN);

        assertThat(CbomScanCoverageDetail.read(document).occurrenceLinks().items()).isEmpty();
    }

    @Test
    void leavesOccurrencesUnassignedWhenOneNativeGroupIsMalformed() {
        var document = document("1.7", "filesystem", "filesystem_root", "partial");
        property(properties(document), NATIVE, "{");
        occurrence(component(document.withArray("components"), "certificate"), FILE, FILE_ORIGIN);

        assertThat(CbomScanCoverageDetail.read(document).occurrenceLinks().items()).isEmpty();
    }

    @ParameterizedTest
    @CsvSource({
            "file,/scanned,unknown.test,filesystem:///scanned/readable.jceks",
            "archive,/scanned,worker.test,filesystem:///scanned/readable.jceks",
            "keystore,/others,worker.test,filesystem:///scanned/readable.jceks",
            "keystore,/scanned,worker.test,filesystem:///scanned/../outside.jceks",
            "keystore,/scanned,worker.test,tcp://127.0.0.1:443"})
    void doesNotInferFileScopeFromIncompleteOrConflictingOrigin(String kind, String scope, String producer,
            String location) {
        var document = document("1.7", "filesystem", "filesystem_root", "partial");
        occurrence(component(document.withArray("components"), "certificate"), location, origin(kind, scope, producer));

        assertThat(CbomScanCoverageDetail.read(document).occurrenceLinks().items()).isEmpty();
    }

    @Test
    void skipsMalformedContextAndDuplicateComponentRefs() {
        var document = document("1.7", "filesystem", "filesystem_root", "partial");
        ArrayNode components = document.withArray("components");
        occurrence(component(components, "duplicate"), FILE, FILE_ORIGIN);
        occurrence(component(components, "duplicate"), FILE, FILE_ORIGIN);
        var unique = component(components, "unique");
        occurrence(unique, FILE, FILE_ORIGIN + " {}");
        occurrence(unique, FILE, FILE_ORIGIN);

        assertThat(CbomScanCoverageDetail.read(document).occurrenceLinks().items())
                .containsExactly(new CbomScanCoverageOccurrenceLinkDto("unique", 1, 0, 0));
    }

    @Test
    void leavesOccurrencesUnassignedWhenLensDidNotProduceTheDocument() {
        var document = document("1.7", "filesystem", "filesystem_root", "partial");
        document.withObject("metadata").remove("tools");
        occurrence(component(document.withArray("components"), "certificate"), FILE, FILE_ORIGIN);

        assertThat(CbomScanCoverageDetail.read(document).occurrenceLinks().items()).isEmpty();
    }

    @Test
    void boundsPositiveLinksInDocumentOrder() {
        var document = document("1.7", "filesystem", "filesystem_root", "partial");
        var certificate = component(document.withArray("components"), "certificate");
        int limit = OccurrenceSearchProjection.MAX_INDEXED_OBSERVATIONS;
        for (int i = 0; i <= limit; i++) {
            occurrence(certificate, FILE, FILE_ORIGIN);
        }

        var links = CbomScanCoverageDetail.read(document).occurrenceLinks();

        assertThat(links.items()).hasSize(limit);
        assertThat(links.items().getLast().occurrenceIndex()).isEqualTo(limit - 1);
        assertThat(links.truncated()).isTrue();
    }

    private static ObjectNode document(String specVersion, String kind, String scope, String outcome) {
        var document = ObjectMapperFactory.jsonColumn().createObjectNode().put("specVersion", specVersion);
        var metadata = document.putObject("metadata");
        metadata.putObject("tools").putArray("components").addObject().put("name", "CBOM-Lens");
        coverage(metadata.putArray("properties"), "worker.test", kind, scope, outcome);
        return document;
    }

    private static ObjectNode incoming(String producer, String kind, String scope, String outcome) {
        var document = ObjectMapperFactory.jsonColumn().createObjectNode();
        document.put("serialNumber", "urn:uuid:22222222-2222-4222-8222-222222222222").put("version", 1);
        coverage(document.putArray("properties"), producer, kind, scope, outcome);
        return document;
    }

    private static void coverage(ArrayNode properties, String producer, String kind, String scope, String outcome) {
        property(properties, SOURCE, producer);
        property(properties, SCAN, """
                {"sources":[{"id":"source-1","kind":"%s","scope":"%s","outcome":"%s"}]}
                """.formatted(kind, scope, outcome));
    }

    private static ArrayNode properties(ObjectNode document) {
        return document.withObject("metadata").withArray("properties");
    }

    private static void property(ArrayNode array, String name, String value) {
        array.addObject().put("name", name).put("value", value);
    }

    private static ObjectNode component(ArrayNode components, String ref) {
        return components.addObject().put("bom-ref", ref);
    }

    private static void occurrence(ObjectNode component, String location, String context) {
        component
                .withObject("evidence")
                .withArray("occurrences")
                .addObject()
                .put("location", location)
                .put("additionalContext", context);
    }

    private static String origin(String kind, String scope, String source) {
        return """
                {"origin":{"kind":"%s","scope":"%s","source":"%s"}}
                """.formatted(kind, scope, source);
    }
}
