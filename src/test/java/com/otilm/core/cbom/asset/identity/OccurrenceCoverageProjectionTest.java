package com.otilm.core.cbom.asset.identity;

import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.otilm.api.model.core.cbom.CbomScanCoverageGroupDto;
import com.otilm.api.model.core.cbom.CbomScanCoverageOccurrenceLinkDto;
import com.otilm.core.cbom.asset.identity.OccurrenceCoverageProjection.Links;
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
    private static final String FILE_ORIGIN = buildOriginContext("keystore", "/scanned", "worker.test");
    private static final String NETWORK_ORIGIN = buildOriginContext("network", "127.0.0.1", "imported.test");

    @ParameterizedTest
    @ValueSource(strings = {"1.6", "1.7"})
    void linksNestedObservations_whenSeparateGroupsReuseLocalSourceId(String specVersion) {
        // given
        var document = buildDocument(specVersion, "filesystem", "filesystem_root", "partial");
        addProperty(getMetadataProperties(document), NATIVE, buildImportedNetworkScan().toString());
        addNestedObservations(document);
        var original = document.deepCopy();

        // when
        Links links = CbomScanCoverageDetail.read(document).occurrenceLinks();

        // then
        assertNestedLinks(links);
        assertThat(document).isEqualTo(original);
    }

    @Test
    void preservesOccurrenceLinks_whenLaterRevisionReplaysAnIncomingScan() {
        // given
        var document = buildDocument("1.7", "filesystem", "filesystem_root", "partial").put("version", 4);
        var nativeScan = buildImportedNetworkScan().toString();
        addProperty(getMetadataProperties(document), NATIVE, nativeScan);
        addProperty(getMetadataProperties(document), NATIVE, nativeScan);
        addNestedObservations(document);

        // when
        Links links = CbomScanCoverageDetail.read(document).occurrenceLinks();

        // then
        assertNestedLinks(links);
    }

    @Test
    void linksNetworkOccurrence_whenOnlyMatchingSourceIsComplete() {
        // given
        var document = buildDocument("1.7", "network", "loopback", "complete");
        var certificate = addComponent(document.withArray("components"), "certificate");
        addOccurrence(certificate, LOOPBACK, buildOriginContext("network", "127.0.0.1", "worker.test"));

        // when
        Links links = CbomScanCoverageDetail.read(document).occurrenceLinks();

        // then
        assertThat(links.items()).containsExactly(new CbomScanCoverageOccurrenceLinkDto("certificate", 0, 0, 0));
    }

    @Test
    void linksToDistinctGroups_whenProducerIdentifiersDifferOnlyByCase() {
        // given
        var directProducer = "Worker-A";
        var incomingProducer = "worker-a";
        var document = buildDocument("1.7", "network", "loopback", "complete", directProducer);
        var incoming = buildIncomingScan(incomingProducer, "network", "loopback", "complete");
        addProperty(getMetadataProperties(document), NATIVE, incoming.toString());
        var certificate = addComponent(document.withArray("components"), "certificate");
        addOccurrence(certificate, LOOPBACK, buildOriginContext("network", "127.0.0.1", directProducer));
        addOccurrence(certificate, LOOPBACK, buildOriginContext("network", "127.0.0.1", incomingProducer));

        // when
        Links links = CbomScanCoverageDetail.read(document).occurrenceLinks();

        // then
        assertThat(links.items())
                .containsExactly(new CbomScanCoverageOccurrenceLinkDto("certificate", 0, 0, 0),
                        new CbomScanCoverageOccurrenceLinkDto("certificate", 1, 1, 0));
    }

    @ParameterizedTest
    @CsvSource({"0:0:0:0:0:0:0:1,tcp://[::1]:443", "::ffff:127.0.0.1,tcp://127.0.0.1:443"})
    void linksNetworkOccurrence_whenScopeAndEndpointDenoteSameLoopbackAddress(String scope, String endpoint) {
        // given
        var document = buildDocument("1.7", "network", "loopback", "complete");
        var certificate = addComponent(document.withArray("components"), "certificate");
        addOccurrence(certificate, endpoint, buildOriginContext("network", scope, "worker.test"));

        // when
        Links links = CbomScanCoverageDetail.read(document).occurrenceLinks();

        // then
        assertThat(links.items()).containsExactly(new CbomScanCoverageOccurrenceLinkDto("certificate", 0, 0, 0));
    }

    @ParameterizedTest
    @CsvSource({
            "127.0.0.1,tcp://127.0.0.2:443",
            "192.0.2.1,tcp://127.0.0.1:443",
            "127.0.0.1,tcp://192.0.2.1:443",
            "192.0.2.1,tcp://192.0.2.1:443",
            "localhost,tcp://127.0.0.1:443"})
    void leavesNetworkOccurrenceUnassigned_whenScopeAndEndpointLackSameLoopbackAddress(String scope, String endpoint) {
        // given
        var document = buildDocument("1.7", "network", "loopback", "complete");
        var certificate = addComponent(document.withArray("components"), "certificate");
        addOccurrence(certificate, endpoint, buildOriginContext("network", scope, "worker.test"));

        // when
        Links links = CbomScanCoverageDetail.read(document).occurrenceLinks();

        // then
        assertThat(links.items()).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = {"failed", "unknown", "excluded"})
    void leavesNetworkOccurrenceUnassigned_whenOnlyMatchingSourceLacksPositiveCoverage(String outcome) {
        // given
        var document = buildDocument("1.7", "network", "loopback", outcome);
        var certificate = addComponent(document.withArray("components"), "certificate");
        addOccurrence(certificate, LOOPBACK, buildOriginContext("network", "127.0.0.1", "worker.test"));

        // when
        Links links = CbomScanCoverageDetail.read(document).occurrenceLinks();

        // then
        assertThat(links.items()).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = {"failed", "unknown", "complete"})
    void leavesOccurrenceUnassigned_whenProducerHasCompetingScopesOfSameKind(String outcome) {
        // given
        var document = buildDocument("1.7", "network", "loopback", "complete");
        var certificate = addComponent(document.withArray("components"), "certificate");
        addOccurrence(certificate, LOOPBACK, buildOriginContext("network", "127.0.0.1", "worker.test"));
        var competing = buildIncomingScan("worker.test", "network", "loopback", outcome);
        addProperty(getMetadataProperties(document), NATIVE, competing.toString());

        // when
        Links links = CbomScanCoverageDetail.read(document).occurrenceLinks();

        // then
        assertThat(links.items()).isEmpty();
    }

    @Test
    void leavesOccurrenceUnassigned_whenSameProducerHasSourceWithNoCoverage() {
        // given
        var document = buildDocument("1.7", "filesystem", "filesystem_root", "partial");
        var sourceWithoutCoverage = buildIncomingScan("worker.test", "filesystem", "filesystem_root", "complete");
        sourceWithoutCoverage.withArray("properties").remove(1);
        addProperty(getMetadataProperties(document), NATIVE, sourceWithoutCoverage.toString());
        addOccurrence(addComponent(document.withArray("components"), "certificate"), FILE, FILE_ORIGIN);

        // when
        Links links = CbomScanCoverageDetail.read(document).occurrenceLinks();

        // then
        assertThat(links.items()).isEmpty();
    }

    @Test
    void leavesOccurrenceUnassigned_whenIncomingScanIsMalformed() {
        // given
        var document = buildDocument("1.7", "filesystem", "filesystem_root", "partial");
        var malformedScan = "{";
        addProperty(getMetadataProperties(document), NATIVE, malformedScan);
        addOccurrence(addComponent(document.withArray("components"), "certificate"), FILE, FILE_ORIGIN);

        // when
        Links links = CbomScanCoverageDetail.read(document).occurrenceLinks();

        // then
        assertThat(links.items()).isEmpty();
    }

    @Test
    void leavesOccurrenceUnassigned_whenUnidentifiedBaseCouldHaveProducedIt() {
        // given
        var document = buildDocument("1.7", "filesystem", "filesystem_root", "partial");
        getMetadataProperties(document).removeAll();
        var incoming = buildIncomingScan("worker.test", "filesystem", "filesystem_root", "complete");
        addProperty(getMetadataProperties(document), NATIVE, incoming.toString());
        addOccurrence(addComponent(document.withArray("components"), "certificate"), FILE, FILE_ORIGIN);

        // when
        CbomScanCoverageDetail detail = CbomScanCoverageDetail.read(document);

        // then
        assertThat(detail.groups())
                .singleElement()
                .extracting(CbomScanCoverageGroupDto::sourceId)
                .isEqualTo("worker.test");
        assertThat(detail.attributionSafe()).isFalse();
        assertThat(detail.occurrenceLinks().items()).isEmpty();
    }

    @Test
    void linksOnlyNativeOccurrence_whenCollectorClaimMatchesTheSameSourceAndPath() {
        // given
        var document = buildDocument("1.7", "filesystem", "filesystem_root", "partial");
        var certificate = addComponent(document.withArray("components"), "certificate");
        var externalContext = """
                {"origin":{"kind":"keystore","scope":"/scanned","source":"worker.test"},
                 "externalClaim":{"collector":{"id":"example"},"id":"claim-1","locationSupplied":true}}
                """;
        addOccurrence(certificate, FILE, externalContext);
        addOccurrence(certificate, FILE, FILE_ORIGIN);

        // when
        Links links = CbomScanCoverageDetail.read(document).occurrenceLinks();

        // then
        assertThat(links.items()).containsExactly(new CbomScanCoverageOccurrenceLinkDto("certificate", 1, 0, 0));
    }

    @ParameterizedTest
    @CsvSource({
            "file,/scanned,unknown.test,filesystem:///scanned/readable.jceks",
            "archive,/scanned,worker.test,filesystem:///scanned/readable.jceks",
            "keystore,/others,worker.test,filesystem:///scanned/readable.jceks",
            "keystore,/scanned,worker.test,filesystem:///scanned/../outside.jceks",
            "keystore,/scanned,worker.test,tcp://127.0.0.1:443",
            "keystore,/scanned,worker.test,filesystem:///scanned/%00invalid.jceks"})
    void leavesFileOccurrenceUnassigned_whenOriginDoesNotMatchLocation(String kind, String scope, String producer,
            String location) {
        // given
        var document = buildDocument("1.7", "filesystem", "filesystem_root", "partial");
        addOccurrence(addComponent(document.withArray("components"), "certificate"), location,
                buildOriginContext(kind, scope, producer));

        // when
        Links links = CbomScanCoverageDetail.read(document).occurrenceLinks();

        // then
        assertThat(links.items()).isEmpty();
    }

    @ParameterizedTest
    @CsvSource({
            "C:/scanned,filesystem:///C:/scanned/readable.jceks",
            "C:/scanned,filesystem:///c:/scanned/./tmp/../readable.jceks",
            "C:/,filesystem:///C:/readable.jceks"})
    void linksFileOccurrence_whenWindowsLocationIsInsideTheScanScope(String scope, String location) {
        // given
        var document = buildDocument("1.7", "filesystem", "filesystem_root", "partial");
        var certificate = addComponent(document.withArray("components"), "certificate");
        addOccurrence(certificate, location, buildOriginContext("file", scope, "worker.test"));

        // when
        Links links = CbomScanCoverageDetail.read(document).occurrenceLinks();

        // then
        assertThat(links.items()).containsExactly(new CbomScanCoverageOccurrenceLinkDto("certificate", 0, 0, 0));
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "filesystem:///C:/scanned-sibling/file.jceks",
            "filesystem:///C:/Scanned/file.jceks",
            "filesystem:///D:/scanned/file.jceks",
            "filesystem:///C:/scanned/%2e%2e/outside.jceks",
            "filesystem:///C:/scanned/..%5Coutside.jceks",
            "filesystem:///C:/%2e%2e/scanned/file.jceks"})
    void leavesFileOccurrenceUnassigned_whenWindowsLocationIsOutsideTheScanScope(String location) {
        // given
        var document = buildDocument("1.7", "filesystem", "filesystem_root", "partial");
        var certificate = addComponent(document.withArray("components"), "certificate");
        addOccurrence(certificate, location, buildOriginContext("file", "C:/scanned", "worker.test"));

        // when
        Links links = CbomScanCoverageDetail.read(document).occurrenceLinks();

        // then
        assertThat(links.items()).isEmpty();
    }

    @Test
    void linksFileOccurrence_whenPosixFilenameContainsBackslash() {
        // given
        var document = buildDocument("1.7", "filesystem", "filesystem_root", "partial");
        var certificate = addComponent(document.withArray("components"), "certificate");
        var escapedFilename = "filesystem:///scanned/a%5Cb.jceks";
        addOccurrence(certificate, escapedFilename, FILE_ORIGIN);

        // when
        Links links = CbomScanCoverageDetail.read(document).occurrenceLinks();

        // then
        assertThat(links.items()).containsExactly(new CbomScanCoverageOccurrenceLinkDto("certificate", 0, 0, 0));
    }

    @Test
    void skipsOccurrences_whenTheirComponentRefIsDuplicated() {
        // given
        var document = buildDocument("1.7", "filesystem", "filesystem_root", "partial");
        var components = document.withArray("components");
        addOccurrence(addComponent(components, "duplicate"), FILE, FILE_ORIGIN);
        addOccurrence(addComponent(components, "duplicate"), FILE, FILE_ORIGIN);

        // when
        Links links = CbomScanCoverageDetail.read(document).occurrenceLinks();

        // then
        assertThat(links.items()).isEmpty();
    }

    @Test
    void preservesOccurrenceIndex_whenAnEarlierContextIsMalformed() {
        // given
        var document = buildDocument("1.7", "filesystem", "filesystem_root", "partial");
        var certificate = addComponent(document.withArray("components"), "certificate");
        var contextWithTrailingObject = FILE_ORIGIN + " {}";
        addOccurrence(certificate, FILE, contextWithTrailingObject);
        addOccurrence(certificate, FILE, FILE_ORIGIN);

        // when
        Links links = CbomScanCoverageDetail.read(document).occurrenceLinks();

        // then
        assertThat(links.items()).containsExactly(new CbomScanCoverageOccurrenceLinkDto("certificate", 1, 0, 0));
    }

    @Test
    void leavesOccurrenceUnassigned_whenLensDidNotProduceDocument() {
        // given
        var document = buildDocument("1.7", "filesystem", "filesystem_root", "partial");
        document.withObject("metadata").remove("tools");
        addOccurrence(addComponent(document.withArray("components"), "certificate"), FILE, FILE_ORIGIN);

        // when
        Links links = CbomScanCoverageDetail.read(document).occurrenceLinks();

        // then
        assertThat(links.items()).isEmpty();
    }

    @Test
    void capsLinksInDocumentOrder_whenOccurrencesExceedLimit() {
        // given
        var document = buildDocument("1.7", "filesystem", "filesystem_root", "partial");
        var certificate = addComponent(document.withArray("components"), "certificate");
        var limit = OccurrenceSearchProjection.MAX_INDEXED_OBSERVATIONS;
        for (int i = 0; i <= limit; i++) {
            addOccurrence(certificate, FILE, FILE_ORIGIN);
        }

        // when
        Links links = CbomScanCoverageDetail.read(document).occurrenceLinks();

        // then
        assertThat(links.items()).hasSize(limit);
        assertThat(links.items().getLast().occurrenceIndex()).isEqualTo(limit - 1);
        assertThat(links.truncated()).isTrue();
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static ObjectNode buildImportedNetworkScan() {
        return buildIncomingScan("imported.test", "network", "loopback", "complete");
    }

    private static void addNestedObservations(ObjectNode document) {
        var nested = addComponent(document.withArray("components"), "parent").putArray("components");
        var certificate = addComponent(nested, "readable-certificate");
        addOccurrence(certificate, FILE, FILE_ORIGIN);
        addOccurrence(certificate, LOOPBACK, NETWORK_ORIGIN);
    }

    private static void assertNestedLinks(Links links) {
        assertThat(links.items())
                .containsExactly(new CbomScanCoverageOccurrenceLinkDto("readable-certificate", 0, 0, 0),
                        new CbomScanCoverageOccurrenceLinkDto("readable-certificate", 1, 1, 0));
        assertThat(links.truncated()).isFalse();
    }

    private static ObjectNode buildDocument(String specVersion, String kind, String scope, String outcome) {
        return buildDocument(specVersion, kind, scope, outcome, "worker.test");
    }

    private static ObjectNode buildDocument(String specVersion, String kind, String scope, String outcome,
            String producer) {
        var document = ObjectMapperFactory.jsonColumn().createObjectNode().put("specVersion", specVersion);
        var metadata = document.putObject("metadata");
        metadata.putObject("tools").putArray("components").addObject().put("name", "CBOM-Lens");
        addCoverage(metadata.putArray("properties"), producer, kind, scope, outcome);
        return document;
    }

    private static ObjectNode buildIncomingScan(String producer, String kind, String scope, String outcome) {
        var document = ObjectMapperFactory.jsonColumn().createObjectNode();
        document.put("serialNumber", "urn:uuid:22222222-2222-4222-8222-222222222222").put("version", 1);
        addCoverage(document.putArray("properties"), producer, kind, scope, outcome);
        return document;
    }

    private static void addCoverage(ArrayNode properties, String producer, String kind, String scope, String outcome) {
        addProperty(properties, SOURCE, producer);
        addProperty(properties, SCAN, """
                {"sources":[{"id":"source-1","kind":"%s","scope":"%s","outcome":"%s"}]}
                """.formatted(kind, scope, outcome));
    }

    private static ArrayNode getMetadataProperties(ObjectNode document) {
        return document.withObject("metadata").withArray("properties");
    }

    private static void addProperty(ArrayNode array, String name, String value) {
        array.addObject().put("name", name).put("value", value);
    }

    private static ObjectNode addComponent(ArrayNode components, String ref) {
        return components.addObject().put("bom-ref", ref);
    }

    private static void addOccurrence(ObjectNode component, String location, String context) {
        component
                .withObject("evidence")
                .withArray("occurrences")
                .addObject()
                .put("location", location)
                .put("additionalContext", context);
    }

    private static String buildOriginContext(String kind, String scope, String source) {
        return """
                {"origin":{"kind":"%s","scope":"%s","source":"%s"}}
                """.formatted(kind, scope, source);
    }
}
