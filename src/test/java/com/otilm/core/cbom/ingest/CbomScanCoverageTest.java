package com.otilm.core.cbom.ingest;

import com.fasterxml.jackson.databind.node.ObjectNode;
import com.otilm.api.model.core.cbom.CbomScanCoverageDto;
import com.otilm.core.serialization.ObjectMapperFactory;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.assertj.core.api.Assertions.assertThat;

class CbomScanCoverageTest {

    @ParameterizedTest
    @ValueSource(strings = {"partial", "failed", "excluded", "unknown", "future-state"})
    void leavesLocationUnconfirmed_whenScopeOutcomeIsInsufficient(String outcome) {
        // given
        ObjectNode document = document("otilm:cbom:coverage:v1", """
                {"scopes":[{"location":"tcp://127.0.0.1:50051","outcome":"%s"}]}
                """.formatted(outcome));

        // when
        CbomScanCoverage coverage = CbomScanCoverage.read(document);

        // then
        assertThat(coverage.completeLocations()).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "{\"scopes\":[{\"location\":\"tcp://127.0.0.1\",\"outcome\":\"complete\"}]}",
            "{\"scopes\":[{\"location\":\"tcp://127.0.0.1:50051\",\"outcome\":\"complete\"}]} null",
            "{\"scopes\":[{\"location\":\"tcp://127.0.0.1:50051\",\"outcome\":\"complete\"}],\"truncated\":true}",
            "{\"scopes\":[{\"location\":\"tcp://127.0.0.1:50051\",\"outcome\":\"complete\"},{\"location\":\"tcp://127.0.0.1:50051\"}]}"})
    void leavesLocationUnconfirmed_whenClaimIsAmbiguousOrBroader(String value) {
        // given
        ObjectNode document = document("otilm:cbom:coverage:v1", value);

        // when
        CbomScanCoverage coverage = CbomScanCoverage.read(document);

        // then
        assertThat(coverage.completeLocations()).isEmpty();
    }

    @Test
    void exposesLensOutcome_whenNoExactLocationWasDeclared() {
        // given
        ObjectNode document = document("cbom-lens:scan:coverage:v1", """
                {"sources":[{"kind":"network","scope":"loopback","outcome":"failed","reasons":["cancelled"]}]}
                """);

        // when
        CbomScanCoverage coverage = CbomScanCoverage.read(document);

        // then
        assertThat(coverage.scopes())
                .containsExactly(new CbomScanCoverageDto("network", "loopback", "failed", List.of("cancelled")));
        assertThat(coverage.completeLocations()).isEmpty();
    }

    @Test
    void leavesLocationUnconfirmed_whenOnlyAggregateOrUnrecognizedCoverageIsPresent() {
        // given
        ObjectNode document = document("vendor:scan:coverage:v1", """
                {"scopes":[{"location":"tcp://127.0.0.1:50051","outcome":"complete"}]}
                """);
        document.putArray("compositions").addObject().put("aggregate", "complete");

        // when
        CbomScanCoverage coverage = CbomScanCoverage.read(document);

        // then
        assertThat(coverage.completeLocations()).isEmpty();
    }

    @Test
    void recordsOnlyExactCompleteLocations_whenDeclarationsHaveDifferentOutcomes() {
        // given
        ObjectNode document = document("otilm:cbom:coverage:v1", """
                {"scopes":[
                  {"location":"tcp://127.0.0.1:50051","outcome":"complete"},
                  {"location":"filesystem:///some/file","outcome":"complete"},
                  {"location":"tcp://127.0.0.1:50050","outcome":"failed"}]}
                """);

        // when
        CbomScanCoverage coverage = CbomScanCoverage.read(document);

        // then
        assertThat(coverage.completeLocations()).containsExactly("tcp://127.0.0.1:50051", "filesystem:///some/file");
    }

    @ParameterizedTest
    @ValueSource(strings = {"partial", "failed", "excluded", "unknown"})
    void marksOverlappingLocationsUnknown_whenLoopbackCoverageIsIncomplete(String outcome) {
        // given
        ObjectNode document = documentWithLens("""
                {"sources":[{"kind":"network","scope":"loopback","outcome":"%s"}]}
                """.formatted(outcome));

        // when
        CbomScanCoverage coverage = CbomScanCoverage.read(document);

        // then
        assertThat(coverage.completeLocations()).containsExactly("tcp://192.0.2.1:50051", "filesystem:///some/file");
        assertThat(coverage.scopes())
                .contains(new CbomScanCoverageDto("location", "tcp://127.5.0.2:50051", "unknown", List.of()),
                        new CbomScanCoverageDto("location", "tcp://[0:0:0:0:0:0:0:1]:50051", "unknown", List.of()),
                        new CbomScanCoverageDto("location", "tcp://listener.example:50051", "unknown", List.of()));
    }

    @ParameterizedTest
    @ValueSource(strings = {"""
            {"sources":[{"kind":"network","scope":"loopback","outcome":"complete","truncated":true}]}
            """, """
            {"sources":[{"kind":"network","scope":"loopback","outcome":"complete"}],"truncated":true}
            """})
    void marksOverlappingLocationsUnknown_whenKnownLensCoverageIsTruncated(String lens) {
        // given
        ObjectNode document = documentWithLens(lens);

        // when
        CbomScanCoverage coverage = CbomScanCoverage.read(document);

        // then
        assertThat(coverage.completeLocations()).containsExactly("tcp://192.0.2.1:50051", "filesystem:///some/file");
    }

    @ParameterizedTest
    @ValueSource(strings = {"""
            {"sources":[{"kind":"network","scope":"loopback","outcome":"complete"}],"omittedSources":1}
            """, """
            {"sources":[],"omittedSources":1}
            """})
    void leavesBothKindsUnconfirmed_whenLensOmittedSourceRecords(String lens) {
        // given
        ObjectNode document = documentWithLens(lens);

        // when
        CbomScanCoverage coverage = CbomScanCoverage.read(document);

        // then
        assertThat(coverage.completeLocations()).isEmpty();
        assertThat(coverage.scopes())
                .filteredOn(scope -> "location".equals(scope.kind()))
                .extracting(CbomScanCoverageDto::outcome)
                .containsOnly("unknown");
    }

    @Test
    void leavesExactLocationsUnconfirmed_whenLensPropertyIsDuplicated() {
        // given
        String failedLoopback = """
                {"sources":[{"kind":"network","scope":"loopback","outcome":"failed"}]}
                """;
        ObjectNode document = documentWithLens(failedLoopback);
        document
                .withArray("properties")
                .addObject()
                .put("name", "cbom-lens:scan:coverage:v1")
                .put("value", failedLoopback);

        // when
        CbomScanCoverage coverage = CbomScanCoverage.read(document);

        // then
        assertThat(coverage.completeLocations()).isEmpty();
        assertThat(coverage.scopes())
                .filteredOn(scope -> "location".equals(scope.kind()))
                .extracting(CbomScanCoverageDto::outcome)
                .containsOnly("unknown");
    }

    @ParameterizedTest
    @ValueSource(strings = {"{", "", "null", "{\"sources\":{}}"})
    void leavesExactLocationsUnconfirmed_whenPresentLensPropertyIsMalformed(String lens) {
        // given
        ObjectNode document = documentWithLens(lens);

        // when
        CbomScanCoverage coverage = CbomScanCoverage.read(document);

        // then
        assertThat(coverage.completeLocations()).isEmpty();
    }

    @Test
    void keepsOnlyFileLocationsComplete_whenIncompleteNetworkScopeIsUnknown() {
        // given
        ObjectNode document = documentWithLens("""
                {"sources":[{"kind":"network","outcome":"partial"}]}
                """);

        // when
        CbomScanCoverage coverage = CbomScanCoverage.read(document);

        // then
        assertThat(coverage.completeLocations()).containsExactly("filesystem:///some/file");
    }

    @Test
    void keepsNetworkLocationsComplete_whenFilesystemCoverageIsIncomplete() {
        // given
        ObjectNode document = documentWithLens("""
                {"sources":[{"kind":"filesystem","scope":"filesystem_root","outcome":"failed"}]}
                """);

        // when
        CbomScanCoverage coverage = CbomScanCoverage.read(document);

        // then
        assertThat(coverage.completeLocations()).hasSize(4).doesNotContain("filesystem:///some/file");
    }

    // Helpers ---------------------------------------------------------------------

    private static ObjectNode documentWithLens(String lens) {
        ObjectNode document = document("cbom-lens:scan:coverage:v1", lens);
        document.putArray("properties").addObject().put("name", "otilm:cbom:coverage:v1").put("value", """
                {"scopes":[
                  {"location":"tcp://127.5.0.2:50051","outcome":"complete"},
                  {"location":"tcp://[0:0:0:0:0:0:0:1]:50051","outcome":"complete"},
                  {"location":"tcp://listener.example:50051","outcome":"complete"},
                  {"location":"tcp://192.0.2.1:50051","outcome":"complete"},
                  {"location":"filesystem:///some/file","outcome":"complete"}]}
                """);
        return document;
    }

    private static ObjectNode document(String name, String value) {
        ObjectNode document = ObjectMapperFactory.jsonColumn().createObjectNode();
        document.putObject("metadata").putArray("properties").addObject().put("name", name).put("value", value);
        return document;
    }
}
