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
    void anInsufficientOutcomeCannotConfirmRemoval(String outcome) {
        ObjectNode document = document("otilm:cbom:coverage:v1",
                "{\"scopes\":[{\"location\":\"tcp://127.0.0.1:50051\",\"outcome\":\"%s\"}]}".formatted(outcome));
        assertThat(CbomScanCoverage.read(document).completeLocations()).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "{\"scopes\":[{\"location\":\"tcp://127.0.0.1\",\"outcome\":\"complete\"}]}",
            "{\"scopes\":[{\"location\":\"tcp://127.0.0.1:50051\",\"outcome\":\"complete\"}]} null",
            "{\"scopes\":[{\"location\":\"tcp://127.0.0.1:50051\",\"outcome\":\"complete\"}],\"truncated\":true}",
            "{\"scopes\":[{\"location\":\"tcp://127.0.0.1:50051\",\"outcome\":\"complete\"},{\"location\":\"tcp://127.0.0.1:50051\"}]}"})
    void ambiguousOrBroaderClaimsDoNotConfirmRemoval(String value) {
        assertThat(CbomScanCoverage.read(document("otilm:cbom:coverage:v1", value)).completeLocations()).isEmpty();
    }

    @Test
    void lensOutcomeIsVisibleWithoutDeclaringAnExactLocation() {
        ObjectNode document = document("cbom-lens:scan:coverage:v1", """
                {"sources":[{"kind":"network","scope":"loopback","outcome":"failed","reasons":["cancelled"]}]}
                """);
        CbomScanCoverage coverage = CbomScanCoverage.read(document);
        assertThat(coverage.scopes())
                .containsExactly(new CbomScanCoverageDto("network", "loopback", "failed", List.of("cancelled")));
        assertThat(coverage.completeLocations()).isEmpty();
    }

    @Test
    void aggregateAndUnrecognizedMetadataDoNotDeclareAnExactLocation() {
        ObjectNode document = document("vendor:scan:coverage:v1", """
                {"scopes":[{"location":"tcp://127.0.0.1:50051","outcome":"complete"}]}
                """);
        document.putArray("compositions").addObject().put("aggregate", "complete");
        assertThat(CbomScanCoverage.read(document).completeLocations()).isEmpty();
    }

    @Test
    void onlyTheDeclaredLocationsAreComplete() {
        CbomScanCoverage coverage = CbomScanCoverage.read(document("otilm:cbom:coverage:v1", """
                {"scopes":[
                  {"location":"tcp://127.0.0.1:50051","outcome":"complete"},
                  {"location":"filesystem:///some/file","outcome":"complete"},
                  {"location":"tcp://127.0.0.1:50050","outcome":"failed"}]}
                """));
        assertThat(coverage.completeLocations()).containsExactly("tcp://127.0.0.1:50051", "filesystem:///some/file");
    }

    @ParameterizedTest
    @ValueSource(strings = {"partial", "failed", "excluded", "unknown"})
    void incompleteLoopbackCoverageMakesOnlyPotentiallyOverlappingDeclarationsUnknown(String outcome) {
        CbomScanCoverage coverage = coverageWithLens("""
                {"sources":[{"kind":"network","scope":"loopback","outcome":"%s"}]}
                """.formatted(outcome));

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
            {"sources":[{"kind":"network","scope":"loopback","outcome":"complete"}],"omittedSources":1}
            """, """
            {"sources":[{"kind":"network","scope":"loopback","outcome":"complete"}],"truncated":true}
            """})
    void missingLensSourceDataMakesOverlappingDeclarationsUnknown(String lens) {
        assertThat(coverageWithLens(lens).completeLocations())
                .containsExactly("tcp://192.0.2.1:50051", "filesystem:///some/file");
    }

    @Test
    void anUnlocatedIncompleteNetworkScopeLeavesOnlyTheUnrelatedFileComplete() {
        CbomScanCoverage coverage = coverageWithLens("""
                {"sources":[{"kind":"network","outcome":"partial"}]}
                """);
        assertThat(coverage.completeLocations()).containsExactly("filesystem:///some/file");
    }

    @Test
    void incompleteFilesystemCoverageLeavesNetworkDeclarationsComplete() {
        CbomScanCoverage coverage = coverageWithLens("""
                {"sources":[{"kind":"filesystem","scope":"filesystem_root","outcome":"failed"}]}
                """);
        assertThat(coverage.completeLocations()).hasSize(4).doesNotContain("filesystem:///some/file");
    }

    private static CbomScanCoverage coverageWithLens(String lens) {
        ObjectNode document = document("cbom-lens:scan:coverage:v1", lens);
        document.putArray("properties").addObject().put("name", "otilm:cbom:coverage:v1").put("value", """
                {"scopes":[
                  {"location":"tcp://127.5.0.2:50051","outcome":"complete"},
                  {"location":"tcp://[0:0:0:0:0:0:0:1]:50051","outcome":"complete"},
                  {"location":"tcp://listener.example:50051","outcome":"complete"},
                  {"location":"tcp://192.0.2.1:50051","outcome":"complete"},
                  {"location":"filesystem:///some/file","outcome":"complete"}]}
                """);
        return CbomScanCoverage.read(document);
    }

    private static ObjectNode document(String name, String value) {
        ObjectNode document = ObjectMapperFactory.jsonColumn().createObjectNode();
        document.putObject("metadata").putArray("properties").addObject().put("name", name).put("value", value);
        return document;
    }
}
