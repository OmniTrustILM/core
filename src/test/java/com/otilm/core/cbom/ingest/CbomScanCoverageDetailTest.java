package com.otilm.core.cbom.ingest;

import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.otilm.api.model.core.cbom.CbomScanCoverageDto;
import com.otilm.api.model.core.cbom.CbomScanCoverageGroupDto;
import com.otilm.api.model.core.cbom.CbomScanCoverageGroupDto.Scope;
import com.otilm.core.serialization.ObjectMapperFactory;
import java.time.OffsetDateTime;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.assertj.core.api.Assertions.assertThat;

class CbomScanCoverageDetailTest {

    private static final String SCAN = "cbom-lens:scan:coverage:v1";
    private static final String NATIVE = "cbom-lens:enrichment:native-evidence:v1";
    private static final String SOURCE = "cbom-lens:source:id";
    private static final String DIRECT = "urn:uuid:11111111-1111-4111-8111-111111111111";
    private static final String INTERRUPTED = "urn:uuid:22222222-2222-4222-8222-222222222222";
    private static final String APPLIANCE = "urn:uuid:33333333-3333-4333-8333-333333333333";
    private static final String TIME = "2026-12-14T19:29:36Z";
    private static final String EXACT = """
            {"scopes":[{"location":"tcp://127.0.0.1:443","outcome":"complete"}]}
            """;
    private static final String COMPLETE = """
            {"sources":[{"id":"source-1","kind":"network","scope":"loopback","outcome":"complete"}]}
            """;
    private static final String FAILED = """
            {"sources":[{"id":"source-1","kind":"network","scope":"loopback","outcome":"failed",
                         "reasons":["cancelled"]}]}
            """;

    @ParameterizedTest
    @ValueSource(strings = {"1.6", "1.7"})
    void exposesDistinctScanGroupsAndKeepsSameLocalIdsAndReplayStable(String specVersion) {
        ObjectNode containing = containing(specVersion, 3);
        ArrayNode metadataProperties = containing.withObject("metadata").withArray("properties");
        property(metadataProperties, SCAN, COMPLETE);
        property(metadataProperties, SOURCE, "scan-host.test");
        property(metadataProperties, "otilm:cbom:coverage:v1", EXACT);
        ObjectNode interrupted = incoming(INTERRUPTED, 2);
        property(interrupted.withArray("properties"), SCAN, FAILED);
        property(interrupted.withArray("properties"), SOURCE, "scan-host.test");
        property(metadataProperties, NATIVE, interrupted.toString());
        ObjectNode appliance = incoming(APPLIANCE, 7);
        property(appliance.withArray("properties"), SOURCE, "appliance-test");
        property(appliance.withArray("properties"), "cbom-lens:appliance-tls:export:v1", "{}");
        property(metadataProperties, NATIVE, appliance.toString());
        ObjectNode original = containing.deepCopy();

        CbomScanCoverageDetail detail = CbomScanCoverageDetail.read(containing);
        assertThat(detail.attributionSafe()).isTrue();
        assertThat(detail.groups())
                .containsExactly(
                        new CbomScanCoverageGroupDto(true, DIRECT, 3, OffsetDateTime.parse(TIME), "scan-host.test",
                                List
                                        .of(new Scope("source-1",
                                                new CbomScanCoverageDto("network", "loopback", "complete", List.of())),
                                                new Scope(null,
                                                        new CbomScanCoverageDto("location", "tcp://127.0.0.1:443",
                                                                "complete", List.of())))),
                        new CbomScanCoverageGroupDto(false, INTERRUPTED, 2, OffsetDateTime.parse(TIME),
                                "scan-host.test",
                                List
                                        .of(new Scope("source-1",
                                                new CbomScanCoverageDto("network", "loopback", "failed",
                                                        List.of("cancelled"))))),
                        new CbomScanCoverageGroupDto(false, APPLIANCE, 7, OffsetDateTime.parse(TIME), "appliance-test",
                                List.of()));
        assertThat(CbomScanCoverage.read(containing).completeLocations()).containsExactly("tcp://127.0.0.1:443");
        assertThat(detail.scopes()).hasSize(2);
        assertThat(containing).isEqualTo(original);

        property(containing.putArray("properties"), NATIVE, interrupted.toString());
        CbomScanCoverageDetail replay = CbomScanCoverageDetail.read(containing);
        assertThat(replay).isEqualTo(detail);

        containing.put("version", 4);
        assertThat(CbomScanCoverageDetail.read(containing).groups())
                .satisfiesExactly(direct -> assertThat(direct.version()).isEqualTo(4),
                        group -> assertThat(group).isEqualTo(detail.groups().get(1)),
                        group -> assertThat(group).isEqualTo(detail.groups().get(2)));
    }

    @Test
    void preservesSupportedReadErrorOnLegacyDirectScan() {
        ObjectNode containing = containing("1.6", 1);
        property(containing.withObject("metadata").withArray("properties"), SCAN, """
                {"sources":[{"id":"source-1","kind":"filesystem","scope":"filesystem_root","outcome":"partial",
                             "reasons":["read_error", "future_reason", "read_error"]}]}
                """);
        var detail = CbomScanCoverageDetail.read(containing);
        assertThat(detail.scopes())
                .containsExactly(
                        new CbomScanCoverageDto("filesystem", "filesystem_root", "partial", List.of("read_error")));
        assertThat(detail.groups()).singleElement().satisfies(group -> {
            assertThat(group.direct()).isTrue();
            assertThat(group.scopes()).containsExactly(new Scope("source-1", detail.scopes().getFirst()));
        });
        assertThat(CbomScanCoverage.read(containing).completeLocations()).isEmpty();
    }

    @Test
    void excludesMalformedAndConflictingGroupsWithoutChangingDirectCoverage() {
        ObjectNode containing = containing("1.7", 1);
        ArrayNode properties = containing.withObject("metadata").withArray("properties");
        property(properties, SCAN, FAILED);
        property(properties, NATIVE, """
                {"properties":[],"properties":[]}
                """);
        ObjectNode interrupted = incoming(INTERRUPTED, 1);
        property(interrupted.withArray("properties"), SCAN, FAILED);
        property(properties, NATIVE, interrupted.toString());
        interrupted.set("properties", ObjectMapperFactory.jsonColumn().createArrayNode());
        property(interrupted.withArray("properties"), SCAN, COMPLETE);
        property(properties, NATIVE, interrupted.toString());
        ObjectNode valid = incoming(APPLIANCE, 1);
        valid.put("timestamp", "invalid");
        property(valid.withArray("properties"), "otilm:cbom:coverage:v1", EXACT);
        property(properties, NATIVE, valid.toString());

        var detail = CbomScanCoverageDetail.read(containing);
        assertThat(detail.attributionSafe()).isFalse();
        assertThat(detail.groups())
                .extracting(CbomScanCoverageGroupDto::serialNumber)
                .containsExactly(DIRECT, APPLIANCE);
        assertThat(detail.groups().getLast().timestamp()).isNull();
        assertThat(detail.scopes()).extracting(CbomScanCoverageDto::outcome).containsExactly("failed");
        assertThat(CbomScanCoverage.read(containing).completeLocations()).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = {"""
            {"omittedSources":"0","sources":[]}
            """, """
            {"truncated":"false","sources":[]}
            """, """
            {"sources":[{"id":"source-1","kind":"network","outcome":"complete","scope":"loopback","truncated":true}]}
            """, """
            {"sources":[{"kind":"network","outcome":"complete","scope":"loopback"}]}
            """, """
            {"sources":[{"id":"same","kind":"network","outcome":"complete","scope":"loopback"},
                        {"id":"same","kind":"filesystem","outcome":"partial","scope":"filesystem_root"}]}
            """})
    void withholdsAttributionWhenLensOmittedOrMalformedSourceEvidence(String declaration) {
        ObjectNode containing = containing("1.7", 1);
        ArrayNode properties = containing.withObject("metadata").withArray("properties");
        property(properties, SCAN, declaration);
        property(properties, SOURCE, "scan-host.test");

        CbomScanCoverageDetail detail = CbomScanCoverageDetail.read(containing);
        assertThat(detail.attributionSafe()).isFalse();
        assertThat(detail.groups())
                .singleElement()
                .extracting(CbomScanCoverageGroupDto::sourceId)
                .isEqualTo("scan-host.test");
        assertThat(detail.scopes()).isEqualTo(CbomScanCoverage.read(containing).scopes());
    }

    @Test
    void exposesDirectSourceWithoutDeclaredCoverage() {
        ObjectNode containing = containing("1.7", 1);
        property(containing.withObject("metadata").withArray("properties"), SOURCE, "appliance-test");
        var detail = CbomScanCoverageDetail.read(containing);
        assertThat(detail.attributionSafe()).isTrue();
        assertThat(detail.groups())
                .containsExactly(new CbomScanCoverageGroupDto(true, DIRECT, 1, OffsetDateTime.parse(TIME),
                        "appliance-test", List.of()));
        assertThat(detail.scopes()).isEmpty();
    }

    private static ObjectNode containing(String specVersion, int version) {
        ObjectNode document = ObjectMapperFactory
                .jsonColumn()
                .createObjectNode()
                .put("serialNumber", DIRECT)
                .put("version", version)
                .put("specVersion", specVersion);
        document.putObject("metadata").put("timestamp", TIME).putArray("properties");
        return document;
    }

    private static ObjectNode incoming(String serialNumber, int version) {
        ObjectNode incoming = ObjectMapperFactory
                .jsonColumn()
                .createObjectNode()
                .put("serialNumber", serialNumber)
                .put("version", version)
                .put("timestamp", TIME);
        incoming.putArray("properties");
        return incoming;
    }

    private static void property(ArrayNode properties, String name, String value) {
        properties.addObject().put("name", name).put("value", value);
    }
}
