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
    void exposesDistinctGroups_whenIncomingSourcesReuseLocalIds(String specVersion) {
        // given
        var containing = buildEnrichedDocument(specVersion, 3);
        var original = containing.deepCopy();

        // when
        CbomScanCoverageDetail detail = CbomScanCoverageDetail.read(containing);

        // then
        assertThat(detail.attributionSafe()).isTrue();
        assertThat(detail.groups()).containsExactlyElementsOf(buildExpectedGroups(3));
        assertThat(CbomScanCoverage.read(containing).completeLocations()).containsExactly("tcp://127.0.0.1:443");
        assertThat(detail.scopes()).hasSize(2);
        assertThat(containing).isEqualTo(original);
    }

    @Test
    void preservesGroupOrderAndCounts_whenNativeEvidenceIsReplayed() {
        // given
        var containing = buildEnrichedDocument("1.7", 3);
        addProperty(containing.putArray("properties"), NATIVE, buildInterruptedScan().toString());

        // when
        CbomScanCoverageDetail detail = CbomScanCoverageDetail.read(containing);

        // then
        assertThat(detail.attributionSafe()).isTrue();
        assertThat(detail.groups()).containsExactlyElementsOf(buildExpectedGroups(3));
    }

    @Test
    void preservesIncomingRevisions_whenContainingRevisionChanges() {
        // given
        var laterVersion = 4;
        var containing = buildEnrichedDocument("1.7", laterVersion);

        // when
        CbomScanCoverageDetail detail = CbomScanCoverageDetail.read(containing);

        // then
        assertThat(detail.groups()).containsExactlyElementsOf(buildExpectedGroups(laterVersion));
    }

    @Test
    void preservesReadError_whenLegacyDirectScanIsPartial() {
        // given
        var containing = buildContainingDocument("1.6", 1);
        addProperty(containing.withObject("metadata").withArray("properties"), SCAN, """
                {"sources":[{"id":"source-1","kind":"filesystem","scope":"filesystem_root","outcome":"partial",
                             "reasons":["read_error", "future_reason", "read_error"]}]}
                """);

        // when
        CbomScanCoverageDetail detail = CbomScanCoverageDetail.read(containing);

        // then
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
    void excludesOnlyMalformedGroup_whenNativeEvidenceContainsDuplicateKeys() {
        // given
        var containing = buildEnrichedDocument("1.7", 3);
        var duplicateKeys = """
                {"properties":[],"properties":[]}
                """;
        addProperty(containing.putArray("properties"), NATIVE, duplicateKeys);

        // when
        CbomScanCoverageDetail detail = CbomScanCoverageDetail.read(containing);

        // then
        assertThat(detail.attributionSafe()).isFalse();
        assertThat(detail.groups()).containsExactlyElementsOf(buildExpectedGroups(3));
        assertThat(CbomScanCoverage.read(containing).completeLocations()).containsExactly("tcp://127.0.0.1:443");
    }

    @Test
    void excludesConflictingGroups_whenEvidenceDisagreesAboutOneRevision() {
        // given
        var containing = buildContainingDocument("1.7", 1);
        var properties = containing.withObject("metadata").withArray("properties");
        addProperty(properties, SCAN, FAILED);
        addProperty(properties, SOURCE, "scan-host.test");
        var first = buildIncomingScan(INTERRUPTED, 2);
        addProperty(first.withArray("properties"), SCAN, FAILED);
        addProperty(first.withArray("properties"), SOURCE, "scan-host.test");
        var conflicting = buildIncomingScan(INTERRUPTED, 2);
        addProperty(conflicting.withArray("properties"), SCAN, COMPLETE);
        addProperty(conflicting.withArray("properties"), SOURCE, "scan-host.test");
        addProperty(properties, NATIVE, first.toString());
        addProperty(properties, NATIVE, conflicting.toString());

        // when
        CbomScanCoverageDetail detail = CbomScanCoverageDetail.read(containing);

        // then
        assertThat(detail.attributionSafe()).isFalse();
        assertThat(detail.groups()).extracting(CbomScanCoverageGroupDto::serialNumber).containsExactly(DIRECT);
        assertThat(detail.scopes()).extracting(CbomScanCoverageDto::outcome).containsExactly("failed");
        assertThat(CbomScanCoverage.read(containing).completeLocations()).isEmpty();
    }

    @Test
    void retainsIncomingGroupWithoutTimestamp_whenTimestampIsInvalid() {
        // given
        var containing = buildContainingDocument("1.7", 1);
        var properties = containing.withObject("metadata").withArray("properties");
        addProperty(properties, SCAN, FAILED);
        addProperty(properties, SOURCE, "scan-host.test");
        var invalidTimestamp = "invalid";
        var incoming = buildIncomingScan(APPLIANCE, 1).put("timestamp", invalidTimestamp);
        addProperty(incoming.withArray("properties"), SOURCE, "appliance-test");
        addProperty(incoming.withArray("properties"), "otilm:cbom:coverage:v1", EXACT);
        addProperty(properties, NATIVE, incoming.toString());

        // when
        CbomScanCoverageDetail detail = CbomScanCoverageDetail.read(containing);

        // then
        assertThat(detail.groups())
                .extracting(CbomScanCoverageGroupDto::serialNumber)
                .containsExactly(DIRECT, APPLIANCE);
        assertThat(detail.groups().getLast().timestamp()).isNull();
        assertThat(detail.scopes()).extracting(CbomScanCoverageDto::outcome).containsExactly("failed");
        assertThat(CbomScanCoverage.read(containing).completeLocations()).isEmpty();
    }

    @Test
    void retainsAcceptedGroups_whenNativeEvidenceExceedsEntryLimit() {
        // given
        var containing = buildEnrichedDocument("1.7", 3);
        var repeatedEvidence = containing.withObject("metadata").withArray("properties");
        var replay = buildInterruptedScan().toString();
        for (int i = 0; i < 63; i++) {
            addProperty(repeatedEvidence, NATIVE, replay);
        }

        // when
        CbomScanCoverageDetail detail = CbomScanCoverageDetail.read(containing);

        // then
        assertThat(detail.attributionSafe()).isFalse();
        assertThat(detail.groups()).containsExactlyElementsOf(buildExpectedGroups(3));
    }

    @Test
    void retainsAcceptedGroups_whenNativeEvidenceExceedsTotalSizeLimit() {
        // given
        var containing = buildEnrichedDocument("1.7", 3);
        var properties = containing.withObject("metadata").withArray("properties");
        var repeatedEvidence = buildInterruptedScan().toString();
        var paddedEvidence = repeatedEvidence
                + " ".repeat(CbomScanCoverage.MAX_PROPERTY_LENGTH - repeatedEvidence.length());
        for (int i = 0; i < 4; i++) {
            addProperty(properties, NATIVE, paddedEvidence);
        }

        // when
        CbomScanCoverageDetail detail = CbomScanCoverageDetail.read(containing);

        // then
        assertThat(detail.attributionSafe()).isFalse();
        assertThat(detail.groups()).containsExactlyElementsOf(buildExpectedGroups(3));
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
    void withholdsAttribution_whenLensOmittedOrMalformedSourceEvidence(String declaration) {
        // given
        var containing = buildContainingDocument("1.7", 1);
        var properties = containing.withObject("metadata").withArray("properties");
        addProperty(properties, SCAN, declaration);
        addProperty(properties, SOURCE, "scan-host.test");

        // when
        CbomScanCoverageDetail detail = CbomScanCoverageDetail.read(containing);

        // then
        assertThat(detail.attributionSafe()).isFalse();
        assertThat(detail.groups())
                .singleElement()
                .extracting(CbomScanCoverageGroupDto::sourceId)
                .isEqualTo("scan-host.test");
        assertThat(detail.scopes()).isEqualTo(CbomScanCoverage.read(containing).scopes());
    }

    @Test
    void exposesDirectSource_whenScanHasNoDeclaredCoverage() {
        // given
        var containing = buildContainingDocument("1.7", 1);
        addProperty(containing.withObject("metadata").withArray("properties"), SOURCE, "appliance-test");

        // when
        CbomScanCoverageDetail detail = CbomScanCoverageDetail.read(containing);

        // then
        assertThat(detail.attributionSafe()).isTrue();
        assertThat(detail.groups())
                .containsExactly(new CbomScanCoverageGroupDto(true, DIRECT, 1, OffsetDateTime.parse(TIME),
                        "appliance-test", List.of()));
        assertThat(detail.scopes()).isEmpty();
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static ObjectNode buildEnrichedDocument(String specVersion, int version) {
        var containing = buildContainingDocument(specVersion, version);
        var properties = containing.withObject("metadata").withArray("properties");
        addProperty(properties, SCAN, COMPLETE);
        addProperty(properties, SOURCE, "scan-host.test");
        addProperty(properties, "otilm:cbom:coverage:v1", EXACT);
        addProperty(properties, NATIVE, buildInterruptedScan().toString());
        var appliance = buildIncomingScan(APPLIANCE, 7);
        addProperty(appliance.withArray("properties"), SOURCE, "appliance-test");
        addProperty(appliance.withArray("properties"), "cbom-lens:appliance-tls:export:v1", "{}");
        addProperty(properties, NATIVE, appliance.toString());
        return containing;
    }

    private static ObjectNode buildInterruptedScan() {
        var interrupted = buildIncomingScan(INTERRUPTED, 2);
        addProperty(interrupted.withArray("properties"), SCAN, FAILED);
        addProperty(interrupted.withArray("properties"), SOURCE, "scan-host.test");
        return interrupted;
    }

    private static List<CbomScanCoverageGroupDto> buildExpectedGroups(int version) {
        var timestamp = OffsetDateTime.parse(TIME);
        return List
                .of(new CbomScanCoverageGroupDto(true, DIRECT, version, timestamp, "scan-host.test",
                        List
                                .of(new Scope("source-1",
                                        new CbomScanCoverageDto("network", "loopback", "complete", List.of())),
                                        new Scope(null,
                                                new CbomScanCoverageDto("location", "tcp://127.0.0.1:443", "complete",
                                                        List.of())))),
                        new CbomScanCoverageGroupDto(false, INTERRUPTED, 2, timestamp, "scan-host.test",
                                List
                                        .of(new Scope("source-1",
                                                new CbomScanCoverageDto("network", "loopback", "failed",
                                                        List.of("cancelled"))))),
                        new CbomScanCoverageGroupDto(false, APPLIANCE, 7, timestamp, "appliance-test", List.of()));
    }

    private static ObjectNode buildContainingDocument(String specVersion, int version) {
        ObjectNode document = ObjectMapperFactory
                .jsonColumn()
                .createObjectNode()
                .put("serialNumber", DIRECT)
                .put("version", version)
                .put("specVersion", specVersion);
        document.putObject("metadata").put("timestamp", TIME).putArray("properties");
        return document;
    }

    private static ObjectNode buildIncomingScan(String serialNumber, int version) {
        ObjectNode incoming = ObjectMapperFactory
                .jsonColumn()
                .createObjectNode()
                .put("serialNumber", serialNumber)
                .put("version", version)
                .put("timestamp", TIME);
        incoming.putArray("properties");
        return incoming;
    }

    private static void addProperty(ArrayNode properties, String name, String value) {
        properties.addObject().put("name", name).put("value", value);
    }
}
