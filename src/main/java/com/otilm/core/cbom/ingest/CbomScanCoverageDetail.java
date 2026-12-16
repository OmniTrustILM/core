package com.otilm.core.cbom.ingest;

import com.fasterxml.jackson.databind.JsonNode;
import com.otilm.api.model.core.cbom.CbomScanCoverageDto;
import com.otilm.api.model.core.cbom.CbomScanCoverageGroupDto;
import com.otilm.core.cbom.asset.identity.OccurrenceCoverageProjection;
import com.otilm.core.cbom.asset.identity.OccurrenceCoverageProjection.Links;
import com.otilm.core.cbom.ingest.CbomScanCoverage.Declarations;
import java.time.OffsetDateTime;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/** Coverage for the exact authorized revision, including incoming native scan declarations. */
public record CbomScanCoverageDetail(List<CbomScanCoverageDto> scopes, List<CbomScanCoverageGroupDto> groups,
        boolean attributionSafe, Links occurrenceLinks) {

    private static final String NATIVE_EVIDENCE = "cbom-lens:enrichment:native-evidence:v1";
    private static final String SOURCE_ID = "cbom-lens:source:id";
    private static final int MAX_INCOMING_SCANS = 64;
    private static final int MAX_EVIDENCE_LENGTH = 4 * CbomScanCoverage.MAX_PROPERTY_LENGTH;
    private static final Pattern SERIAL_NUMBER = Pattern
            .compile("urn:uuid:[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}", Pattern.CASE_INSENSITIVE);

    public static CbomScanCoverageDetail read(Map<String, Object> document) {
        return read(CbomScanCoverage.tree(document));
    }

    public static CbomScanCoverageDetail read(JsonNode document) {
        List<JsonNode> properties = CbomScanCoverage.properties(document);
        Declarations declarations = CbomScanCoverage.declarations(properties);
        List<CbomScanCoverageGroupDto> groups = new ArrayList<>();
        var direct = group(true, document, document.path("metadata").path("timestamp"), properties, declarations);
        if (direct.sourceId() != null || !direct.scopes().isEmpty()) {
            groups.add(direct);
        }

        Incoming incoming = incoming(properties);
        boolean safe = incoming.attributionSafe() && declarations.attributionSafe()
                && (direct.scopes().isEmpty() || direct.sourceId() != null);
        for (JsonNode source : incoming.scans()) {
            List<JsonNode> nativeProperties = List.of(source.path("properties"));
            Declarations nativeDeclarations = CbomScanCoverage.declarations(nativeProperties);
            var group = group(false, source, source.path("timestamp"), nativeProperties, nativeDeclarations);
            groups.add(group);
            safe &= group.serialNumber() != null && group.version() != null && group.sourceId() != null
                    && nativeDeclarations.attributionSafe();
        }
        Links links = safe ? OccurrenceCoverageProjection.read(document, groups) : Links.empty();
        return new CbomScanCoverageDetail(declarations.coverage().scopes(), List.copyOf(groups), safe, links);
    }

    private static CbomScanCoverageGroupDto group(boolean direct, JsonNode source, JsonNode timestamp,
            List<JsonNode> properties, Declarations declarations) {
        String sourceId = CbomScanCoverage.identifier(CbomScanCoverage.propertyValue(properties, SOURCE_ID));
        return new CbomScanCoverageGroupDto(direct, serialNumber(source), version(source), timestamp(timestamp),
                sourceId, declarations.scopes());
    }

    private static Incoming incoming(List<JsonNode> propertyLists) {
        Set<JsonNode> uniqueScans = new LinkedHashSet<>();
        Map<Revision, JsonNode> byRevision = new LinkedHashMap<>();
        Set<Revision> conflicts = new HashSet<>();
        boolean safe = true;
        int count = 0;
        int length = 0;
        for (JsonNode properties : propertyLists) {
            if (!properties.isArray()) {
                continue;
            }
            for (JsonNode property : properties) {
                if (!NATIVE_EVIDENCE.equals(property.path("name").textValue())) {
                    continue;
                }
                JsonNode field = property.path("value");
                count++;
                if (field.isTextual() && field.textValue().length() <= CbomScanCoverage.MAX_PROPERTY_LENGTH) {
                    length += field.textValue().length();
                }
                if (count > MAX_INCOMING_SCANS || length > MAX_EVIDENCE_LENGTH) {
                    return accepted(uniqueScans, conflicts, false);
                }
                JsonNode source = CbomScanCoverage.parseObject(field);
                if (!source.path("properties").isArray()) {
                    safe = false;
                    continue;
                }
                if (uniqueScans.add(source)) {
                    Revision revision = revision(source);
                    if (revision != null && byRevision.putIfAbsent(revision, source) != null) {
                        conflicts.add(revision);
                    }
                }
            }
        }
        return accepted(uniqueScans, conflicts, safe);
    }

    private static Incoming accepted(Set<JsonNode> scans, Set<Revision> conflicts, boolean safe) {
        List<JsonNode> accepted = scans.stream().filter(scan -> !conflicts.contains(revision(scan))).toList();
        return new Incoming(accepted, safe && conflicts.isEmpty());
    }

    private static Revision revision(JsonNode source) {
        String serial = serialNumber(source);
        Integer version = version(source);
        return serial == null || version == null ? null : new Revision(serial.toLowerCase(Locale.ROOT), version);
    }

    private static String serialNumber(JsonNode source) {
        String value = source.path("serialNumber").textValue();
        return value != null && SERIAL_NUMBER.matcher(value).matches() ? value : null;
    }

    private static Integer version(JsonNode source) {
        JsonNode version = source.path("version");
        return version.isIntegralNumber() && version.canConvertToInt() && version.intValue() > 0
                ? version.intValue()
                : null;
    }

    private static OffsetDateTime timestamp(JsonNode timestamp) {
        String value = timestamp.textValue();
        if (value == null || value.length() > 64) {
            return null;
        }
        try {
            return OffsetDateTime.parse(value);
        } catch (DateTimeParseException e) {
            return null;
        }
    }

    private record Revision(String serialNumber, int version) {
    }

    private record Incoming(List<JsonNode> scans, boolean attributionSafe) {
    }
}
