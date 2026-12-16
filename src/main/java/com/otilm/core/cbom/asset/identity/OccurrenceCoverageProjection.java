package com.otilm.core.cbom.asset.identity;

import com.fasterxml.jackson.databind.JsonNode;
import com.otilm.api.model.core.cbom.CbomScanCoverageGroupDto;
import com.otilm.api.model.core.cbom.CbomScanCoverageOccurrenceLinkDto;
import com.otilm.core.service.acme.identifier.AcmeIdentifierPolicy;
import java.net.InetAddress;
import java.net.URI;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

/** Correlates Lens occurrences with coverage only when their evidence identifies a single compatible source. */
public final class OccurrenceCoverageProjection {

    private static final String FILESYSTEM = "filesystem";
    private static final String NETWORK = "network";
    private static final String BOM_REF = "bom-ref";
    private static final Pattern DRIVE_ROOT = Pattern.compile("[A-Za-z]:/");
    private static final int MAX_LINKS = OccurrenceSearchProjection.MAX_INDEXED_OBSERVATIONS;
    private static final Target AMBIGUOUS = new Target(-1, -1, false);

    private OccurrenceCoverageProjection() {
    }

    public record Links(List<CbomScanCoverageOccurrenceLinkDto> items, boolean truncated) {

        public static Links empty() {
            return new Links(List.of(), false);
        }
    }

    public static Links read(JsonNode document, List<CbomScanCoverageGroupDto> groups) {
        if (groups.isEmpty() || !OccurrenceSearchProjection.isLensProducer(document.path("metadata"))) {
            return Links.empty();
        }
        Map<Source, Target> targets = indexTargets(groups);
        if (targets.values().stream().noneMatch(Target::linkable)) {
            return Links.empty();
        }
        var walk = CbomComponentWalk.read(document);
        if (walk.depthLimitReached()) {
            return Links.empty();
        }
        Set<String> duplicateRefs = duplicateRefs(walk.components());
        List<CbomScanCoverageOccurrenceLinkDto> links = new ArrayList<>();
        for (JsonNode component : walk.components()) {
            String ref = OccurrenceSearchProjection.text(component.path(BOM_REF), 1024);
            JsonNode occurrences = component.path("evidence").path("occurrences");
            if (ref == null || duplicateRefs.contains(ref) || !occurrences.isArray()) {
                continue;
            }
            for (int index = 0; index < occurrences.size(); index++) {
                Target target = target(occurrences.get(index), targets);
                if (target == null) {
                    continue;
                }
                if (links.size() == MAX_LINKS) {
                    return new Links(List.copyOf(links), true);
                }
                links.add(new CbomScanCoverageOccurrenceLinkDto(ref, index, target.groupIndex(), target.scopeIndex()));
            }
        }
        return new Links(List.copyOf(links), false);
    }

    private static Set<String> duplicateRefs(List<JsonNode> components) {
        Set<String> seen = new HashSet<>();
        Set<String> duplicates = new HashSet<>();
        for (JsonNode component : components) {
            String ref = OccurrenceSearchProjection.text(component.path(BOM_REF), 1024);
            if (ref != null && !seen.add(ref)) {
                duplicates.add(ref);
            }
        }
        return duplicates;
    }

    private static Map<Source, Target> indexTargets(List<CbomScanCoverageGroupDto> groups) {
        Map<Source, Target> targets = new HashMap<>();
        for (int groupIndex = 0; groupIndex < groups.size(); groupIndex++) {
            var group = groups.get(groupIndex);
            if (group.sourceId() == null) {
                return Map.of();
            }
            String producer = group.sourceId();
            boolean hasScanScope = false;
            for (int scopeIndex = 0; scopeIndex < group.scopes().size(); scopeIndex++) {
                var scope = group.scopes().get(scopeIndex);
                var coverage = scope.coverage();
                if (FILESYSTEM.equals(coverage.kind()) || NETWORK.equals(coverage.kind())) {
                    hasScanScope = true;
                    String expectedScope = FILESYSTEM.equals(coverage.kind()) ? "filesystem_root" : "loopback";
                    boolean linkable = scope.localSourceId() != null && expectedScope.equals(coverage.scope())
                            && ("complete".equals(coverage.outcome()) || "partial".equals(coverage.outcome()));
                    targets
                            .merge(new Source(producer, coverage.kind()), new Target(groupIndex, scopeIndex, linkable),
                                    (first, second) -> AMBIGUOUS);
                }
            }
            if (!hasScanScope) {
                targets.put(new Source(producer, FILESYSTEM), AMBIGUOUS);
                targets.put(new Source(producer, NETWORK), AMBIGUOUS);
            }
        }
        return targets;
    }

    private static Target target(JsonNode occurrence, Map<Source, Target> targets) {
        JsonNode context = OccurrenceSearchProjection.lensContext(occurrence.path("additionalContext"));
        if (context.hasNonNull("externalClaim")) {
            return null;
        }
        JsonNode origin = context.path("origin");
        String producer = OccurrenceSearchProjection.text(origin.path("source"), 253);
        String kind = switch (origin.path("kind").asText()) {
            case "file", "keystore" -> FILESYSTEM;
            case NETWORK -> NETWORK;
            default -> null;
        };
        if (producer == null || kind == null) {
            return null;
        }
        Target target = targets.get(new Source(producer, kind));
        return target != null && target.linkable() && matchesScope(kind, origin, occurrence) ? target : null;
    }

    private static boolean matchesScope(String kind, JsonNode origin, JsonNode occurrence) {
        String scope = OccurrenceSearchProjection.text(origin.path("scope"), 1024);
        String location = OccurrenceSearchProjection.text(occurrence.path("location"), 1024);
        if (scope == null || location == null) {
            return false;
        }
        try {
            URI uri = URI.create(location);
            if (NETWORK.equals(kind)) {
                return "tcp".equals(uri.getScheme()) && uri.getPort() > 0 && uri.getPort() <= 65535
                        && uri.getRawUserInfo() == null && sameLoopbackAddress(scope, uri.getHost());
            }
            return location.startsWith("filesystem:///") && withinFilesystemScope(scope, uri.getPath());
        } catch (IllegalArgumentException ex) {
            return false;
        }
    }

    private static boolean withinFilesystemScope(String scope, String location) {
        boolean drivePath = DRIVE_ROOT.matcher(scope).lookingAt();
        if (drivePath) {
            // Lens uses a forward-slash scope and prefixes the same drive with a slash in its URI.
            if (scope.indexOf('\\') >= 0 || location.indexOf('\\') >= 0) {
                return false;
            }
            String drive = scope.substring(0, 2);
            if (!location.startsWith("/" + drive.toUpperCase(Locale.ROOT) + "/")
                    && !location.startsWith("/" + drive.toLowerCase(Locale.ROOT) + "/")) {
                return false;
            }
            scope = scope.substring(drive.length());
            location = location.substring(drive.length() + 1);
        }
        if (!scope.startsWith("/") || location.indexOf('\0') >= 0) {
            return false;
        }
        Optional<List<String>> root = normalizedSegments(scope, drivePath);
        Optional<List<String>> path = normalizedSegments(location, drivePath);
        return root
                .flatMap(prefix -> path
                        .filter(segments -> segments.size() >= prefix.size()
                                && segments.subList(0, prefix.size()).equals(prefix)))
                .isPresent();
    }

    private static Optional<List<String>> normalizedSegments(String absolutePath, boolean drivePath) {
        List<String> segments = new ArrayList<>();
        for (String segment : absolutePath.split("/")) {
            if ("..".equals(segment)) {
                if (!segments.isEmpty()) {
                    segments.removeLast();
                } else if (drivePath) {
                    return Optional.empty();
                }
            } else if (!segment.isEmpty() && !".".equals(segment)) {
                segments.add(segment);
            }
        }
        return Optional.of(segments);
    }

    private static boolean sameLoopbackAddress(String scope, String host) {
        InetAddress origin = literalAddress(scope);
        return origin != null && origin.isLoopbackAddress() && origin.equals(literalAddress(host));
    }

    private static InetAddress literalAddress(String value) {
        if (value == null) {
            return null;
        }
        String address = value.startsWith("[") && value.endsWith("]") ? value.substring(1, value.length() - 1) : value;
        byte[] bytes = AcmeIdentifierPolicy.addressBytes(address).orElse(null);
        if (bytes == null) {
            return null;
        }
        try {
            return InetAddress.getByAddress(bytes);
        } catch (UnknownHostException ex) {
            return null;
        }
    }

    private record Source(String producer, String kind) {
    }

    private record Target(int groupIndex, int scopeIndex, boolean linkable) {
    }
}
