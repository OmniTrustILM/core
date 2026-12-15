package com.otilm.core.cbom.ingest;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.otilm.api.model.core.cbom.CbomScanCoverageDto;
import com.otilm.core.cbom.asset.identity.Occurrences;
import com.otilm.core.serialization.ObjectMapperFactory;
import com.otilm.core.service.acme.identifier.AcmeIdentifierPolicy;
import java.net.InetAddress;
import java.net.URI;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.StreamSupport;

/** Interpret opt-in coverage declarations without affecting the document's eligibility for ingest. */
public record CbomScanCoverage(List<CbomScanCoverageDto> scopes, List<String> completeLocations) {

    private static final String EXACT = "otilm:cbom:coverage:v1";
    private static final String LENS = "cbom-lens:scan:coverage:v1";
    private static final String OUTCOME_FIELD = "outcome";
    private static final String COMPLETE = "complete";
    private static final String UNKNOWN = "unknown";
    private static final String LOOPBACK = "loopback";
    private static final String NETWORK = "network";
    private static final String FILESYSTEM = "filesystem";
    private static final Set<String> OUTCOMES = Set.of(COMPLETE, "partial", "failed", "excluded", UNKNOWN);
    private static final Set<String> LENS_SCOPES = Set.of(LOOPBACK, "filesystem_root");
    private static final Set<String> LENS_REASONS = Set.of("cancelled", "timeout");
    private static final Set<String> LENS_KINDS = Set.of(NETWORK, FILESYSTEM);
    private static final ObjectMapper JSON = ObjectMapperFactory.jsonColumn();
    private static final int MAX_SCOPE_COUNT = 1024;
    private static final int MAX_PROPERTY_LENGTH = 256 * 1024;

    public static CbomScanCoverage read(JsonNode document) {
        if (document == null) {
            return new CbomScanCoverage(List.of(), List.of());
        }
        List<CbomScanCoverageDto> scopes = new ArrayList<>();
        JsonNode lens = property(document, LENS);
        for (JsonNode source : lens.path("sources")) {
            if (scopes.size() >= MAX_SCOPE_COUNT) {
                break;
            }
            String kind = source.path("kind").asText();
            String outcome = source.path(OUTCOME_FIELD).asText();
            if (LENS_KINDS.contains(kind) && OUTCOMES.contains(outcome)) {
                String scope = source.path("scope").asText();
                List<String> reasons = StreamSupport
                        .stream(source.path("reasons").spliterator(), false)
                        .map(JsonNode::asText)
                        .filter(LENS_REASONS::contains)
                        .distinct()
                        .toList();
                scopes.add(new CbomScanCoverageDto(kind, LENS_SCOPES.contains(scope) ? scope : null, outcome, reasons));
            }
        }
        Map<String, String> exactScopes = exactScopes(property(document, EXACT), incompleteLensScopes(lens));
        exactScopes
                .forEach((location, outcome) -> scopes
                        .add(new CbomScanCoverageDto("location", location, outcome, List.of())));
        List<String> completeLocations = exactScopes
                .entrySet()
                .stream()
                .filter(entry -> COMPLETE.equals(entry.getValue()))
                .map(Map.Entry::getKey)
                .toList();
        return new CbomScanCoverage(List.copyOf(scopes), completeLocations);
    }

    public static CbomScanCoverage read(Map<String, Object> document) {
        JsonNode tree = JSON.valueToTree(document);
        return read(tree);
    }

    private static Map<String, String> exactScopes(JsonNode property, Set<String> incompleteLensScopes) {
        JsonNode scopes = property.path("scopes");
        if (!property.isObject() || property.size() != 1 || !scopes.isArray() || scopes.size() > MAX_SCOPE_COUNT) {
            return Map.of();
        }
        Map<String, String> byLocation = new LinkedHashMap<>();
        for (JsonNode scope : scopes) {
            JsonNode locationNode = scope.path("location");
            String location = locationNode.asText();
            String outcome = scope.path(OUTCOME_FIELD).asText();
            if (isExactLocation(locationNode, location)) {
                String recognized = scope.size() == 2 && OUTCOMES.contains(outcome) ? outcome : UNKNOWN;
                if (COMPLETE.equals(recognized) && overlapsIncompleteLensScope(location, incompleteLensScopes)) {
                    recognized = UNKNOWN;
                }
                byLocation.merge(location, recognized, (one, other) -> UNKNOWN);
            }
        }
        return byLocation;
    }

    private static Set<String> incompleteLensScopes(JsonNode lens) {
        if (lens.isMissingNode()) {
            return Set.of();
        }
        JsonNode sources = lens.path("sources");
        if (!sources.isArray() || lens.path("omittedSources").asInt() > 0) {
            return LENS_KINDS;
        }
        boolean incomplete = lens.path("truncated").asBoolean();
        return StreamSupport
                .stream(sources.spliterator(), false)
                .filter(source -> LENS_KINDS.contains(source.path("kind").asText()))
                .filter(source -> incomplete || source.path("truncated").asBoolean()
                        || !COMPLETE.equals(source.path(OUTCOME_FIELD).asText()))
                .map(CbomScanCoverage::lensScopeKind)
                .collect(Collectors.toUnmodifiableSet());
    }

    private static String lensScopeKind(JsonNode source) {
        String kind = source.path("kind").asText();
        return NETWORK.equals(kind) && LOOPBACK.equals(source.path("scope").asText()) ? LOOPBACK : kind;
    }

    private static boolean overlapsIncompleteLensScope(String location, Set<String> incompleteScopes) {
        if (location.startsWith("tcp://")) {
            return incompleteScopes.contains(NETWORK)
                    || (incompleteScopes.contains(LOOPBACK) && !isNonLoopbackLiteral(URI.create(location).getHost()));
        }
        return incompleteScopes.contains(FILESYSTEM);
    }

    private static boolean isNonLoopbackLiteral(String host) {
        String address = host.startsWith("[") ? host.substring(1, host.length() - 1) : host;
        return AcmeIdentifierPolicy.addressBytes(address).map(CbomScanCoverage::isNonLoopbackAddress).orElse(false);
    }

    private static boolean isNonLoopbackAddress(byte[] bytes) {
        try {
            InetAddress address = InetAddress.getByAddress(bytes);
            return !address.isLoopbackAddress() && !address.isAnyLocalAddress();
        } catch (UnknownHostException e) {
            return false;
        }
    }

    private static boolean isExactLocation(JsonNode node, String location) {
        if (!node.isTextual() || location.isEmpty() || location.length() >= 1024
                || !location.equals(Occurrences.sanitizeLocation(node))) {
            return false;
        }
        try {
            URI uri = URI.create(location);
            if ("tcp".equals(uri.getScheme())) {
                return uri.getHost() != null && uri.getPort() > 0 && uri.getPort() <= 65535 && uri.getPath().isEmpty();
            }
            return location.startsWith("filesystem:///") && uri.getPath().length() > 1 && uri.normalize().equals(uri)
                    && !location.contains("*");
        } catch (IllegalArgumentException ex) {
            return false;
        }
    }

    private static JsonNode property(JsonNode document, String name) {
        String value = null;
        for (JsonNode properties : List.of(document.path("metadata").path("properties"), document.path("properties"))) {
            if (!properties.isArray()) {
                continue;
            }
            for (JsonNode property : properties) {
                if (!name.equals(property.path("name").asText())) {
                    continue;
                }
                JsonNode field = property.path("value");
                if (value != null || !field.isTextual() || field.textValue().length() > MAX_PROPERTY_LENGTH) {
                    return JSON.nullNode();
                }
                value = field.textValue();
            }
        }
        if (value == null) {
            return JSON.missingNode();
        }
        try {
            JsonNode declaration = JSON
                    .reader()
                    .with(DeserializationFeature.FAIL_ON_READING_DUP_TREE_KEY,
                            DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
                    .readTree(value);
            return declaration != null && declaration.isObject() ? declaration : JSON.nullNode();
        } catch (JsonProcessingException e) {
            return JSON.nullNode();
        }
    }
}
