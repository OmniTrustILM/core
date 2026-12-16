package com.otilm.core.cbom.asset.identity;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectReader;
import com.fasterxml.jackson.databind.node.MissingNode;
import com.otilm.core.serialization.ObjectMapperFactory;
import java.net.URI;
import java.net.URISyntaxException;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/** Derives searchable location facts from a CBOM without projecting producer context verbatim. */
public final class OccurrenceSearchProjection {

    public static final int MAX_INDEXED_OBSERVATIONS = 1024;

    // Keep one extra candidate so ingest can detect truncation without scanning the remainder.
    static final int MAX_COLLECTED_OBSERVATIONS = MAX_INDEXED_OBSERVATIONS + 1;

    private static final String LENS_TOOL = "CBOM-Lens";
    private static final String LENS_SOURCE_ID = "cbom-lens:source:id";
    private static final int MAX_CONTEXT_LENGTH = 8192;
    private static final Set<String> NON_NETWORK_SCHEMES = Set.of("file", "filesystem", "jar");
    private static final Pattern HOST_NAME = Pattern
            .compile("[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?"
                    + "(?:\\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*+\\.?");
    private static final ObjectReader CONTEXT_READER = ObjectMapperFactory
            .storage()
            .reader()
            .with(DeserializationFeature.FAIL_ON_TRAILING_TOKENS, DeserializationFeature.FAIL_ON_READING_DUP_TREE_KEY);

    public record Observation(Integer evidenceIndex, String componentRef, int occurrenceIndex, String location,
            String producerHost, String service, Integer port) {

        Observation shiftEvidenceIndex(int offset) {
            return evidenceIndex == null || offset == 0
                    ? this
                    : new Observation(evidenceIndex + offset, componentRef, occurrenceIndex, location, producerHost,
                            service, port);
        }

        public Observation withinEvidence(int evidenceSize) {
            return evidenceIndex == null || evidenceIndex < evidenceSize
                    ? this
                    : new Observation(null, componentRef, occurrenceIndex, location, producerHost, service, port);
        }
    }

    private record Service(String ref, String name) {
    }

    private final String application;
    private final boolean lensProducer;
    private final Map<String, String> lensSourceIds;
    private final Map<URI, Set<Service>> servicesByEndpoint;

    OccurrenceSearchProjection(JsonNode document) {
        JsonNode metadata = document.path("metadata");
        JsonNode subject = metadata.path("component");
        application = "application".equals(subject.path("type").textValue()) ? text(subject.path("name"), 256) : null;
        lensProducer = isLensProducer(metadata);
        lensSourceIds = lensProducer ? lensSourceIds(metadata.path("properties")) : Map.of();
        servicesByEndpoint = indexServices(document.path("services"));
    }

    String application() {
        return application;
    }

    List<Observation> observations(JsonNode component, int retainedCount) {
        JsonNode occurrences = component.path("evidence").path("occurrences");
        if (!occurrences.isArray()) {
            return List.of();
        }
        List<Observation> observations = new ArrayList<>();
        String componentRef = text(component.path("bom-ref"), 1024);
        int objectIndex = 0;
        for (int index = 0; index < occurrences.size() && observations.size() < MAX_COLLECTED_OBSERVATIONS; index++) {
            JsonNode occurrence = occurrences.get(index);
            if (!occurrence.isObject()) {
                continue;
            }
            Integer evidenceIndex = objectIndex < retainedCount ? objectIndex : null;
            objectIndex++;
            Observation observation = observation(occurrence, componentRef, index, evidenceIndex);
            if (observation != null) {
                observations.add(observation);
            }
        }
        return List.copyOf(observations);
    }

    private Observation observation(JsonNode occurrence, String componentRef, int index, Integer evidenceIndex) {
        String location = storable(Occurrences.sanitizeLocation(occurrence.path("location")), 1024);
        URI endpoint = endpoint(location);
        JsonNode context = lensProducer ? lensContext(occurrence.path("additionalContext")) : MissingNode.getInstance();
        String producerHost = producerHost(context);
        String service = observedService(endpoint, context);
        Integer port = endpoint != null && endpoint.getPort() > 0 && endpoint.getPort() <= 65535
                ? endpoint.getPort()
                : null;
        return producerHost == null && service == null && port == null
                ? null
                : new Observation(evidenceIndex, componentRef, index, location, producerHost, service, port);
    }

    private String observedService(URI endpoint, JsonNode context) {
        Set<Service> candidates = endpoint == null ? Set.of() : servicesByEndpoint.getOrDefault(endpoint, Set.of());
        if (candidates.size() == 1) {
            return candidates.iterator().next().name();
        }
        if ("network".equals(context.path("origin").path("kind").textValue())) {
            String ref = text(context.path("serviceRef"), 1024);
            List<Service> matching = candidates
                    .stream()
                    .filter(service -> ref != null && ref.equals(service.ref()))
                    .toList();
            if (matching.size() == 1) {
                return matching.getFirst().name();
            }
        }
        return null;
    }

    private String producerHost(JsonNode context) {
        JsonNode origin = context.path("origin");
        String kind = origin.path("kind").asText();
        String source = text(origin.path("source"), 253);
        // The Lens document and its occurrence must agree on the source. Scope and endpoint hosts describe the target.
        return ("file".equals(kind) || "network".equals(kind)) && source != null
                ? lensSourceIds.get(source.toLowerCase(Locale.ROOT))
                : null;
    }

    static JsonNode lensContext(JsonNode context) {
        String raw = context.textValue();
        if (raw != null && raw.length() <= MAX_CONTEXT_LENGTH) {
            try {
                JsonNode parsed = CONTEXT_READER.readTree(raw);
                if (parsed != null && parsed.isObject()) {
                    return parsed;
                }
            } catch (JsonProcessingException e) {
                // Optional evidence may be free text or malformed JSON.
            }
        }
        return MissingNode.getInstance();
    }

    static boolean isLensProducer(JsonNode metadata) {
        JsonNode tools = metadata.path("tools");
        JsonNode toolList = tools.isArray() ? tools : tools.path("components");
        return toolList.isArray()
                && toolList.valueStream().anyMatch(tool -> LENS_TOOL.equals(tool.path("name").textValue()));
    }

    private static Map<String, String> lensSourceIds(JsonNode properties) {
        if (!properties.isArray()) {
            return Map.of();
        }
        Map<String, String> ids = new HashMap<>();
        for (JsonNode property : properties) {
            if (LENS_SOURCE_ID.equals(property.path("name").textValue())) {
                String value = text(property.path("value"), 253);
                if (value != null && isHost(value)) {
                    ids.putIfAbsent(value.toLowerCase(Locale.ROOT), value);
                }
            }
        }
        return ids;
    }

    private static boolean isHost(String host) {
        if (HOST_NAME.matcher(host).matches()) {
            return true;
        }
        URI address = endpoint("tcp://[" + host + "]");
        return address != null && address.getHost().equals("[" + host + "]");
    }

    private static Map<URI, Set<Service>> indexServices(JsonNode services) {
        Map<URI, Set<Service>> indexed = new HashMap<>();
        ArrayDeque<JsonNode> pending = new ArrayDeque<>();
        pending.push(services);
        while (!pending.isEmpty()) {
            JsonNode entries = pending.pop();
            if (!entries.isArray()) {
                continue;
            }
            for (JsonNode service : entries) {
                pending.push(service.path("services"));
                Service descriptor = new Service(text(service.path("bom-ref"), 1024), text(service.path("name"), 256));
                JsonNode endpoints = service.path("endpoints");
                if (!endpoints.isArray()) {
                    continue;
                }
                for (JsonNode value : endpoints) {
                    URI endpoint = endpoint(storable(Occurrences.sanitizeLocation(value), 1024));
                    if (endpoint != null) {
                        indexed.computeIfAbsent(endpoint, unused -> new LinkedHashSet<>()).add(descriptor);
                    }
                }
            }
        }
        return indexed;
    }

    private static URI endpoint(String location) {
        if (location != null) {
            try {
                URI uri = new URI(location);
                if (uri.getHost() != null && uri.isAbsolute()
                        && !NON_NETWORK_SCHEMES.contains(uri.getScheme().toLowerCase(Locale.ROOT))) {
                    return uri;
                }
            } catch (URISyntaxException e) {
                // Occurrence locations also include file paths, source pointers and free text.
            }
        }
        return null;
    }

    static String text(JsonNode value, int limit) {
        return storable(value.textValue(), limit);
    }

    private static String storable(String value, int limit) {
        if (value == null || value.isBlank() || value.codePointCount(0, value.length()) > limit) {
            return null;
        }
        return value
                .codePoints()
                .anyMatch(cp -> Character.isISOControl(cp)
                        || (cp >= Character.MIN_SURROGATE && cp <= Character.MAX_SURROGATE)) ? null : value;
    }
}
