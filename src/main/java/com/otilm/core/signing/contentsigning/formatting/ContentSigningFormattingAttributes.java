package com.otilm.core.signing.contentsigning.formatting;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.otilm.api.clients.ApiClientConnectorInfo;
import com.otilm.api.exception.ConnectorException;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.interfaces.client.v2.signing.SignatureFormattingSyncApiClient;
import com.otilm.api.model.common.attribute.common.BaseAttribute;
import com.otilm.api.model.common.attribute.common.CustomAttribute;
import com.otilm.api.model.common.attribute.common.DataAttribute;
import com.otilm.api.model.common.attribute.common.MetadataAttribute;
import com.otilm.api.model.common.attribute.common.properties.BaseAttributeProperties;
import com.otilm.api.model.common.attribute.v2.GroupAttributeV2;
import com.otilm.api.model.common.attribute.v2.InfoAttributeV2;
import com.otilm.api.model.common.attribute.v3.GroupAttributeV3;
import com.otilm.api.model.common.attribute.v3.InfoAttributeV3;
import com.otilm.api.model.common.signature.SignatureLevel;
import com.otilm.api.model.connector.signatures.formatting.v2.ReservedAttributeGroups;
import com.otilm.api.model.connector.signatures.formatting.v2.SignatureFormattingAttributesDto;
import com.otilm.api.model.connector.signatures.formatting.v2.SignatureFormattingOperation;
import com.otilm.core.client.ConnectorApiFactory;
import com.otilm.core.serialization.ObjectMapperFactory;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.springframework.stereotype.Component;

/**
 * Aggregates the per-operation formatting attribute listings a content-signing profile can reach at its {@code level}.
 *
 * <p>
 * Attribute names form a single namespace across the operations, so a name two operations declare must carry an
 * identical definition -- a shared name means one shared value.
 * </p>
 */
@Component
public class ContentSigningFormattingAttributes {

    private static final ObjectMapper CANONICAL_FORM = ObjectMapperFactory.jsonColumn();

    private final ConnectorApiFactory connectorApiFactory;

    public ContentSigningFormattingAttributes(ConnectorApiFactory connectorApiFactory) {
        this.connectorApiFactory = connectorApiFactory;
    }

    /**
     * The operations a run at {@code level} reaches, in execution order; a {@code null} level reaches the compute and
     * embed pair.
     */
    public static List<SignatureFormattingOperation> reachableOperations(SignatureLevel level) {
        List<SignatureFormattingOperation> operations = new ArrayList<>(
                List.of(SignatureFormattingOperation.COMPUTE_DTBS, SignatureFormattingOperation.EMBED_SIGNATURE_VALUE));
        if (level != null && level != SignatureLevel.SIGNED) {
            operations
                    .addAll(List
                            .of(SignatureFormattingOperation.COMPUTE_SIGNATURE_TIMESTAMP_IMPRINT,
                                    SignatureFormattingOperation.EMBED_SIGNATURE_TIMESTAMP));
        }
        return List.copyOf(operations);
    }

    /**
     * Fetches the {@code family}'s attribute listing for every operation {@code level} reaches and merges each kind of
     * attribute by name. Listings that break a signing request attribute rule or use a reserved group are rejected.
     */
    public ContentSigningFormattingDefinitions aggregate(ApiClientConnectorInfo connector, String family,
            SignatureLevel level) throws ConnectorException, ValidationException {
        Map<SignatureFormattingOperation, SignatureFormattingAttributesDto> listings = fetchOperationListings(connector,
                family, level);
        requireNoReservedGroup(listings);
        List<DataAttribute> declaredSigningRequestAttributes = validatedSigningRequestAttributeDefinitions(listings);
        return merged(listings, declaredSigningRequestAttributes);
    }

    private Map<SignatureFormattingOperation, SignatureFormattingAttributesDto> fetchOperationListings(
            ApiClientConnectorInfo connector, String family, SignatureLevel level) throws ConnectorException {
        SignatureFormattingSyncApiClient client = connectorApiFactory.getSignatureFormattingApiClientV2(connector);
        Map<SignatureFormattingOperation, SignatureFormattingAttributesDto> listings = new LinkedHashMap<>();
        for (SignatureFormattingOperation operation : reachableOperations(level)) {
            listings.put(operation, client.listFormattingAttributes(connector, operation, family));
        }
        return listings;
    }

    /** Checks the rules that let a signing request attribute be named, allowed and overridden without ambiguity. */
    private static List<DataAttribute> validatedSigningRequestAttributeDefinitions(
            Map<SignatureFormattingOperation, SignatureFormattingAttributesDto> listings) {
        requireSigningRequestAttributesOnlyOnComputeDtbs(listings);
        List<DataAttribute> declaredSigningRequestDataAttributes = requireSigningRequestAttributesAreData(listings);
        requireDistinctSigningProfileAndSigningRequestAttributeNames(listings);
        requireNoBlankGroup(declaredSigningRequestDataAttributes);
        requireNoGroupNamedAsASigningRequestAttribute(declaredSigningRequestDataAttributes);
        return declaredSigningRequestDataAttributes;
    }

    /** A signing request attribute's value travels on computeDtbs alone. */
    private static void requireSigningRequestAttributesOnlyOnComputeDtbs(
            Map<SignatureFormattingOperation, SignatureFormattingAttributesDto> listings) {
        listings.forEach((operation, listing) -> {
            if (operation != SignatureFormattingOperation.COMPUTE_DTBS
                    && !safe(listing.getSigningRequestAttributes()).isEmpty()) {
                throw new ValidationException(
                        "Signature Formatting Provider lists signing request attributes for operation '%s'; only computeDtbs lists signing request attributes"
                                .formatted(operation.getCode()));
            }
        });
    }

    /**
     * The front end names its own attribute panes after reserved groups. A connector attribute in one of them would
     * collide with a platform pane.
     */
    private static void requireNoReservedGroup(
            Map<SignatureFormattingOperation, SignatureFormattingAttributesDto> listings) {
        Stream
                .concat(declaredSigningProfileAttributes(listings).stream(),
                        declaredSigningRequestAttributes(listings).stream())
                .flatMap(ContentSigningFormattingAttributes::withGroupContents)
                .filter(declared -> ReservedAttributeGroups.isReserved(attributeGroupCode(declared)))
                .findFirst()
                .ifPresent(declared -> {
                    throw new ValidationException(
                            "Signature Formatting Provider puts attribute '%s' in group '%s'; groups starting with '%s' are reserved for the platform"
                                    .formatted(declared.getName(), attributeGroupCode(declared),
                                            ReservedAttributeGroups.PREFIX));
                });
    }

    private static Stream<BaseAttribute> withGroupContents(BaseAttribute declared) {
        List<? extends BaseAttribute> contents = switch (declared) {
            case GroupAttributeV3 group -> group.getContent();
            case GroupAttributeV2 group -> group.getContent();
            default -> null;
        };
        Stream<BaseAttribute> nested = contents == null
                ? Stream.empty()
                : contents.stream().flatMap(ContentSigningFormattingAttributes::withGroupContents);
        return Stream.concat(Stream.of(declared), nested);
    }

    /** A request supplies attribute content. A caller sets content only on a data attribute. */
    private static List<DataAttribute> requireSigningRequestAttributesAreData(
            Map<SignatureFormattingOperation, SignatureFormattingAttributesDto> listings) {
        List<DataAttribute> declaredDataAttributes = new ArrayList<>();
        for (BaseAttribute declared : declaredSigningRequestAttributes(listings)) {
            if (!(declared instanceof DataAttribute dataAttribute)) {
                throw new ValidationException(
                        "Signature Formatting Provider lists signing request attribute '%s' of type '%s'; a signing request attribute must be a data attribute"
                                .formatted(declared.getName(), declared.getType().getCode()));
            }
            declaredDataAttributes.add(dataAttribute);
        }
        return declaredDataAttributes;
    }

    private static void requireDistinctSigningProfileAndSigningRequestAttributeNames(
            Map<SignatureFormattingOperation, SignatureFormattingAttributesDto> listings) {
        Set<String> signingProfileNames = declaredSigningProfileAttributes(listings)
                .stream()
                .map(BaseAttribute::getName)
                .collect(Collectors.toSet());
        for (BaseAttribute declared : declaredSigningRequestAttributes(listings)) {
            if (signingProfileNames.contains(declared.getName())) {
                throw new ValidationException(
                        "Signature Formatting Provider lists '%s' both as a signing profile and as a signing request attribute; a name belongs to one list only"
                                .formatted(declared.getName()));
            }
        }
    }

    /**
     * A profile can allow a grouped signing request attribute by its group. The group therefore needs a name a profile
     * can list.
     */
    private static void requireNoBlankGroup(List<DataAttribute> declaredSigningRequestDataAttributes) {
        for (DataAttribute declared : declaredSigningRequestDataAttributes) {
            String group = attributeGroupCode(declared);
            if (group != null && group.isBlank()) {
                throw new ValidationException(
                        "Signature Formatting Provider groups signing request attribute '%s' under a blank name; a group needs a name a Signing Profile can allow"
                                .formatted(declared.getName()));
            }
        }
    }

    private static void requireNoGroupNamedAsASigningRequestAttribute(
            List<DataAttribute> declaredSigningRequestDataAttributes) {
        Set<String> requestNames = declaredSigningRequestDataAttributes
                .stream()
                .map(BaseAttribute::getName)
                .collect(Collectors.toSet());
        for (DataAttribute declared : declaredSigningRequestDataAttributes) {
            String group = attributeGroupCode(declared);
            if (group != null && requestNames.contains(group)) {
                throw new ValidationException(
                        "Signature Formatting Provider groups signing request attribute '%s' under '%s', which also names a signing request attribute; a group and a signing request attribute need distinct names"
                                .formatted(declared.getName(), group));
            }
        }
    }

    static String attributeGroupCode(BaseAttribute declared) {
        BaseAttributeProperties properties = switch (declared) {
            case DataAttribute data -> data.getProperties();
            case InfoAttributeV3 info -> info.getProperties();
            case InfoAttributeV2 info -> info.getProperties();
            case MetadataAttribute metadata -> metadata.getProperties();
            case CustomAttribute custom -> custom.getProperties();
            case GroupAttributeV3 ignored -> null;
            case GroupAttributeV2 ignored -> null;
            default -> null;
        };
        return properties == null ? null : properties.getGroup();
    }

    private static ContentSigningFormattingDefinitions merged(
            Map<SignatureFormattingOperation, SignatureFormattingAttributesDto> listings,
            List<DataAttribute> declaredSigningRequestAttributes) {
        ByName<BaseAttribute> signingProfileAttributes = new ByName<>();
        listings
                .forEach((operation, listing) -> safe(listing.getSigningProfileAttributes())
                        .forEach(declared -> signingProfileAttributes.add(declared, operation)));
        ByName<DataAttribute> signingRequestAttributes = new ByName<>();
        declaredSigningRequestAttributes
                .forEach(declared -> signingRequestAttributes.add(declared, SignatureFormattingOperation.COMPUTE_DTBS));
        return new ContentSigningFormattingDefinitions(signingProfileAttributes.attributes(),
                signingRequestAttributes.attributes());
    }

    private static List<BaseAttribute> declaredSigningProfileAttributes(
            Map<SignatureFormattingOperation, SignatureFormattingAttributesDto> listings) {
        return listings
                .values()
                .stream()
                .flatMap(listing -> safe(listing.getSigningProfileAttributes()).stream())
                .toList();
    }

    private static List<BaseAttribute> declaredSigningRequestAttributes(
            Map<SignatureFormattingOperation, SignatureFormattingAttributesDto> listings) {
        return listings
                .values()
                .stream()
                .flatMap(listing -> safe(listing.getSigningRequestAttributes()).stream())
                .toList();
    }

    private static List<BaseAttribute> safe(List<BaseAttribute> declared) {
        return declared == null ? List.of() : declared;
    }

    /** Formatting attributes merged by name, each kept with the operation that declared it first. */
    private static final class ByName<A extends BaseAttribute> {

        private record Declaration<A>(A attribute, SignatureFormattingOperation operation) {
        }

        private final Map<String, Declaration<A>> declarations = new LinkedHashMap<>();

        void add(A declared, SignatureFormattingOperation operation) {
            Declaration<A> first = declarations.putIfAbsent(declared.getName(), new Declaration<>(declared, operation));
            if (first != null && !sameDefinition(first.attribute(), declared)) {
                throw new ValidationException(
                        conflictingDefinitionsMessage(declared.getName(), first.operation(), operation));
            }
        }

        List<A> attributes() {
            return declarations.values().stream().map(Declaration::attribute).toList();
        }

        private static String conflictingDefinitionsMessage(String name, SignatureFormattingOperation firstDeclarer,
                SignatureFormattingOperation operation) {
            return firstDeclarer == operation
                    ? "Signature Formatting Provider declares formatting attribute '%s' twice for operation '%s', with different definitions; a name must carry one definition"
                            .formatted(name, operation.getCode())
                    : "Signature Formatting Provider declares formatting attribute '%s' differently for operation '%s' than for operation '%s'; a shared name must carry one shared definition"
                            .formatted(name, operation.getCode(), firstDeclarer.getCode());
        }

        private static boolean sameDefinition(BaseAttribute existing, BaseAttribute declared) {
            if (existing == declared) {
                return true;
            }
            try {
                return CANONICAL_FORM.writeValueAsString(existing).equals(CANONICAL_FORM.writeValueAsString(declared));
            } catch (JsonProcessingException e) {
                // Our own serialization fault, so it must not surface as the caller's "the connector declares it
                // differently" message, which sends the operator to the wrong vendor.
                throw new IllegalStateException("Failed to render formatting attribute '%s' to its canonical form"
                        .formatted(declared.getName()), e);
            }
        }
    }
}
