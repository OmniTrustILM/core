package com.otilm.core.signing.contentsigning.formatting;

import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.client.attribute.RequestAttribute;
import com.otilm.api.model.common.attribute.common.AttributeContent;
import com.otilm.api.model.common.attribute.common.AttributeVersion;
import com.otilm.api.model.common.attribute.common.BaseAttribute;
import com.otilm.api.model.common.attribute.common.DataAttribute;
import com.otilm.api.model.common.attribute.common.content.AttributeContentType;
import com.otilm.api.model.common.attribute.common.content.data.AttributeContentData;
import com.otilm.api.model.common.attribute.common.properties.DataAttributeProperties;
import com.otilm.api.model.common.error.ProblemCauseDto;
import com.otilm.core.signing.engine.error.SigningEngineException;
import com.otilm.core.signing.engine.error.SigningEngineFailure;
import com.otilm.core.util.AttributeDefinitionUtils;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/**
 * Checks the signing request attributes set by a signing request against its Signing Profile and the formatter's
 * listing. A profile allows a signing request attribute by its own name or by its group.
 */
public final class SigningRequestAttributesCheck {

    private SigningRequestAttributesCheck() {
    }

    /**
     * Refuses the request, naming every attribute that is a signing profile attribute, undeclared, sent twice, not
     * allowed by the profile, or refused by its definition, and any attribute sent without a name. The refusal leaves
     * out each value, which may be personal data.
     */
    public static void requireAccepted(String profileName, ContentSigningFormattingDefinitions definitions,
            Set<String> allowed, List<RequestAttribute> requested) throws SigningEngineException {
        List<ProblemCauseDto> causes = refusals(definitions, allowed, requested);
        if (!causes.isEmpty()) {
            String refusal = "Signing request attributes refused: "
                    + causes.stream().map(ProblemCauseDto::getReason).collect(Collectors.joining("; "));
            throw new SigningEngineException(SigningEngineFailure.INVALID_INPUT,
                    "Signing Profile '%s' refuses the request. %s".formatted(profileName, refusal), null, refusal,
                    List.copyOf(causes));
        }
    }

    /** The profile's allowed entries the formatter's listing does not declare. */
    public static List<String> undeclaredAllowedNames(ContentSigningFormattingDefinitions definitions,
            Set<String> allowed) {
        Set<String> declaredPermissionNames = definitions
                .signingRequestAttributes()
                .stream()
                .flatMap(SigningRequestAttributesCheck::permissionNames)
                .collect(Collectors.toSet());
        return allowed.stream().filter(name -> !declaredPermissionNames.contains(name)).toList();
    }

    /**
     * One cause per refused attribute, joining its distinct problems, and one nameless cause for attributes sent
     * without a name.
     */
    private static List<ProblemCauseDto> refusals(ContentSigningFormattingDefinitions definitions, Set<String> allowed,
            List<RequestAttribute> requested) {
        Set<String> signingProfileNames = definitions
                .signingProfileAttributes()
                .stream()
                .map(BaseAttribute::getName)
                .collect(Collectors.toSet());
        Map<String, DataAttribute> declared = requestDefinitionsByName(definitions);
        List<ProblemCauseDto> causes = new ArrayList<>();
        for (Map.Entry<String, List<RequestAttribute>> sent : sentByName(requested).entrySet()) {
            String name = sent.getKey();
            if (name == null) {
                causes.add(new ProblemCauseDto(null, "an attribute is sent without a name"));
                continue;
            }
            Set<String> problems = new LinkedHashSet<>();
            Consumer<String> refuse = problems::add;
            List<RequestAttribute> copies = sent.getValue();
            if (copies.size() > 1) {
                refuse.accept("'%s' is sent %d times".formatted(name, copies.size()));
            }
            DataAttribute definition = declared.get(name);
            if (signingProfileNames.contains(name)) {
                refuse
                        .accept("'%s' is a signing profile attribute, which only the Signing Profile sets"
                                .formatted(name));
            } else if (definition == null) {
                refuse.accept("'%s' is not a signing request attribute the formatter declares".formatted(name));
            } else if (!isAllowed(definition, allowed)) {
                refuse.accept(notAllowedReason(definition));
            } else {
                copies.forEach(copy -> valueProblem(definition, copy).ifPresent(refuse));
            }
            if (!problems.isEmpty()) {
                causes.add(new ProblemCauseDto(name, String.join("; ", problems)));
            }
        }
        return causes;
    }

    private static boolean isAllowed(DataAttribute definition, Set<String> allowed) {
        return permissionNames(definition).anyMatch(allowed::contains);
    }

    private static String notAllowedReason(DataAttribute definition) {
        String group = ContentSigningFormattingAttributes.attributeGroupCode(definition);
        String refusal = "'%s' is not allowed by the Signing Profile".formatted(definition.getName());
        return group == null ? refusal : refusal + ", nor is its group '%s'".formatted(group);
    }

    /**
     * Returns the first problem of one value. The shared validator throws on missing data and skips the content type,
     * structured content data, the item count and closed lists, so those checks run before it.
     */
    private static Optional<String> valueProblem(DataAttribute definition, RequestAttribute sent) {
        String name = definition.getName();
        AttributeVersion definitionVersion = AttributeVersion.fromIntVersion(definition.getVersion());
        if (sent.getVersion() != definitionVersion) {
            return Optional
                    .of("'%s' is attribute version %s, but its definition is version %s"
                            .formatted(name, codeOf(sent.getVersion()), definitionVersion.getCode()));
        }
        if (sent.getContentType() != definition.getContentType()) {
            return Optional
                    .of("'%s' has content type %s, but its definition has %s"
                            .formatted(name, codeOf(sent.getContentType()), codeOf(definition.getContentType())));
        }
        List<AttributeContent> items = sent.getContent();
        if (items == null || items.isEmpty()) {
            return Optional.of("'%s' carries no value".formatted(name));
        }
        if (items.stream().anyMatch(item -> item == null || item.getData() == null)) {
            return Optional.of("'%s' carries an item without data".formatted(name));
        }
        if (items.stream().anyMatch(SigningRequestAttributesCheck::hasIncompleteData)) {
            return Optional.of("'%s' carries incomplete content data".formatted(name));
        }
        DataAttributeProperties properties = propertiesOf(definition);
        if (items.size() > 1 && !properties.isMultiSelect()) {
            return Optional.of("'%s' carries %d values, but its definition takes one".formatted(name, items.size()));
        }
        if (isClosedList(definition, properties) && !items.stream().allMatch(item -> isOption(definition, item))) {
            return Optional.of("'%s' carries a value outside its definition's options".formatted(name));
        }
        try {
            AttributeDefinitionUtils.validateAttributes(List.of(definition), List.of(sent));
            return Optional.empty();
        } catch (ValidationException e) {
            return Optional.of("'%s' has a value its definition refuses".formatted(name));
        }
    }

    private static boolean hasIncompleteData(AttributeContent item) {
        if (!(item.getData() instanceof AttributeContentData data)) {
            return false;
        }
        try {
            data.validate();
            return false;
        } catch (ValidationException e) {
            return true;
        }
    }

    private static DataAttributeProperties propertiesOf(DataAttribute definition) {
        return definition.getProperties() == null ? new DataAttributeProperties() : definition.getProperties();
    }

    private static boolean isClosedList(DataAttribute definition, DataAttributeProperties properties) {
        List<AttributeContent> options = definition.getContent();
        return properties.isList() && !properties.isExtensibleList() && options != null && !options.isEmpty();
    }

    private static boolean isOption(DataAttribute definition, AttributeContent item) {
        List<AttributeContent> options = definition.getContent();
        return options.stream().anyMatch(option -> Objects.equals(option.getData(), item.getData()));
    }

    private static String codeOf(AttributeVersion version) {
        return version == null ? "unset" : version.getCode();
    }

    private static String codeOf(AttributeContentType contentType) {
        return contentType == null ? "unset" : contentType.getCode();
    }

    private static Stream<String> permissionNames(DataAttribute definition) {
        String group = ContentSigningFormattingAttributes.attributeGroupCode(definition);
        return group == null ? Stream.of(definition.getName()) : Stream.of(definition.getName(), group);
    }

    private static Map<String, DataAttribute> requestDefinitionsByName(
            ContentSigningFormattingDefinitions definitions) {
        return definitions
                .signingRequestAttributes()
                .stream()
                .collect(Collectors.toMap(DataAttribute::getName, Function.identity()));
    }

    private static Map<String, List<RequestAttribute>> sentByName(List<RequestAttribute> requested) {
        Map<String, List<RequestAttribute>> byName = new LinkedHashMap<>();
        for (RequestAttribute attribute : requested) {
            byName.computeIfAbsent(attribute.getName(), name -> new ArrayList<>()).add(attribute);
        }
        return byName;
    }
}
