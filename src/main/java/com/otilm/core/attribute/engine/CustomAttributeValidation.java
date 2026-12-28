package com.otilm.core.attribute.engine;

import com.otilm.api.exception.AttributeException;
import com.otilm.api.exception.ValidationError;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.client.attribute.RequestAttribute;
import com.otilm.api.model.common.attribute.common.AttributeType;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.core.dao.entity.AttributeDefinition;
import com.otilm.core.dao.entity.AttributeRelation;
import com.otilm.core.dao.repository.AttributeRelationRepository;
import com.otilm.core.exception.ValidationErrorWithProblemCause;
import com.otilm.core.security.authz.SecurityResourceFilter;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.function.Function;
import java.util.stream.Collectors;
import org.springframework.stereotype.Component;

/**
 * Checks custom attributes against the resource they are set on and the caller's permissions. A {@code null} filter
 * stands for a caller who may change every custom attribute.
 */
@Component
public class CustomAttributeValidation {

    private final AttributeRelationRepository attributeRelationRepository;

    public CustomAttributeValidation(AttributeRelationRepository attributeRelationRepository) {
        this.attributeRelationRepository = attributeRelationRepository;
    }

    /** Validates the content, and refuses an attribute the caller may not change. */
    void validateWritableContent(Resource resource, List<RequestAttribute> attributes,
            SecurityResourceFilter securityResourceFilter) throws ValidationException {
        if (securityResourceFilter != null && attributes != null && !attributes.isEmpty()) {
            requireChangeable(resource, attributes, securityResourceFilter);
        }
        validateContent(resource, attributes, securityResourceFilter);
    }

    private void requireChangeable(Resource resource, List<RequestAttribute> attributes,
            SecurityResourceFilter securityResourceFilter) {
        Map<String, UUID> definitionUuidsByName = definitionsOf(resource)
                .stream()
                .collect(Collectors.toMap(AttributeDefinition::getName, AttributeDefinition::getUuid));
        List<ValidationError> unknownAttributes = attributes
                .stream()
                .filter(attribute -> !definitionUuidsByName.containsKey(attribute.getName()))
                .map(attribute -> ValidationError
                        .create("Content for custom attribute {} is provided but resource {} is not associated with it",
                                attribute.getName(), resource.getLabel()))
                .toList();
        if (!unknownAttributes.isEmpty()) {
            throw new ValidationException(unknownAttributes);
        }
        List<String> forbiddenNames = attributes
                .stream()
                .map(RequestAttribute::getName)
                .filter(name -> !securityResourceFilter.allowsObject(definitionUuidsByName.get(name)))
                .distinct()
                .toList();
        if (!forbiddenNames.isEmpty()) {
            throw notAllowedToSet(String.join(", ", forbiddenNames));
        }
    }

    /** Validates the content of the attributes the caller may change, and ignores the others. */
    void validateContent(Resource resource, List<RequestAttribute> attributes,
            SecurityResourceFilter securityResourceFilter) throws ValidationException {
        List<AttributeDefinition> definitions = definitionsOf(resource);
        Map<String, AttributeDefinition> changeable = definitions
                .stream()
                .filter(definition -> mayChange(securityResourceFilter, definition))
                .collect(Collectors.toMap(AttributeDefinition::getName, Function.identity()));
        Set<String> ignoredNames = definitions
                .stream()
                .map(AttributeDefinition::getName)
                .filter(name -> !changeable.containsKey(name))
                .collect(Collectors.toSet());
        List<RequestAttribute> requested = Objects.requireNonNullElse(attributes, List.of());
        List<RequestAttribute> checked = requested
                .stream()
                .filter(attribute -> !ignoredNames.contains(attribute.getName()))
                .toList();

        List<ValidationError> errors = unusableAttributes(resource, checked, changeable);
        if (errors.isEmpty()) {
            errors = AttributeContentValidation.validateAttributesContent(changeable, checked);
        }
        if (!errors.isEmpty()) {
            throw new ValidationException(errors);
        }
    }

    private static List<ValidationError> unusableAttributes(Resource resource, List<RequestAttribute> attributes,
            Map<String, AttributeDefinition> definitionsByName) {
        List<ValidationError> errors = new ArrayList<>();
        for (RequestAttribute attribute : attributes) {
            String name = attribute.getName();
            AttributeDefinition definition = definitionsByName.get(name);
            if (definition == null) {
                errors
                        .add(ValidationErrorWithProblemCause
                                .naming(name,
                                        "Content for custom attribute {} is provided but resource {} is not associated with it",
                                        name, resource.getLabel()));
            } else if (!Boolean.TRUE.equals(definition.isEnabled())) {
                errors
                        .add(ValidationErrorWithProblemCause
                                .naming(name, "Content for custom attribute {} is provided but attribute is disabled",
                                        name));
            }
        }
        return errors;
    }

    /** Requires an enabled custom attribute of the resource that the caller may change. */
    void requireWritable(Resource resource, AttributeDefinition definition,
            SecurityResourceFilter securityResourceFilter) throws AttributeException {
        if (definition.getType() != AttributeType.CUSTOM) {
            throw refusal(definition,
                    "Cannot update content of attribute. Only custom attributes are allowed to be updated directly.");
        }
        if (!Boolean.TRUE.equals(definition.isEnabled())) {
            throw refusal(definition, "Cannot update content of disabled attribute.");
        }
        if (attributeRelationRepository
                .findByResourceAndAttributeDefinitionUuidAndAttributeDefinitionTypeAndAttributeDefinitionEnabled(
                        resource, definition.getUuid(), AttributeType.CUSTOM, true)
                .isEmpty()) {
            throw refusal(definition, "Cannot update content of attribute since it is not associated with resource "
                    + resource.getLabel());
        }
        if (!mayChange(securityResourceFilter, definition)) {
            throw notAllowedToSet(definition.getName());
        }
    }

    static void requireUpdatePermission(SecurityResourceFilter securityResourceFilter, AttributeDefinition definition)
            throws AttributeException {
        if (!mayChange(securityResourceFilter, definition)) {
            throw new AttributeException(
                    String.format("Updating custom attribute `%s` is not allowed", definition.getName()));
        }
    }

    private static boolean mayChange(SecurityResourceFilter securityResourceFilter, AttributeDefinition definition) {
        return securityResourceFilter == null || securityResourceFilter.allowsObject(definition.getUuid());
    }

    private List<AttributeDefinition> definitionsOf(Resource resource) {
        return attributeRelationRepository
                .findByResourceAndAttributeDefinitionType(resource, AttributeType.CUSTOM)
                .stream()
                .map(AttributeRelation::getAttributeDefinition)
                .toList();
    }

    private static ValidationException notAllowedToSet(String attributeNames) {
        return new ValidationException(
                ValidationError.create("Not allowed to set custom attributes: {}", attributeNames));
    }

    private static AttributeException refusal(AttributeDefinition definition, String reason) {
        return new AttributeException(reason, definition.getUuid().toString(), definition.getName(),
                definition.getType(), null);
    }
}
