package com.otilm.core.attribute.engine;

import com.otilm.api.exception.ValidationError;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.client.attribute.RequestAttribute;
import com.otilm.api.model.common.attribute.common.AttributeType;
import com.otilm.core.dao.entity.AttributeDefinition;
import com.otilm.core.dao.repository.AttributeDefinitionRepository;
import com.otilm.core.exception.ValidationErrorWithProblemCause;
import java.util.Optional;
import java.util.UUID;
import org.springframework.stereotype.Component;

/** Finds the definition a data attribute in a request identifies. */
@Component
public class DataAttributeDefinitionLookup {

    private final AttributeDefinitionRepository attributeDefinitionRepository;

    public DataAttributeDefinitionLookup(AttributeDefinitionRepository attributeDefinitionRepository) {
        this.attributeDefinitionRepository = attributeDefinitionRepository;
    }

    /** The definition with the attribute's uuid, whose name agrees. */
    Optional<AttributeDefinition> find(UUID connectorUuid, RequestAttribute requestAttribute) {
        if (requestAttribute.getUuid() == null) {
            return Optional.empty();
        }
        return attributeDefinitionRepository
                .findByTypeAndConnectorUuidAndAttributeUuidAndName(AttributeType.DATA, connectorUuid,
                        requestAttribute.getUuid(), requestAttribute.getName());
    }

    AttributeDefinition require(UUID connectorUuid, RequestAttribute requestAttribute) {
        return find(connectorUuid, requestAttribute)
                .orElseThrow(() -> new ValidationException(mismatchError(connectorUuid, requestAttribute)));
    }

    /** Why a data attribute identifies no definition, naming the attribute. */
    ValidationError mismatchError(UUID connectorUuid, RequestAttribute requestAttribute) {
        String name = requestAttribute.getName();
        if (requestAttribute.getUuid() == null) {
            return ValidationErrorWithProblemCause
                    .naming(name, "Attribute {} has no uuid; provide the uuid of the attribute", name);
        }
        boolean nameKnown = !attributeDefinitionRepository
                .findAllByTypeAndConnectorUuidAndName(AttributeType.DATA, connectorUuid, name)
                .isEmpty();
        if (nameKnown) {
            return ValidationErrorWithProblemCause
                    .naming(name, "Attribute {} is sent with uuid {}, which is not the uuid of its definition", name,
                            requestAttribute.getUuid());
        }
        return ValidationErrorWithProblemCause
                .naming(name, "Content for attribute {} is provided but definition is not found", name);
    }
}
