package com.otilm.core.service.handler.key;

import com.otilm.api.clients.ApiClientConnectorInfo;
import com.otilm.api.exception.ConnectorException;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.client.attribute.RequestAttribute;
import com.otilm.api.model.common.attribute.common.AttributeType;
import com.otilm.core.attribute.engine.AttributeEngine;
import com.otilm.core.logging.RedactedFailure;
import com.otilm.core.model.crypto.TokenProfileFullModel;
import com.otilm.core.service.callback.AttributeDefinitionResolver;
import com.otilm.core.service.v2.ConnectorInternalService;
import java.util.List;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

/** Selects the create-form values an onboarded key keeps as its Key Attributes. */
@Component
public class OnboardedKeyAttributes {

    private static final Logger logger = LoggerFactory.getLogger(OnboardedKeyAttributes.class);

    private final ConnectorInternalService connectorInternalService;
    private final AttributeDefinitionResolver attributeDefinitionResolver;
    private final AttributeEngine attributeEngine;

    public OnboardedKeyAttributes(ConnectorInternalService connectorInternalService,
            AttributeDefinitionResolver attributeDefinitionResolver, AttributeEngine attributeEngine) {
        this.connectorInternalService = connectorInternalService;
        this.attributeDefinitionResolver = attributeDefinitionResolver;
        this.attributeEngine = attributeEngine;
    }

    /**
     * Callers invoke it outside any transaction, because a definition Core lacks is fetched from the connector's
     * registry over HTTP.
     *
     * @param reported the values the connector reported, or null for none
     * @return the values to store, possibly empty
     */
    public List<RequestAttribute> storable(TokenProfileFullModel profile, List<RequestAttribute> reported) {
        if (reported == null || reported.isEmpty()) {
            return List.of();
        }
        UUID connectorUuid = profile.tokenInstance().connectorUuid();
        ApiClientConnectorInfo connector;
        try {
            connector = connectorInternalService.getConnectorForApiClient(connectorUuid);
        } catch (NotFoundException e) {
            logger.warn("The onboarded key keeps no Key Attributes: its connector {} is gone", connectorUuid);
            return List.of();
        }
        List<RequestAttribute> defined = reported
                .stream()
                .filter(value -> definitionResolvedAndStored(connector, value))
                .toList();
        return attributeEngine.wellFormedDataAttributes(connectorUuid, defined);
    }

    /** The onboarding write reads the definition from Core, so one Core lacks is fetched from the registry first. */
    private boolean definitionResolvedAndStored(ApiClientConnectorInfo connector, RequestAttribute value) {
        if (value.getUuid() == null) {
            logger.warn("The onboarded key leaves out Key Attribute {}: it names no definition UUID", value.getName());
            return false;
        }
        try {
            attributeDefinitionResolver.resolve(connector, value.getUuid(), value.getName(), AttributeType.DATA);
            return true;
        } catch (ValidationException | ConnectorException e) {
            logger
                    .warn("The onboarded key leaves out Key Attribute {}: its definition could not be resolved",
                            value.getName(), RedactedFailure.forLog(e));
            return false;
        }
    }
}
