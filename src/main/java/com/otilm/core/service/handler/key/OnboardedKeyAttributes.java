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
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

/** Selects the create-form values onboarded keys keep as their Key Attributes. */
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

    /** Starts the selection for one onboarding call. */
    public Selection forProfile(TokenProfileFullModel profile) {
        return new Selection(profile.tokenInstance().connectorUuid());
    }

    /**
     * Callers use it outside any transaction, because a missing definition is fetched from the connector's registry
     * over HTTP. It remembers each resolution, a miss included, so a batch asks the registry once per definition.
     */
    public final class Selection {

        private final UUID connectorUuid;
        private final AttributeEngine.ReportedValuesChecker checker;
        private final Map<DefinitionReference, Boolean> resolved = new HashMap<>();
        private ApiClientConnectorInfo connector;
        private boolean connectorLookedUp;

        private Selection(UUID connectorUuid) {
            this.connectorUuid = connectorUuid;
            this.checker = attributeEngine.reportedValuesChecker(connectorUuid);
        }

        /**
         * Keeps the reported values whose definition resolves and that are well formed.
         *
         * @param reported the values the connector reported, or null for none
         * @return the values to store, possibly empty
         */
        public List<RequestAttribute> storable(List<RequestAttribute> reported) {
            if (reported == null || reported.isEmpty() || connector() == null) {
                return List.of();
            }
            List<RequestAttribute> defined = reported.stream().filter(this::definitionResolvedAndStored).toList();
            return checker.wellFormed(defined);
        }

        /** The connector, or null once it is gone. */
        private ApiClientConnectorInfo connector() {
            if (!connectorLookedUp) {
                connectorLookedUp = true;
                try {
                    connector = connectorInternalService.getConnectorForApiClient(connectorUuid);
                } catch (NotFoundException e) {
                    logger.warn("The onboarded keys keep no Key Attributes: their connector {} is gone", connectorUuid);
                }
            }
            return connector;
        }

        /** The onboarding write reads the definition from Core, so a missing one is fetched from the registry first. */
        private boolean definitionResolvedAndStored(RequestAttribute value) {
            if (value.getUuid() == null) {
                logger
                        .warn("The onboarded key leaves out Key Attribute {}: it names no definition UUID",
                                value.getName());
                return false;
            }
            return resolved
                    .computeIfAbsent(new DefinitionReference(value.getUuid(), value.getName()),
                            reference -> resolve(value));
        }

        private boolean resolve(RequestAttribute value) {
            try {
                attributeDefinitionResolver.resolve(connector, value.getUuid(), value.getName(), AttributeType.DATA);
                return true;
            } catch (ValidationException | ConnectorException e) {
                logger
                        .warn("The onboarded keys leave out Key Attribute {}: its definition could not be resolved",
                                value.getName(), RedactedFailure.forLog(e));
                return false;
            }
        }
    }

    private record DefinitionReference(UUID uuid, String name) {
    }
}
