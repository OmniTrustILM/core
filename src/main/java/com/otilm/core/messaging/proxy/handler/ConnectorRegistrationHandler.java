package com.otilm.core.messaging.proxy.handler;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.otilm.api.clients.mq.model.ConnectorRegistrationRequest;
import com.otilm.api.clients.mq.model.ProxyMessage;
import com.otilm.api.exception.AlreadyExistException;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.exception.ValidationError;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.client.attribute.RequestAttribute;
import com.otilm.api.model.client.connector.ConnectorRequestDto;
import com.otilm.api.model.core.connector.AuthType;
import com.otilm.core.exception.ValidationErrorWithProblemCause;
import com.otilm.core.service.ConnectorRegistrationExternalService;
import java.util.List;
import java.util.Objects;
import java.util.stream.Collectors;
import lombok.extern.slf4j.Slf4j;
import org.apache.commons.lang3.exception.ExceptionUtils;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Component;

/**
 * Handler for connector registration messages from proxy instances.
 *
 * <p>
 * Registration messages are fire-and-forget: the proxy sends the request and does not wait for a response. This handler
 * converts the message to a ConnectorRequestDto and delegates to ConnectorRegistrationExternalService.
 * </p>
 */
@Slf4j
@Component
@ConditionalOnProperty(name = "proxy.enabled", havingValue = "true")
public class ConnectorRegistrationHandler implements MessageTypeResponseHandler {

    private static final String MESSAGE_TYPE = "connector.register";

    private static final String REGISTRATION_FAILED = "Failed to register connector: name={} error={}";

    private static final TypeReference<List<RequestAttribute>> REQUEST_ATTRIBUTES = new TypeReference<>() {
    };

    private final ConnectorRegistrationExternalService connectorRegistrationService;
    private final ObjectMapper objectMapper;

    public ConnectorRegistrationHandler(ConnectorRegistrationExternalService connectorRegistrationService,
            @Qualifier("jacksonObjectMapper") ObjectMapper objectMapper) {
        this.connectorRegistrationService = connectorRegistrationService;
        this.objectMapper = objectMapper;
    }

    @Override
    public String getMessageType() {
        return MESSAGE_TYPE;
    }

    @Override
    public void handleResponse(ProxyMessage message) {
        ConnectorRegistrationRequest regReq = message.getConnectorRegistrationRequest();
        if (regReq == null) {
            log
                    .warn("Received connector registration message with no registration data: proxyId={}",
                            message.getProxyId());
            return;
        }

        log
                .info("Processing connector registration from proxy: name={} url={} proxyCode={}", regReq.getName(),
                        regReq.getUrl(), regReq.getProxyCode());

        ConnectorRequestDto dto;
        try {
            dto = toConnectorRequestDto(regReq);
        } catch (ValidationException | IllegalArgumentException e) {
            log.error(REGISTRATION_FAILED, regReq.getName(), e.getMessage());
            return;
        }

        try {
            var result = connectorRegistrationService.registerConnector(dto);
            log.info("Connector registered successfully: name={} uuid={}", regReq.getName(), result.getUuid());
        } catch (AlreadyExistException | NotFoundException e) {
            log.error(REGISTRATION_FAILED, regReq.getName(), e.getMessage());
        } catch (Exception e) {
            if (dto.getAuthAttributes().isEmpty() && dto.getCustomAttributes().isEmpty()) {
                log.error(REGISTRATION_FAILED, regReq.getName(), e.getMessage(), e);
            } else {
                // the messages are left out because validation, JSON and database errors can quote attribute values
                log
                        .error("Failed to register connector: name={} error={} refusedAttributes={}", regReq.getName(),
                                describeTypes(e), listRefusedAttributes(e));
            }
        }
    }

    private static String describeTypes(Exception e) {
        return ExceptionUtils
                .getThrowableList(e)
                .stream()
                .map(cause -> cause.getClass().getSimpleName())
                .collect(Collectors.joining(" caused by "));
    }

    private static List<String> listRefusedAttributes(Exception e) {
        if (!(e instanceof ValidationException validationException)) {
            return List.of();
        }
        return validationException
                .getErrors()
                .stream()
                .filter(ValidationErrorWithProblemCause.class::isInstance)
                .map(error -> ((ValidationErrorWithProblemCause) error).cause().getName())
                .filter(Objects::nonNull)
                .toList();
    }

    private ConnectorRequestDto toConnectorRequestDto(ConnectorRegistrationRequest regReq) {
        ConnectorRequestDto dto = new ConnectorRequestDto();
        dto.setName(regReq.getName());
        dto.setUrl(regReq.getUrl());
        dto.setAuthType(AuthType.findByCode(regReq.getAuthType()));
        dto.setProxyCode(regReq.getProxyCode());
        dto.setAuthAttributes(toRequestAttributes("authAttributes", regReq.getAuthAttributes()));
        dto.setCustomAttributes(toRequestAttributes("customAttributes", regReq.getCustomAttributes()));
        return dto;
    }

    private List<RequestAttribute> toRequestAttributes(String listName, List<Object> attributes) {
        if (attributes == null) {
            return List.of();
        }
        List<RequestAttribute> converted;
        try {
            converted = objectMapper.convertValue(attributes, REQUEST_ATTRIBUTES);
        } catch (IllegalArgumentException e) {
            // the cause is left out because its message quotes the attribute value, which can be a secret
            throw malformed(listName);
        }
        if (converted.stream().anyMatch(Objects::isNull)) {
            throw malformed(listName);
        }
        return converted;
    }

    private static ValidationException malformed(String listName) {
        return new ValidationException(ValidationError.create("The registration has malformed {}", listName));
    }
}
