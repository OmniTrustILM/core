package com.otilm.core.api.web;

import com.otilm.api.exception.ConnectorCommunicationException;
import com.otilm.api.model.common.ErrorMessageDto;
import com.otilm.core.signing.engine.error.SigningEngineException;
import com.otilm.core.signing.engine.error.SigningEngineFailure;
import com.otilm.core.util.ConnectorTransportFailures;
import java.util.Objects;
import org.apache.commons.lang3.exception.ExceptionUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

/**
 * Maps native signing failures to HTTP statuses for the native controller only. The body carries the wire-safe client
 * message, and a refusal also carries its causes, whose reasons the connector contract keeps free of secrets and
 * values. The signing engines log every failure they throw, so this advice logs them at debug level only.
 */
@RestControllerAdvice(assignableTypes = NativeSigningControllerImpl.class)
@Order(Ordered.HIGHEST_PRECEDENCE)
public class NativeSigningExceptionHandlingAdvice {

    public static final int RETRY_AFTER_SECONDS = 30;

    private static final String INTERNAL_FALLBACK = "Internal signing error";
    private static final String CONNECTOR_UNAVAILABLE = "The connector is unavailable.";
    private static final String UNUSABLE_RESPONSE = "The connector returned a response that could not be used.";

    private static final Logger LOG = LoggerFactory.getLogger(NativeSigningExceptionHandlingAdvice.class);

    @ExceptionHandler(SigningEngineException.class)
    public ResponseEntity<?> handleSigningEngineException(SigningEngineException ex) {
        SigningEngineFailure failure = ex.failure();
        LOG.debug("Native signing failed: {} {} (item {})", failure, ex.operatorMessage(), ex.itemIdentifier());
        boolean callerFault = failure == SigningEngineFailure.INVALID_INPUT
                || failure == SigningEngineFailure.MALFORMED_INPUT;
        // The signer and formatting clients wrap an unreachable connector in a fault of their own.
        if (!callerFault && isConnectorOutage(ex)) {
            return serviceUnavailable(namingTheItem(ex, CONNECTOR_UNAVAILABLE));
        }
        return switch (failure) {
            case INVALID_INPUT,
                    MALFORMED_INPUT ->
                ProblemDtoResponses
                        .refusal(Objects.requireNonNullElse(ex.clientMessage(), ProblemDtoResponses.REFUSED),
                                ex.itemIdentifier(), ex.causes());
            case CONNECTOR_FAULT, SIGNER_FAULT ->
                ResponseEntity.status(HttpStatus.BAD_GATEWAY).body(ErrorMessageDto.getInstance(faultMessage(ex)));
            case TIME_UNAVAILABLE -> serviceUnavailable(faultMessage(ex));
            case MISCONFIGURED, BINDING_VIOLATION,
                    STEP_FAILED ->
                ResponseEntity
                        .status(HttpStatus.INTERNAL_SERVER_ERROR)
                        .body(ErrorMessageDto.getInstance(faultMessage(ex)));
        };
    }

    @ExceptionHandler(ConnectorCommunicationException.class)
    public ResponseEntity<Object> handleConnectorCommunicationException(ConnectorCommunicationException ex) {
        if (isConnectorOutage(ex)) {
            LOG.warn("Native signing connector unavailable: {}", ex.getMessage());
            return serviceUnavailable(CONNECTOR_UNAVAILABLE);
        }
        LOG.warn("Native signing connector response unusable: {}", ex.getMessage());
        return ResponseEntity.status(HttpStatus.BAD_GATEWAY).body(ErrorMessageDto.getInstance(UNUSABLE_RESPONSE));
    }

    /**
     * A connector is out only when a {@link ConnectorCommunicationException} in the chain was caused by the transport,
     * which a retry may get past; see {@link ConnectorTransportFailures}.
     */
    private static boolean isConnectorOutage(Throwable failure) {
        return ExceptionUtils
                .getThrowableList(failure)
                .stream()
                .filter(ConnectorCommunicationException.class::isInstance)
                .map(Throwable::getCause)
                .anyMatch(ConnectorTransportFailures::isTransportFailure);
    }

    private static String faultMessage(SigningEngineException ex) {
        return namingTheItem(ex, Objects.requireNonNullElse(ex.clientMessage(), INTERNAL_FALLBACK));
    }

    private static String namingTheItem(SigningEngineException ex, String message) {
        return ProblemDtoResponses.namingTheItem(ex.itemIdentifier(), message);
    }

    private static ResponseEntity<Object> serviceUnavailable(String message) {
        return ResponseEntity
                .status(HttpStatus.SERVICE_UNAVAILABLE)
                .header(HttpHeaders.RETRY_AFTER, String.valueOf(RETRY_AFTER_SECONDS))
                .body(ErrorMessageDto.getInstance(message));
    }
}
