package com.otilm.core.api.web;

import com.otilm.api.exception.ConnectorProblemException;
import com.otilm.api.exception.ValidationError;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.common.error.ProblemCauseDto;
import com.otilm.api.model.common.error.ProblemDto;
import com.otilm.core.api.ExceptionHandlingAdvice;
import com.otilm.core.exception.DanglingReferenceException;
import com.otilm.core.exception.ValidationErrorWithProblemCause;
import com.otilm.core.signing.engine.error.ConnectorRefusalClassifier;
import com.otilm.core.util.BeautificationUtil;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import org.apache.commons.lang3.StringUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.validation.BindingResult;
import org.springframework.validation.FieldError;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.method.HandlerMethod;

/**
 * Answers the 422 of an {@link AnswersProblemDto} method with a problem document, and hands every other method's
 * failure to {@link ExceptionHandlingAdvice}. It runs after {@link NativeSigningExceptionHandlingAdvice}, which answers
 * the signing engine's own failures.
 */
@RestControllerAdvice(assignableTypes = {NativeSigningControllerImpl.class, SigningProfileControllerImpl.class})
@Order(Ordered.HIGHEST_PRECEDENCE + 1)
public class ProblemDtoExceptionHandlingAdvice {

    private static final String FIELD_RULE_BROKEN = "The request breaks a field validation rule.";
    private static final String CONNECTOR_REFUSED = "The connector refused the request.";
    private static final String IDENTIFIER = "identifier";
    private static final String SET_ELEMENT = "[]";
    private static final String SIGNING_PROFILE = "The Signing Profile";
    private static final String SIGNING_REQUEST = "The signing request";

    /** A field path inside one item of a signing request, such as {@code items[1].data}. */
    private static final Pattern ITEM_FIELD = Pattern.compile("(items\\[\\d+])\\.(.+)");

    private static final Logger LOG = LoggerFactory.getLogger(ProblemDtoExceptionHandlingAdvice.class);

    private final ExceptionHandlingAdvice globalAdvice;

    public ProblemDtoExceptionHandlingAdvice(ExceptionHandlingAdvice globalAdvice) {
        this.globalAdvice = globalAdvice;
    }

    @ExceptionHandler(MethodArgumentNotValidException.class)
    public ResponseEntity<?> handleMethodArgumentNotValidException(MethodArgumentNotValidException ex,
            HandlerMethod handler) {
        return answersProblemDto(handler)
                ? fieldRuleRefusal(ex)
                : ResponseEntity.unprocessableContent().body(globalAdvice.handleMethodArgumentNotValidException(ex));
    }

    @ExceptionHandler(ValidationException.class)
    public ResponseEntity<?> handleValidationException(ValidationException ex, HandlerMethod handler) {
        return answersProblemDto(handler)
                ? validationRefusal(ex, refusedSubjectOf(handler))
                : ResponseEntity.unprocessableContent().body(globalAdvice.handleValidationException(ex));
    }

    @ExceptionHandler(DanglingReferenceException.class)
    public ResponseEntity<?> handleDanglingReferenceException(DanglingReferenceException ex, HandlerMethod handler) {
        return answersProblemDto(handler)
                ? danglingReferenceRefusal(ex)
                : ResponseEntity.unprocessableContent().body(globalAdvice.handleDanglingReferenceException(ex));
    }

    @ExceptionHandler(ConnectorProblemException.class)
    public ResponseEntity<?> handleConnectorProblemException(ConnectorProblemException ex, HandlerMethod handler) {
        boolean refusal = ex.getProblemDetail().getStatus() == HttpStatus.UNPROCESSABLE_CONTENT.value();
        return answersProblemDto(handler) && refusal
                ? connectorRefusal(ex)
                : globalAdvice.handleConnectorProblemException(ex);
    }

    private static boolean answersProblemDto(HandlerMethod handler) {
        return handler.hasMethodAnnotation(AnswersProblemDto.class);
    }

    /** A profile save refuses the Signing Profile, while native signing refuses the caller's request. */
    private static String refusedSubjectOf(HandlerMethod handler) {
        return SigningProfileControllerImpl.class.isAssignableFrom(handler.getBeanType())
                ? SIGNING_PROFILE
                : SIGNING_REQUEST;
    }

    /**
     * Each field that breaks a rule becomes one cause named by its path, such as {@code items[0].identifier}. A field
     * breaking several rules lists them sorted, because the validator reports them in no fixed order.
     */
    private static ResponseEntity<ProblemDto> fieldRuleRefusal(MethodArgumentNotValidException ex) {
        BindingResult bindingResult = ex.getBindingResult();
        Map<String, Set<String>> brokenRulesByField = bindingResult
                .getFieldErrors()
                .stream()
                .collect(Collectors
                        .groupingBy(ProblemDtoExceptionHandlingAdvice::fieldNameOf, LinkedHashMap::new,
                                Collectors
                                        .mapping(FieldError::getDefaultMessage, Collectors
                                                .filtering(Objects::nonNull, Collectors.toCollection(TreeSet::new)))));
        List<ProblemCauseDto> causes = brokenRulesByField
                .entrySet()
                .stream()
                .map(field -> new ProblemCauseDto(field.getKey(), String.join("; ", field.getValue())))
                .toList();
        LOG.info("HTTP 422: {}", causes);
        return ProblemDtoResponses.refusal(FIELD_RULE_BROKEN, failedItemIdentifier(bindingResult), causes);
    }

    /** An element of a set has no index, so its error names the set itself, as the caller's form does. */
    private static String fieldNameOf(FieldError error) {
        return StringUtils.removeEnd(error.getField(), SET_ELEMENT);
    }

    /**
     * The identifier of the item when every broken rule lies in that one item, else null. An identifier that breaks a
     * rule itself, such as a duplicate, cannot name its item.
     */
    private static String failedItemIdentifier(BindingResult bindingResult) {
        if (bindingResult.hasGlobalErrors()) {
            return null;
        }
        List<String> failedItems = bindingResult
                .getFieldErrors()
                .stream()
                .map(error -> ITEM_FIELD.matcher(error.getField()))
                .map(itemField -> itemField.matches() && !IDENTIFIER.equals(itemField.group(2))
                        ? itemField.group(1)
                        : null)
                .distinct()
                .toList();
        if (failedItems.size() != 1 || failedItems.getFirst() == null) {
            return null;
        }
        Object identifier = bindingResult.getFieldValue(failedItems.getFirst() + "." + IDENTIFIER);
        return identifier instanceof String text && !text.isBlank() ? text : null;
    }

    private static ResponseEntity<ProblemDto> validationRefusal(ValidationException ex, String subject) {
        LOG.info("HTTP 422: {}", ex.getMessage());
        List<ProblemCauseDto> causes = ex.getErrors().stream().map(ProblemDtoExceptionHandlingAdvice::causeOf).toList();
        return ProblemDtoResponses
                .refusal("%s has %s.".formatted(subject, BeautificationUtil.counted(causes.size(), "problem")), causes);
    }

    private static ProblemCauseDto causeOf(ValidationError error) {
        return error instanceof ValidationErrorWithProblemCause caused
                ? caused.cause()
                : new ProblemCauseDto(null,
                        StringUtils.defaultIfBlank(error.getErrorDescription(), ProblemDtoResponses.REFUSED));
    }

    private static ResponseEntity<ProblemDto> danglingReferenceRefusal(DanglingReferenceException ex) {
        LOG.info("HTTP 422: {}", ex.getMessage());
        return ProblemDtoResponses.refusal(ex.getMessage());
    }

    /** Core writes the detail and forwards the connector's causes. The connector's own detail goes to the log. */
    private static ResponseEntity<ProblemDto> connectorRefusal(ConnectorProblemException ex) {
        LOG.warn("HTTP 422: {} {}", ex.getFullMessage(false), ex.getProblemDetail());
        List<ProblemCauseDto> causes = ConnectorRefusalClassifier.forwardedCauses(ex.getProblemDetail());
        return ProblemDtoResponses.refusal(ConnectorRefusalClassifier.summaryOf(causes, CONNECTOR_REFUSED), causes);
    }
}
