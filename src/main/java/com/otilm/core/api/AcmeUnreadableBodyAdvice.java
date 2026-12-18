package com.otilm.core.api;

import com.otilm.api.model.core.acme.Problem;
import com.otilm.api.model.core.acme.ProblemDocument;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

/**
 * Answers an ACME request whose body is missing or cannot be read as malformed (RFC 8555, section 6.7). It takes
 * precedence over the global advice, which handles the same exception with a non-ACME error body; the other ACME errors
 * keep the order of {@link AcmeExceptionHandlingAdvice}.
 */
@RestControllerAdvice(basePackages = "com.otilm.core.api.acme")
@Order(Ordered.HIGHEST_PRECEDENCE)
public class AcmeUnreadableBodyAdvice {

    private static final Logger LOG = LoggerFactory.getLogger(AcmeUnreadableBodyAdvice.class);

    @ExceptionHandler(HttpMessageNotReadableException.class)
    public ResponseEntity<ProblemDocument> handleUnreadableBody(HttpMessageNotReadableException ex) {
        LOG.debug("Unreadable ACME request body: {}", ex.getMessage());
        return ResponseEntity
                .status(HttpStatus.BAD_REQUEST)
                .contentType(MediaType.valueOf("application/problem+json"))
                .body(new ProblemDocument(Problem.MALFORMED));
    }
}
