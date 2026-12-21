package com.otilm.core.api;

import com.otilm.api.exception.AcmeProblemDocumentException;
import com.otilm.api.model.core.acme.Problem;
import com.otilm.api.model.core.acme.ProblemDocument;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.OptimisticLockingFailureException;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

@RestControllerAdvice(basePackages = "com.otilm.core.api.acme")
public class AcmeExceptionHandlingAdvice {

    private static final Logger LOG = LoggerFactory.getLogger(AcmeExceptionHandlingAdvice.class);

    /**
     * Handler for {@link AcmeProblemDocumentException}.
     *
     * @return ResponseEntity with ProblemDocument and appropriate HTTP status code
     */
    @ExceptionHandler(AcmeProblemDocumentException.class)
    public ResponseEntity<ProblemDocument> handleAcmeProblemDocumentException(AcmeProblemDocumentException ex) {
        LOG.warn("ACME Error: {}", ex.getProblemDocument());
        ResponseEntity.BodyBuilder response = ResponseEntity
                .status(ex.getHttpStatusCode())
                .contentType(MediaType.valueOf("application/problem+json"));
        if (ex.getAdditionalHeaders() != null) {
            for (String entry : ex.getAdditionalHeaders().keySet()) {
                response.header(entry, ex.getAdditionalHeaders().get(entry));
            }
        }
        return response.body(ex.getProblemDocument());
    }

    /**
     * The account or order was changed by another request after this one read it, and this request's change was not
     * saved. RFC 8555 has no problem type for it; the client may send the request again.
     */
    @ExceptionHandler(OptimisticLockingFailureException.class)
    public ResponseEntity<ProblemDocument> handleOptimisticLockingFailureException(
            OptimisticLockingFailureException ex) {
        LOG.info("ACME request lost a race with a concurrent change: {}", ex.getMessage());
        return handleAcmeProblemDocumentException(new AcmeProblemDocumentException(HttpStatus.CONFLICT,
                Problem.SERVER_INTERNAL, "The resource was changed by another request at the same time; retry"));
    }

    @ExceptionHandler(Exception.class)
    public ResponseEntity<ProblemDocument> handleOtherException(Exception ex) {
        LOG.error(ex.getMessage(), ex);
        AcmeProblemDocumentException acmeException = new AcmeProblemDocumentException(HttpStatus.BAD_REQUEST,
                Problem.SERVER_INTERNAL);
        return handleAcmeProblemDocumentException(acmeException);
    }
}
