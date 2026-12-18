package com.otilm.core.api;

import com.otilm.api.exception.AcmeProblemDocumentException;
import com.otilm.api.model.core.acme.Problem;
import com.otilm.api.model.core.acme.ProblemDocument;
import com.otilm.core.service.acme.AcmeConstants;
import com.otilm.core.service.acme.message.AcmeJwsRequest;
import com.otilm.core.service.writer.AcmeNonceWriter;
import java.lang.reflect.Type;
import java.util.Map;
import java.util.regex.Pattern;
import lombok.SneakyThrows;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.MethodParameter;
import org.springframework.http.HttpInputMessage;
import org.springframework.http.HttpStatus;
import org.springframework.http.converter.HttpMessageConverter;
import org.springframework.web.bind.annotation.ControllerAdvice;
import org.springframework.web.servlet.mvc.method.annotation.RequestBodyAdviceAdapter;

/**
 * Uses up the nonce of every signed ACME request (RFC 8555, section 6.5) before the endpoint is called, each step in a
 * transaction of its own. The endpoint's transaction cannot roll the nonce back, and a refusal holds no other
 * connection while it issues the fresh nonce it carries. A body that cannot be read as a JWS is left to the endpoint,
 * which answers it as malformed. A nonce that is not a base64url string is refused as malformed before it reaches the
 * database.
 *
 * <p>
 * The refusal is thrown as the checked exception the ACME error advice renders, which the advice interface does not
 * declare.
 */
@ControllerAdvice(basePackages = "com.otilm.core.api.acme")
public class AcmeNonceRequestBodyAdvice extends RequestBodyAdviceAdapter {

    private static final Logger logger = LoggerFactory.getLogger(AcmeNonceRequestBodyAdvice.class);

    /** Unpadded base64url (RFC 7515, section 2), which RFC 8555 section 6.5.1 requires of a nonce. */
    private static final Pattern BASE64URL = Pattern.compile("[A-Za-z0-9_-]+");

    private final AcmeNonceWriter acmeNonceWriter;

    public AcmeNonceRequestBodyAdvice(AcmeNonceWriter acmeNonceWriter) {
        this.acmeNonceWriter = acmeNonceWriter;
    }

    @Override
    public boolean supports(MethodParameter methodParameter, Type targetType,
            Class<? extends HttpMessageConverter<?>> converterType) {
        return String.class.equals(targetType);
    }

    @Override
    @SneakyThrows(AcmeProblemDocumentException.class)
    public Object afterBodyRead(Object body, HttpInputMessage inputMessage, MethodParameter parameter, Type targetType,
            Class<? extends HttpMessageConverter<?>> converterType) {
        AcmeJwsRequest jwsRequest;
        try {
            jwsRequest = new AcmeJwsRequest((String) body);
        } catch (AcmeProblemDocumentException notAJws) {
            return body;
        }
        Object nonce = jwsRequest.getJwsHeader().getCustomParam("nonce");
        if (nonce == null) {
            logger.debug("ACME request has no nonce");
            throw badNonce();
        }
        if (!(nonce instanceof String nonceText) || !BASE64URL.matcher(nonceText).matches()) {
            logger.debug("ACME request nonce is not a base64url string");
            throw new AcmeProblemDocumentException(HttpStatus.BAD_REQUEST, Problem.MALFORMED,
                    "The nonce must be a base64url string");
        }
        if (!acmeNonceWriter.consume(nonceText)) {
            logger.debug("ACME request nonce is unknown, already used or expired");
            throw badNonce();
        }
        return body;
    }

    private AcmeProblemDocumentException badNonce() {
        return new AcmeProblemDocumentException(HttpStatus.BAD_REQUEST, new ProblemDocument(Problem.BAD_NONCE),
                Map.of(AcmeConstants.NONCE_HEADER_NAME, acmeNonceWriter.issue()));
    }
}
