package com.otilm.core.api;

import com.otilm.core.exception.CertificateNotUploadedException;
import java.lang.reflect.Method;
import java.security.cert.CertificateException;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.core.annotation.AnnotatedElementUtils;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.method.annotation.ExceptionHandlerMethodResolver;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Resolves the handler the way Spring does, from the {@code @ExceptionHandler} declarations of the advice, so a removed
 * or re-pointed declaration shows here and not as a 500 in production.
 */
class CertificateNotUploadedExceptionMappingTest {

    private final ExceptionHandlerMethodResolver resolver = new ExceptionHandlerMethodResolver(
            ExceptionHandlingAdvice.class);

    @Test
    void answersWithTheMessage_whenAnUploadStoredNoCertificate() throws Exception {
        // given
        var refusalMessage = "Certificate was not uploaded. See Certificate Uploaded Event History for more details.";
        var notUploaded = new CertificateNotUploadedException(refusalMessage);
        Method handler = resolver.resolveMethodByThrowable(notUploaded);

        // when
        Object body = handler.invoke(new ExceptionHandlingAdvice(), notUploaded);

        // then
        assertThat(body).isEqualTo(List.of(refusalMessage));
    }

    @Test
    void answersWithUnprocessableContent_whenAnUploadStoredNoCertificate() {
        // given
        var notUploaded = new CertificateNotUploadedException("Certificate was not uploaded");

        // when
        HttpStatus status = readStatus(resolver.resolveMethodByThrowable(notUploaded));

        // then
        assertThat(status).isEqualTo(HttpStatus.UNPROCESSABLE_CONTENT);
    }

    @Test
    void answersWithServerError_whenAnyOtherCertificateExceptionIsRaised() {
        // given
        var other = new CertificateException("Unable to read the certificate");

        // when
        HttpStatus status = readStatus(resolver.resolveMethodByThrowable(other));

        // then
        assertThat(status).isEqualTo(HttpStatus.INTERNAL_SERVER_ERROR);
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static HttpStatus readStatus(Method handler) {
        return AnnotatedElementUtils.findMergedAnnotation(handler, ResponseStatus.class).value();
    }
}
