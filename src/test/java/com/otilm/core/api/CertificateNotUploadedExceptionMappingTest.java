package com.otilm.core.api;

import com.otilm.core.exception.CertificateNotUploadedException;
import java.security.cert.CertificateException;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.ResponseStatus;

import static org.assertj.core.api.Assertions.assertThat;

class CertificateNotUploadedExceptionMappingTest {

    private final ExceptionHandlingAdvice advice = new ExceptionHandlingAdvice();

    @Test
    void answersWithTheMessage_whenAnUploadStoredNoCertificate() {
        // given
        var message = "Certificate was not uploaded. See Certificate Uploaded Event History for more details.";
        var notUploaded = new CertificateNotUploadedException(message);

        // when
        List<String> body = advice.handleCertificateNotUploadedException(notUploaded);

        // then
        assertThat(body).containsExactly(message);
    }

    @Test
    void answersWithUnprocessableContent_whenAnUploadStoredNoCertificate() throws Exception {
        // given
        var handlerMethod = ExceptionHandlingAdvice.class
                .getMethod("handleCertificateNotUploadedException", CertificateNotUploadedException.class);

        // when
        HttpStatus status = handlerMethod.getAnnotation(ResponseStatus.class).value();

        // then
        assertThat(status).isEqualTo(HttpStatus.UNPROCESSABLE_CONTENT);
    }

    @Test
    void keepsAnsweringWithServerError_whenAnyOtherCertificateExceptionIsRaised() throws Exception {
        // given
        var handlerMethod = ExceptionHandlingAdvice.class
                .getMethod("handleCertificateException", CertificateException.class);

        // when
        HttpStatus status = handlerMethod.getAnnotation(ResponseStatus.class).value();

        // then
        assertThat(status).isEqualTo(HttpStatus.INTERNAL_SERVER_ERROR);
    }
}
