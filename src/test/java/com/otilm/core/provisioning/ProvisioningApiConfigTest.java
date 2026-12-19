package com.otilm.core.provisioning;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.client.ClientHttpRequestInterceptor;
import org.springframework.mock.http.client.MockClientHttpRequest;
import org.springframework.mock.http.client.MockClientHttpResponse;

import static org.assertj.core.api.Assertions.assertThat;

class ProvisioningApiConfigTest {

    private static final String KEY_IN_A_LEGACY_UPLOAD = "LS0tLS1CRUdJTiBQUklWQVRFIEtFWS0tLS0t";

    private final ListAppender<ILoggingEvent> logged = new ListAppender<>();
    private final Logger httpLogger = (Logger) LoggerFactory.getLogger("com.otilm.core.provisioning.http");
    private Level previousLevel;

    @BeforeEach
    void captureDebugLogging() {
        previousLevel = httpLogger.getLevel();
        httpLogger.setLevel(Level.DEBUG);
        logged.start();
        httpLogger.addAppender(logged);
    }

    @AfterEach
    void restoreLogging() {
        httpLogger.detachAppender(logged);
        httpLogger.setLevel(previousLevel);
    }

    @Test
    void logsTheSizeNotTheContent_whenTheBodyCarriesTrustedCertificates() throws Exception {
        // given — provisioning returns what it stores for a legacy upload, which may hold a private key
        ClientHttpRequestInterceptor interceptor = new ProvisioningApiConfig(null).provisioningHttpLoggingInterceptor();
        MockClientHttpRequest request = new MockClientHttpRequest(HttpMethod.GET,
                URI.create("http://provisioning/api/v1/trusted-certificates"));
        byte[] responseBody = ("[{\"certificateContent\":\"" + KEY_IN_A_LEGACY_UPLOAD + "\"}]")
                .getBytes(StandardCharsets.UTF_8);

        // when
        interceptor
                .intercept(request, new byte[0],
                        (sent, body) -> new MockClientHttpResponse(responseBody, HttpStatus.OK));

        // then
        assertThat(logged.list)
                .extracting(ILoggingEvent::getFormattedMessage)
                .noneMatch(message -> message.contains(KEY_IN_A_LEGACY_UPLOAD))
                .anyMatch(message -> message.contains(responseBody.length + " bytes"));
    }
}
