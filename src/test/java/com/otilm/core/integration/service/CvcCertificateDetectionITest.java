package com.otilm.core.integration.service;

import com.otilm.core.certificate.type.CertificateTypeHandlerRegistry;
import com.otilm.core.certificate.type.CertificateTypeHandlerRegistry.DetectedCertificate;
import com.otilm.core.certificate.type.CertificateTypeHandlerRegistry.DetectedRequest;
import com.otilm.core.util.BaseSpringBootTest;
import com.otilm.core.util.CvcFixtures;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

import static org.assertj.core.api.Assertions.assertThat;

class CvcCertificateDetectionITest extends BaseSpringBootTest {

    @Autowired
    private CertificateTypeHandlerRegistry registry;

    @Test
    void detectsTheCvcHandler_whenTheContentIsACvc() {
        // given
        byte[] content = CvcFixtures.read("terminal-00001.cvc-der");

        // when
        Optional<DetectedCertificate> detected = registry.detectCertificate(content);

        // then
        assertThat(detected).isPresent();
        assertThat(detected.get().handler().typeCode()).isEqualTo("CVC");
        assertThat(detected.get().certificate().properties().holder()).isEqualTo("SEILMTERM00001");
    }

    @Test
    void detectsTheCvcHandler_whenTheContentIsAPlainCvcRequest() {
        // given
        byte[] plain = CvcFixtures.read("request-00001.cvreq");

        // when
        Optional<DetectedRequest> detected = registry.detectRequest(plain);

        // then
        assertThat(detected).isPresent();
        assertThat(detected.get().handler().typeCode()).isEqualTo("CVC");
    }

    @Test
    void detectsTheCvcHandler_whenTheContentIsAnAuthenticatedCvcRequest() {
        // given
        byte[] authenticated = CvcFixtures.read("request-authenticated-00004.cvreq");

        // when
        Optional<DetectedRequest> detected = registry.detectRequest(authenticated);

        // then
        assertThat(detected).isPresent();
        assertThat(detected.get().handler().typeCode()).isEqualTo("CVC");
    }

    @Test
    void detectsNoCertificate_whenTheContentIsARequest() {
        // given
        byte[] content = CvcFixtures.read("request-00001.cvreq");

        // when
        Optional<DetectedCertificate> detected = registry.detectCertificate(content);

        // then
        assertThat(detected).isEmpty();
    }
}
