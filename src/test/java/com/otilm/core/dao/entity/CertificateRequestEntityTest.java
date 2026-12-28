package com.otilm.core.dao.entity;

import org.junit.jupiter.api.Test;

import static com.otilm.core.util.builders.CertificateRequestEntityBuilder.aCertificateRequest;
import static org.assertj.core.api.Assertions.assertThat;

class CertificateRequestEntityTest {

    @Test
    void namesTheRequestByItsCommonName_whenItHasOne() {
        // given
        CertificateRequestEntity request = aCertificateRequest().build();
        request.setCommonName("example.com");
        request.setFingerprint("3f5a");

        // when
        String name = request.nameLabel();

        // then
        assertThat(name).isEqualTo("example.com");
    }

    @Test
    void namesTheRequestByItsFingerprint_whenItHasNoCommonName() {
        // given
        var fingerprint = "3f5a";
        CertificateRequestEntity request = aCertificateRequest().build();
        request.setCommonName(null);
        request.setFingerprint(fingerprint);

        // when
        String name = request.nameLabel();

        // then
        assertThat(name).isEqualTo(fingerprint);
    }
}
