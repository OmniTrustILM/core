package com.otilm.core.dao.entity;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullSource;
import org.junit.jupiter.params.provider.ValueSource;

import static com.otilm.core.util.builders.CertificateRequestEntityBuilder.aCertificateRequest;
import static org.assertj.core.api.Assertions.assertThat;

class CertificateRequestEntityTest {

    @Test
    void namesTheRequestByItsCommonName_whenItHasOne() {
        // given
        var commonName = "example.com";
        CertificateRequestEntity request = aCertificateRequest().build();
        request.setCommonName(commonName);
        request.setFingerprint("3f5a");

        // when
        String name = request.nameLabel();

        // then
        assertThat(name).isEqualTo(commonName);
    }

    @ParameterizedTest
    @NullSource
    @ValueSource(strings = {"", "  "})
    void namesTheRequestByItsFingerprint_whenItsCommonNameIsBlank(String blankCommonName) {
        // given
        var fingerprint = "3f5a";
        CertificateRequestEntity request = aCertificateRequest().build();
        request.setCommonName(blankCommonName);
        request.setFingerprint(fingerprint);

        // when
        String name = request.nameLabel();

        // then
        assertThat(name).isEqualTo(fingerprint);
    }
}
