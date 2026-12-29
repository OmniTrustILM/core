package com.otilm.core.dao.entity;

import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullSource;
import org.junit.jupiter.params.provider.ValueSource;

import static com.otilm.core.util.builders.CertificateBuilder.aCertificate;
import static org.assertj.core.api.Assertions.assertThat;

class CertificateTest {

    private static final Duration PART_OF_A_DAY = Duration.ofHours(1);

    @Test
    void returnsWholeDaysLeft_whenTheCertificateIsStillValid() {
        // given
        long daysLeft = 5;
        Certificate certificate = aCertificate()
                .withNotAfter(Date.from(Instant.now().plus(Duration.ofDays(daysLeft)).plus(PART_OF_A_DAY)))
                .build();

        // when
        Long expiryInDays = certificate.getExpiryInDays();

        // then
        assertThat(expiryInDays).isEqualTo(daysLeft);
    }

    @Test
    void returnsNegativeDays_whenTheCertificateHasExpired() {
        // given
        long daysSinceExpiry = 5;
        Certificate certificate = aCertificate()
                .withNotAfter(Date.from(Instant.now().minus(Duration.ofDays(daysSinceExpiry)).minus(PART_OF_A_DAY)))
                .build();

        // when
        Long expiryInDays = certificate.getExpiryInDays();

        // then
        assertThat(expiryInDays).isEqualTo(-daysSinceExpiry);
    }

    @Test
    void namesTheCertificateByItsCommonName_whenItHasOne() {
        // given
        var commonName = "example.com";
        Certificate certificate = aCertificate().build();
        certificate.setCommonName(commonName);
        certificate.setSerialNumber("AB12CD");

        // when
        String name = certificate.nameLabel();

        // then
        assertThat(name).isEqualTo(commonName);
    }

    @ParameterizedTest
    @NullSource
    @ValueSource(strings = {"", "  "})
    void namesTheCertificateByItsSerialNumber_whenItsCommonNameIsBlank(String blankCommonName) {
        // given
        var serialNumber = "AB12CD";
        Certificate certificate = aCertificate().build();
        certificate.setCommonName(blankCommonName);
        certificate.setSerialNumber(serialNumber);

        // when
        String name = certificate.nameLabel();

        // then
        assertThat(name).isEqualTo(serialNumber);
    }
}
