package com.otilm.core.service.v2.impl;

import com.otilm.api.model.core.certificate.CvcCertificateDetail;
import com.otilm.api.model.core.certificate.X509CertificateDetail;
import java.util.HashMap;
import java.util.Map;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class ClientOperationServiceImplNewCertificateHistoryTest {

    @Test
    void recordsTheSerialNumber_whenTheIssuedCertificateHasOne() {
        // given
        String serialNumber = "0a1b2c";
        X509CertificateDetail issued = new X509CertificateDetail();
        issued.setSerialNumber(serialNumber);
        issued.setDisplayName("CN=example");
        Map<String, Object> information = new HashMap<>();

        // when
        ClientOperationServiceImpl.recordNewCertificate(information, issued);

        // then
        assertThat(information).containsOnly(Map.entry("New Certificate Serial Number", serialNumber));
    }

    @Test
    void recordsTheName_whenTheIssuedCertificateHasNoSerialNumber() {
        // given
        String holderReference = "SEILMTERM00001";
        CvcCertificateDetail issued = new CvcCertificateDetail();
        issued.setDisplayName(holderReference);
        Map<String, Object> information = new HashMap<>();

        // when
        ClientOperationServiceImpl.recordNewCertificate(information, issued);

        // then
        assertThat(information).containsOnly(Map.entry("New Certificate Name", holderReference));
    }
}
