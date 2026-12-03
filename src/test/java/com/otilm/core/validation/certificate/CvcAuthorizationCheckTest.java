package com.otilm.core.validation.certificate;

import com.otilm.api.model.core.certificate.CertificateValidationCheck;
import com.otilm.api.model.core.certificate.CertificateValidationCheckDto;
import com.otilm.api.model.core.certificate.CertificateValidationStatus;
import java.time.Instant;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class CvcAuthorizationCheckTest {

    private static final String INSPECTION_SYSTEM = "0.4.0.127.0.7.3.1.2.1";
    private static final String AUTHENTICATION_TERMINAL = "0.4.0.127.0.7.3.1.2.2";
    private static final Instant DV_END = Instant.parse("2027-01-29T00:00:00Z");

    @Test
    void isValid_whenTheTerminalRestrictsTheRightsAndTheValidityOfItsDv() {
        // given
        String dvRights = "07";
        String terminalRights = "03";
        Instant terminalEnd = Instant.parse("2026-12-01T00:00:00Z");

        // when
        CertificateValidationCheckDto check = CvcAuthorizationCheck
                .check(INSPECTION_SYSTEM, terminalRights, terminalEnd, INSPECTION_SYSTEM, dvRights, DV_END);

        // then
        assertThat(check.getValidationCheck()).isEqualTo(CertificateValidationCheck.CERTIFICATE_CHAIN);
        assertThat(check.getStatus()).isEqualTo(CertificateValidationStatus.VALID);
    }

    @Test
    void isValid_whenTheTerminalHasTheSameRightsAndTheSameEndAsItsDv() {
        // given
        String rights = "07";

        // when
        CertificateValidationCheckDto check = CvcAuthorizationCheck
                .check(INSPECTION_SYSTEM, rights, DV_END, INSPECTION_SYSTEM, rights, DV_END);

        // then
        assertThat(check.getStatus()).isEqualTo(CertificateValidationStatus.VALID);
    }

    @Test
    void isInvalid_whenTheTerminalHasARightItsDvDoesNot() {
        // given
        String dvRights = "03";
        String terminalRights = "07";

        // when
        CertificateValidationCheckDto check = CvcAuthorizationCheck
                .check(INSPECTION_SYSTEM, terminalRights, DV_END, INSPECTION_SYSTEM, dvRights, DV_END);

        // then
        assertThat(check.getStatus()).isEqualTo(CertificateValidationStatus.INVALID);
        assertThat(check.getMessage()).contains("access rights");
    }

    @Test
    void isInvalid_whenTheTerminalHasARightInAByteTheDvLacks() {
        // given
        String dvRights = "07";
        String terminalRights = "0700000001";

        // when
        CertificateValidationCheckDto check = CvcAuthorizationCheck
                .check(INSPECTION_SYSTEM, terminalRights, DV_END, INSPECTION_SYSTEM, dvRights, DV_END);

        // then
        assertThat(check.getStatus()).isEqualTo(CertificateValidationStatus.INVALID);
    }

    @Test
    void isInvalid_whenTheTerminalExpiresAfterItsDv() {
        // given
        Instant terminalEnd = DV_END.plusSeconds(86400);

        // when
        CertificateValidationCheckDto check = CvcAuthorizationCheck
                .check(INSPECTION_SYSTEM, "03", terminalEnd, INSPECTION_SYSTEM, "07", DV_END);

        // then
        assertThat(check.getStatus()).isEqualTo(CertificateValidationStatus.INVALID);
        assertThat(check.getMessage()).contains("expires after");
    }

    @Test
    void comparesNoRights_whenTheTerminalTypeOfTheDvIsAnother() {
        // given
        String terminalRights = "ff";
        String dvRights = "01";

        // when
        CertificateValidationCheckDto check = CvcAuthorizationCheck
                .check(AUTHENTICATION_TERMINAL, terminalRights, DV_END, INSPECTION_SYSTEM, dvRights, DV_END);

        // then
        assertThat(check.getStatus()).isEqualTo(CertificateValidationStatus.VALID);
        assertThat(check.getMessage()).contains("access rights were not compared");
    }
}
