package com.otilm.core.validation.certificate;

import com.otilm.api.model.core.certificate.CertificateValidationCheck;
import com.otilm.api.model.core.certificate.CertificateValidationCheckDto;
import com.otilm.api.model.core.certificate.CertificateValidationStatus;
import java.time.Instant;
import java.util.HexFormat;

/**
 * The check that a terminal certificate stays within its Document Verifier: its access rights are among those of the DV
 * and it does not expire later (TR-03110 Part 3, 2.2: a DV may restrict the rights and the validity period of a
 * terminal certificate, not widen them).
 */
final class CvcAuthorizationCheck {

    private CvcAuthorizationCheck() {
    }

    /**
     * @param subjectRights the access rights of the terminal as hexadecimal bytes, without the role bits
     * @param subjectEnd the moment the validity of the terminal ends
     */
    static CertificateValidationCheckDto check(String subjectTerminalType, String subjectRights, Instant subjectEnd,
            String issuerTerminalType, String issuerRights, Instant issuerEnd) {
        if (subjectEnd.isAfter(issuerEnd)) {
            return result(CertificateValidationStatus.INVALID,
                    "The certificate expires after the certificate of its Document Verifier.");
        }
        // the bits of the rights mean something else for another terminal type, so they are compared for the same one
        if (!subjectTerminalType.equals(issuerTerminalType)) {
            return result(CertificateValidationStatus.VALID,
                    "The certificate stays within the validity of its Document Verifier. The access rights were not "
                            + "compared, because the Document Verifier is of another terminal type.");
        }
        if (!isWithin(subjectRights, issuerRights)) {
            return result(CertificateValidationStatus.INVALID,
                    "The certificate has access rights that its Document Verifier does not have.");
        }
        return result(CertificateValidationStatus.VALID,
                "The certificate stays within the access rights and the validity of its Document Verifier.");
    }

    private static boolean isWithin(String rights, String allowed) {
        byte[] wanted = HexFormat.of().parseHex(rights);
        byte[] granted = HexFormat.of().parseHex(allowed);
        for (int i = 0; i < wanted.length; i++) {
            byte grantedByte = i < granted.length ? granted[i] : 0;
            if ((wanted[i] & ~grantedByte) != 0) {
                return false;
            }
        }
        return true;
    }

    private static CertificateValidationCheckDto result(CertificateValidationStatus status, String message) {
        return new CertificateValidationCheckDto(CertificateValidationCheck.CERTIFICATE_CHAIN, status, message);
    }
}
