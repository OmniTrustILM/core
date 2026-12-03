package com.otilm.core.validation.certificate;

import com.otilm.api.model.core.certificate.CertificateValidationCheck;
import com.otilm.api.model.core.certificate.CertificateValidationCheckDto;
import com.otilm.api.model.core.certificate.CertificateValidationStatus;
import com.otilm.core.certificate.type.cvc.CvcCertificate;
import com.otilm.core.certificate.type.cvc.CvcCrypto;
import com.otilm.core.certificate.type.cvc.CvcFormatException;
import java.util.Arrays;
import java.util.Locale;
import java.util.Objects;

/**
 * What a chip checks of a CVC against its issuer (TR-03110 Part 3, 2.3 and 2.5): the signature is made with the key of
 * the issuer, whose holder reference is the authority reference of the certificate, every certificate of a chain uses
 * the domain parameters of its CVCA, and the chain starts at a self-signed CVCA.
 */
final class CvcChainCheck {

    private static final String ROLE_CVCA = "cvca";

    private CvcChainCheck() {
    }

    /** The signature of the certificate against its issuer, or against itself when there is no issuer to ask. */
    static CertificateValidationCheckDto signature(CvcCertificate subject, CvcCertificate issuer) {
        if (issuer == null) {
            return isSelfSigned(subject)
                    ? signatureResult(CertificateValidationStatus.VALID, "The certificate is signed with its own key.")
                    : signatureResult(CertificateValidationStatus.NOT_CHECKED,
                            "The issuer certificate is not available, so the signature was not verified.");
        }
        boolean namesIssuer = Objects.equals(issuer.body().holderReference(), subject.body().authorityReference());
        if (!namesIssuer) {
            return signatureResult(CertificateValidationStatus.INVALID,
                    "The authority reference of the certificate is not the holder reference of the issuer certificate.");
        }
        return CvcCrypto.verify(subject, issuer.body().publicKey())
                ? signatureResult(CertificateValidationStatus.VALID, "The signature is verified with the issuer key.")
                : signatureResult(CertificateValidationStatus.INVALID,
                        "The signature does not verify with the key of the issuer certificate.");
    }

    /**
     * The place of the certificate in its chain.
     *
     * @param issuer the certificate that issued it, null when the chain holds none
     * @param issuerStatus the validation status of the issuer
     * @param chainComplete whether the chain given reaches a self-signed CVCA, so that a certificate whose issuer is in
     * the chain still reports a gap above it
     */
    static CertificateValidationCheckDto chain(CvcCertificate subject, CvcCertificate issuer,
            CertificateValidationStatus issuerStatus, boolean chainComplete) {
        CertificateValidationCheckDto result = chainOf(subject, issuer, issuerStatus);
        if (issuer == null || chainComplete || result.getStatus() != CertificateValidationStatus.VALID) {
            return result;
        }
        return chainResult(CertificateValidationStatus.NOT_CHECKED,
                "The chain is incomplete: a certificate above the issuer is not in the inventory. "
                        + result.getMessage());
    }

    private static CertificateValidationCheckDto chainOf(CvcCertificate subject, CvcCertificate issuer,
            CertificateValidationStatus issuerStatus) {
        if (issuer == null) {
            if (!isSelfSigned(subject)) {
                return chainResult(CertificateValidationStatus.NOT_CHECKED,
                        "The chain is incomplete: the issuer certificate is not in the inventory.");
            }
            return ROLE_CVCA.equals(subject.body().authorization().role())
                    ? chainResult(CertificateValidationStatus.VALID,
                            "The chain is complete: the certificate is a self-signed CVCA.")
                    : chainResult(CertificateValidationStatus.INVALID,
                            "The certificate is self-signed but is not a CVCA, so it cannot be the root of a chain.");
        }
        if (!mayIssue(issuer.body().authorization().role(), subject.body().authorization().role())) {
            return chainResult(CertificateValidationStatus.INVALID,
                    "A certificate of the role " + issuer.body().authorization().role() + " does not issue one of "
                            + "the role " + subject.body().authorization().role() + ".");
        }
        if (usesAnotherCurve(subject, issuer)) {
            return chainResult(CertificateValidationStatus.INVALID,
                    "The public key does not use the domain parameters of its issuer: every certificate of a chain "
                            + "uses those of its CVCA.");
        }
        if (issuerStatus == CertificateValidationStatus.INVALID
                || isDocumentVerifierThatCannotIssue(issuer, issuerStatus)) {
            return chainResult(CertificateValidationStatus.INVALID,
                    "The issuer certificate is " + issuerStatus.getLabel().toLowerCase(Locale.ROOT) + ".");
        }
        if (keptTheReferenceOfAnotherKey(subject, issuer)) {
            return chainResult(CertificateValidationStatus.VALID,
                    "The certificate is issued by the next one of the chain. It does not conform to the format: it has "
                            + "the holder reference of the CVCA that issued it, though its key is another, and the "
                            + "holder reference identifies the key, so a key change takes a new one (TR-03110 Part 3, "
                            + "A.7.1).");
        }
        return chainResult(CertificateValidationStatus.VALID,
                "The certificate is issued by the next one of the chain.");
    }

    /**
     * Whether the chain is refused for the dates of the Document Verifier and nothing else, which leaves a certificate
     * that has expired itself expired.
     */
    static boolean isRefusedForTheDatesOfTheIssuerOnly(CvcCertificate subject, CvcCertificate issuer,
            CertificateValidationStatus issuerStatus) {
        return issuer != null && mayIssue(issuer.body().authorization().role(), subject.body().authorization().role())
                && !usesAnotherCurve(subject, issuer) && isDocumentVerifierThatCannotIssue(issuer, issuerStatus);
    }

    /** A CVCA issues CVCAs and Document Verifiers, a Document Verifier issues terminals, a terminal issues nothing. */
    private static boolean mayIssue(String issuerRole, String subjectRole) {
        return switch (issuerRole) {
            case ROLE_CVCA -> ROLE_CVCA.equals(subjectRole) || isDocumentVerifierRole(subjectRole);
            case "dv-domestic", "dv-foreign" -> "terminal".equals(subjectRole);
            default -> false;
        };
    }

    private static boolean isDocumentVerifierRole(String role) {
        return "dv-domestic".equals(role) || "dv-foreign".equals(role);
    }

    /** A rollover that kept the holder reference: the issuer and the certificate share it but not their keys. */
    private static boolean keptTheReferenceOfAnotherKey(CvcCertificate subject, CvcCertificate issuer) {
        return subject.body().holderReference().equals(issuer.body().holderReference())
                && !Arrays.equals(subject.body().publicKey().point(), issuer.body().publicKey().point());
    }

    /** A certificate that is signed with its own key, whatever its role. */
    static boolean isSelfSigned(CvcCertificate certificate) {
        return Objects.equals(certificate.body().holderReference(), certificate.body().authorityReference())
                && CvcCrypto.verify(certificate, certificate.body().publicKey());
    }

    /** A CVCA link certificate may switch the parameters, so only the others are held to those of their issuer. */
    private static boolean usesAnotherCurve(CvcCertificate subject, CvcCertificate issuer) {
        if (ROLE_CVCA.equals(subject.body().authorization().role())) {
            return false;
        }
        try {
            return !CvcCrypto.curveOf(subject.body().publicKey()).equals(CvcCrypto.curveOf(issuer.body().publicKey()));
        } catch (CvcFormatException e) {
            return true;
        }
    }

    /** A chip accepts an expired CVCA but not a DV that is expired or not effective yet. */
    private static boolean isDocumentVerifierThatCannotIssue(CvcCertificate issuer,
            CertificateValidationStatus issuerStatus) {
        boolean isDocumentVerifier = isDocumentVerifierRole(issuer.body().authorization().role());
        return isDocumentVerifier && (issuerStatus == CertificateValidationStatus.EXPIRED
                || issuerStatus == CertificateValidationStatus.INACTIVE);
    }

    private static CertificateValidationCheckDto signatureResult(CertificateValidationStatus status, String message) {
        return new CertificateValidationCheckDto(CertificateValidationCheck.SIGNATURE_VERIFICATION, status, message);
    }

    private static CertificateValidationCheckDto chainResult(CertificateValidationStatus status, String message) {
        return new CertificateValidationCheckDto(CertificateValidationCheck.CERTIFICATE_CHAIN, status, message);
    }
}
