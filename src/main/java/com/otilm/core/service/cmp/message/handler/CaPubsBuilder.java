package com.otilm.core.service.cmp.message.handler;

import com.otilm.api.exception.NotFoundException;
import com.otilm.api.interfaces.core.cmp.error.CmpCrmfValidationException;
import com.otilm.api.interfaces.core.cmp.error.CmpProcessingException;
import com.otilm.api.model.core.certificate.CertificateDetail;
import com.otilm.api.model.core.certificate.CertificateState;
import com.otilm.api.model.core.certificate.CertificateValidationStatus;
import com.otilm.api.model.core.certificate.X509CertificateDetail;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.service.CertificateInternalService;
import com.otilm.core.service.handler.CertificateValidationStatusPoller;
import com.otilm.core.service.handler.InventoryIssuerPathFinder;
import com.otilm.core.util.CaIssuerCheck;
import com.otilm.core.util.CertificateUtil;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.LinkedList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import lombok.extern.slf4j.Slf4j;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.cmp.CMPCertificate;
import org.bouncycastle.asn1.cmp.PKIFailureInfo;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

/**
 * Builds the {@code caPubs} of an answer that delivers an issued certificate from the issuers the inventory holds for
 * it, after checking every certificate of the path, the issued one included: a client may take these CAs as trust
 * anchors, so an issuer that does not pass is refused, not left out. The issued certificate itself travels in
 * {@code certifiedKeyPair}, so it is not repeated in {@code caPubs}. Used by the immediate answer and by the answer to
 * a pollReq alike.
 */
@Slf4j
@Component
public class CaPubsBuilder {

    private CertificateInternalService certificateService;

    private CertificateValidationStatusPoller validationStatusPoller;

    @Autowired
    public void setCertificateService(CertificateInternalService certificateService) {
        this.certificateService = certificateService;
    }

    @Autowired
    public void setValidationStatusPoller(CertificateValidationStatusPoller validationStatusPoller) {
        this.validationStatusPoller = validationStatusPoller;
    }

    /**
     * <p>
     * See Section 5.3.4 for CertRepMessage syntax. Note that if the PKI Message Protection is "shared secret
     * information" (see Section 5.1.3), then any certificate transported in the caPubs field may be directly trusted as
     * a root CA certificate by the initiator.
     * </p>
     * <p>
     * Scope: ip, cp, kup, ccp
     * </p>
     * <p>
     * Location: (optional) CertRepMessage.caPubs
     * </p>
     *
     * <pre>
     *     new CMPCertificate[2];
     *             caPubs[1] = CMPCertificate.getInstance(CA_ROOT_CERT.getEncoded());
     *             caPubs[0] = CMPCertificate.getInstance(CA_INTERMEDIATE_CERT.getEncoded());
     * </pre>
     *
     * @param tid, transactionID of given flow (request/response)
     * @param leafCertificate which is ca chain built from
     * @return null, if ca chain is empty
     * @see <a href="https://www.rfc-editor.org/rfc/rfc4210#section-5.3.2">...</a>
     */
    public List<CMPCertificate> build(ASN1OctetString tid, int bodyType, Certificate leafCertificate)
            throws CmpProcessingException {
        try {
            List<X509Certificate> caChain = loadCaCertificateChain(tid, bodyType, leafCertificate);
            List<CMPCertificate> converted = new LinkedList<>();
            for (X509Certificate cr : caChain) {
                converted.add(CertificateUtil.toCmpCertificate(cr));
            }
            return converted;
        } catch (CertificateException e) {
            log
                    .error(String
                            .format("SN=%s | problem with convert of CA: from (x509) certificates to (cmp) certificates",
                                    leafCertificate.getSerialNumber()),
                            e);
            throw new CmpCrmfValidationException(tid, bodyType, PKIFailureInfo.systemFailure, String
                    .format("SN=%s | problem with convert of CA: from (x509) certificates to (cmp) certificates",
                            leafCertificate.getSerialNumber()));
        }
    }

    private List<X509Certificate> loadCaCertificateChain(ASN1OctetString tid, int bodyType, Certificate leafCertificate)
            throws CmpProcessingException, CertificateException {
        ArrayList<X509Certificate> certificateChain = new ArrayList<>();

        String leafCertificateSerialNumber = leafCertificate.getSerialNumber();
        // Only the freshly-issued leaf may legitimately be NOT_CHECKED: its async
        // validation may not have landed yet, so wait briefly and tolerate NOT_CHECKED
        // if it never resolves (the response must reflect issuance success, not the
        // progress of an asynchronous validation). CA / issuer certs are long-lived and
        // must already be VALID/EXPIRING — a NOT_CHECKED (or worse) CA cert is rejected
        // and never waited on.
        // A status not read yet is waited on like NOT_CHECKED, so the poller reads the stored one.
        CertificateValidationStatus leafStatus = validationStatusPoller
                .resolveOrKeep(leafCertificate.getUuid(),
                        Objects
                                .requireNonNullElse(leafCertificate.getValidationStatus(),
                                        CertificateValidationStatus.NOT_CHECKED));
        boolean tolerateLeafStatus = leafStatus == CertificateValidationStatus.NOT_CHECKED;
        if (leafStatus == CertificateValidationStatus.FAILED) {
            Optional<CertificateValidationStatus> current = validationStatusPoller
                    .resolveFailedLeafForDelivery(leafCertificate.getUuid());
            tolerateLeafStatus = current.isPresent();
            leafStatus = current.orElse(leafStatus);
        }
        requireAcceptable(tid, bodyType, leafCertificateSerialNumber, leafCertificate.getUuid().toString(),
                leafCertificate.getFingerprint(), leafStatus, tolerateLeafStatus);

        // Read after the wait, so the issuers come with the statuses their validation left.
        List<CertificateDetail> caChain;
        try {
            caChain = leafStatus == CertificateValidationStatus.FAILED
                    ? certificateService.getCompleteIssuerChainFromInventory(leafCertificate.getSecuredUuid())
                    : certificateService.getIssuerChainFromInventory(leafCertificate.getSecuredUuid());
        } catch (NotFoundException e) {
            log.error("TID={}, SN={} | CA chain is empty (not found)", tid, leafCertificateSerialNumber);
            caChain = List.of();
        } catch (InventoryIssuerPathFinder.SearchLimitException e) {
            log.warn("TID={}, SN={} | {}", tid, leafCertificateSerialNumber, e.getMessage());
            throw new CmpCrmfValidationException(tid, bodyType, PKIFailureInfo.systemFailure,
                    String
                            .format("SN=%s | The issuers of the certificate could not be searched completely",
                                    leafCertificateSerialNumber));
        }

        X509Certificate signedCertificate = caChain.isEmpty()
                ? null
                : CertificateUtil.parseCertificate(leafCertificate.getCertificateContent().getContent());
        X509Certificate leaf = signedCertificate;
        int casBelow = 0;
        for (CertificateDetail certificate : caChain) {
            requireAcceptable(tid, bodyType, leafCertificateSerialNumber, certificate.getUuid(),
                    certificate.getFingerprint(), certificate.getValidationStatus(), false);
            // a revocation is stored before the revalidation that updates the status
            if (certificate.getState() == CertificateState.REVOKED) {
                throw new CmpCrmfValidationException(tid, bodyType, PKIFailureInfo.systemFailure, String
                        .format("SN=%s | Issuer is revoked. UUID: %s, Fingerprint: %s", leafCertificateSerialNumber,
                                certificate.getUuid(), certificate.getFingerprint()));
            }
            X509Certificate caCertificate;
            try {
                caCertificate = CertificateUtil.parseCertificate(certificate.getCertificateContent());
            } catch (CertificateException e) { // This should not happen
                throw new CmpCrmfValidationException(tid, bodyType, PKIFailureInfo.systemFailure,
                        String
                                .format("SN=%s | Failed to parse certificate (caSN=%s); content=%s",
                                        leafCertificateSerialNumber, certificate.getSerialNumber(),
                                        certificate.getCertificateContent()));
            }
            // the stored status may predate the end of the validity, and a client may take the CA as a trust anchor
            String refusal = CaIssuerCheck.refusalOf(signedCertificate, caCertificate, casBelow);
            if (refusal == null && certificate instanceof X509CertificateDetail x509Detail) {
                refusal = CaIssuerCheck.trustRefusalOf(caCertificate, x509Detail.getTrustedCa());
            }
            if (refusal != null) {
                throw new CmpCrmfValidationException(tid, bodyType, PKIFailureInfo.systemFailure,
                        String
                                .format("SN=%s | %s. UUID: %s, Fingerprint: %s", leafCertificateSerialNumber, refusal,
                                        certificate.getUuid(), certificate.getFingerprint()));
            }
            casBelow = CaIssuerCheck.casBelowNext(caCertificate, casBelow);
            certificateChain.add(caCertificate);
            signedCertificate = caCertificate;
        }
        // caPubs is optional unless delivery depends on the leaf's revocation-only exception.
        if (leafStatus == CertificateValidationStatus.FAILED
                && (signedCertificate == null || !CaIssuerCheck.signed(signedCertificate, signedCertificate))) {
            throw new CmpCrmfValidationException(tid, bodyType, PKIFailureInfo.systemFailure,
                    "SN=%s | Issued certificate has no complete issuer chain".formatted(leafCertificateSerialNumber));
        }
        String nameRefusal = leaf == null ? null : CaIssuerCheck.nameConstraintRefusalOf(leaf, certificateChain);
        if (nameRefusal != null) {
            throw new CmpCrmfValidationException(tid, bodyType, PKIFailureInfo.systemFailure,
                    String.format("SN=%s | %s", leafCertificateSerialNumber, nameRefusal));
        }
        return certificateChain;
    }

    private static void requireAcceptable(ASN1OctetString tid, int bodyType, String leafCertificateSerialNumber,
            String certificateUuid, String fingerprint, CertificateValidationStatus validationStatus, boolean tolerated)
            throws CmpCrmfValidationException {
        boolean acceptable = tolerated || validationStatus == CertificateValidationStatus.VALID
                || validationStatus == CertificateValidationStatus.EXPIRING;
        if (!acceptable) {
            throw new CmpCrmfValidationException(tid, bodyType, PKIFailureInfo.systemFailure, String
                    .format("SN=%s | Certificate is not valid. UUID: %s, Fingerprint: %s, Status: %s",
                            leafCertificateSerialNumber, certificateUuid, fingerprint, validationStatus.getLabel()));
        }
    }
}
