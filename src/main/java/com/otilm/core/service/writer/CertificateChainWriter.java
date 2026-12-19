package com.otilm.core.service.writer;

import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.repository.CertificateRepository;
import com.otilm.core.dao.repository.X509CertificateRepository;
import com.otilm.core.service.CertificateChainService;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Writer bean for issuer-reference mutations on {@link Certificate}.
 *
 * <p>
 * Methods use the default propagation ({@code REQUIRED}) — they join an ambient transaction if one is active, or open a
 * new one if no ambient transaction exists.
 *
 * @see CertificateChainService
 */
@Service
public class CertificateChainWriter {

    private final X509CertificateRepository x509CertificateRepository;
    private final CertificateRepository certificateRepository;

    @Autowired
    public CertificateChainWriter(X509CertificateRepository x509CertificateRepository,
            CertificateRepository certificateRepository) {
        this.x509CertificateRepository = x509CertificateRepository;
        this.certificateRepository = certificateRepository;
    }

    /** Sets the issuer of a certificate whose type tells its issuer by reference only, so it has no issuer serial. */
    @Transactional
    public void applyIssuerReference(UUID uuid, UUID issuerCertificateUuid) {
        certificateRepository.updateIssuerCertificate(uuid, issuerCertificateUuid);
    }

    @Transactional
    public void applySignatureAlgorithm(UUID uuid, String signatureAlgorithm) {
        certificateRepository.updateSignatureAlgorithm(uuid, signatureAlgorithm);
    }

    @Transactional
    public void applyIssuerReference(UUID uuid, String issuerSerialNumber, UUID issuerCertificateUuid) {
        x509CertificateRepository.updateIssuerReference(uuid, issuerSerialNumber, issuerCertificateUuid);
    }

    @Transactional
    public void clearIssuerReference(UUID uuid) {
        x509CertificateRepository.clearIssuerReference(uuid);
    }
}
