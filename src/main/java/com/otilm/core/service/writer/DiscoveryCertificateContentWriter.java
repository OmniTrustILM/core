package com.otilm.core.service.writer;

import com.otilm.core.certificate.type.UnsupportedCertificateTypeException;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.entity.CvcCertificateEntity;
import com.otilm.core.dao.entity.X509CertificateEntity;
import com.otilm.core.dao.repository.CertificateContentRepository;
import com.otilm.core.dao.repository.CvcCertificateRepository;
import com.otilm.core.dao.repository.X509CertificateRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Writer bean carrying discovery's conflict-resolving inserts.
 *
 * <p>
 * Exists so discovery reaches these {@code @Modifying} queries from within this package, as the architecture rule
 * requires, and so {@code checkAddCertificateContent} keeps its current behaviour for the upload, issuance, ACME and
 * SCEP paths — a native modifying query would full-flush their persistence contexts, since Hibernate cannot compute
 * query spaces for native SQL.
 *
 * <p>
 * {@code REQUIRED} propagation on purpose: these inserts belong to the caller's import unit and must roll back with it.
 */
@Service
public class DiscoveryCertificateContentWriter {

    private final CertificateContentRepository certificateContentRepository;
    private final X509CertificateRepository x509CertificateRepository;
    private final CvcCertificateRepository cvcCertificateRepository;

    public DiscoveryCertificateContentWriter(CertificateContentRepository certificateContentRepository,
            X509CertificateRepository x509CertificateRepository, CvcCertificateRepository cvcCertificateRepository) {
        this.certificateContentRepository = certificateContentRepository;
        this.x509CertificateRepository = x509CertificateRepository;
        this.cvcCertificateRepository = cvcCertificateRepository;
    }

    /**
     * @param normalizedContent already passed through {@code CertificateUtil.normalizeCertificateContent}, matching how
     * the existing atomic path stores content
     */
    @Transactional
    public void insertContent(String fingerprint, String normalizedContent) {
        certificateContentRepository.insertWithFingerprintConflictResolve(fingerprint, normalizedContent);
    }

    @Transactional
    public void insertCertificate(Certificate candidate) {
        switch (candidate) {
            case X509CertificateEntity x509 -> x509CertificateRepository.insertWithFingerprintConflictResolve(x509);
            case CvcCertificateEntity cvc -> cvcCertificateRepository.insertWithFingerprintConflictResolve(cvc);
            default -> throw UnsupportedCertificateTypeException.notStored(candidate.getCertificateType().getCode());
        }
    }
}
