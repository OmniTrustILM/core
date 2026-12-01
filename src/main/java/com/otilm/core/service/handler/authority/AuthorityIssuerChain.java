package com.otilm.core.service.handler.authority;

import com.otilm.api.exception.CertificateRequestException;
import com.otilm.api.model.core.certificate.CertificateType;
import com.otilm.core.certificate.type.CertificateTypeHandler;
import com.otilm.core.certificate.type.ParsedCertificate;
import com.otilm.core.dao.entity.RaProfile;
import com.otilm.core.dao.repository.CertificateRepository;
import com.otilm.core.service.CertificateInternalService;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Optional;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

/**
 * The certificate chain of an authority as a type handler reads it, for a type whose requests are checked against it.
 * Reading the chain is advisory: an authority that cannot give it, or gives an entry the handler does not read, leaves
 * the request unchecked and nothing stored, and the authority itself still decides on the request. Storing a chain that
 * was read is not: a certificate of it that cannot be stored refuses the request.
 */
@Component
public class AuthorityIssuerChain {

    private static final Logger logger = LoggerFactory.getLogger(AuthorityIssuerChain.class);

    private final AuthorityProviderAdapterFactory adapterFactory;
    private final CertificateRepository certificateRepository;
    private final CertificateInternalService certificateService;

    public AuthorityIssuerChain(AuthorityProviderAdapterFactory adapterFactory,
            CertificateRepository certificateRepository, CertificateInternalService certificateService) {
        this.adapterFactory = adapterFactory;
        this.certificateRepository = certificateRepository;
        this.certificateService = certificateService;
    }

    /**
     * @return the issuing certificate first and the root last; empty when the authority gives no chain, and also when
     * any entry of it has no data or is not a certificate the handler reads, because a part of a chain would be checked
     * against the wrong root
     */
    public List<ParsedCertificate> read(RaProfile raProfile, CertificateTypeHandler handler) {
        List<ParsedCertificate> chain = new ArrayList<>();
        try {
            List<AdapterOperationResult> entries = adapterFactory
                    .forAuthority(raProfile.getAuthorityInstanceReference())
                    .getCaCertificates(raProfile.getAuthorityInstanceReference(), raProfile);
            for (AdapterOperationResult entry : entries) {
                Optional<ParsedCertificate> parsed = parse(handler, entry);
                if (parsed.isEmpty()) {
                    logger
                            .warn("An entry of the certificate chain of the authority of RA profile {} is no "
                                    + "certificate the type reads, so the request is not checked against the chain",
                                    raProfile.getName());
                    return List.of();
                }
                chain.add(parsed.get());
            }
        } catch (Exception e) {
            logger
                    .warn("The certificate chain of the authority of RA profile {} cannot be read: {}",
                            raProfile.getName(), e.getClass().getName());
            return List.of();
        }
        return chain;
    }

    /**
     * Stores the certificates of the chain that the inventory does not hold yet, without the triggers and the owner
     * assignment of an upload by a user.
     *
     * @throws CertificateRequestException when a certificate of the chain cannot be stored
     */
    public void store(List<ParsedCertificate> chain) throws CertificateRequestException {
        for (ParsedCertificate certificate : chain) {
            String fingerprint = certificate.properties().fingerprint();
            if (certificateRepository.findByFingerprint(fingerprint).isPresent()) {
                continue;
            }
            try {
                certificateService
                        .createCertificate(Base64.getEncoder().encodeToString(certificate.encoded()),
                                CertificateType.fromCode(certificate.typeCode()));
            } catch (Exception e) {
                // a concurrent request may have stored it since it was looked up
                if (certificateRepository.findByFingerprint(fingerprint).isEmpty()) {
                    throw new CertificateRequestException("A certificate of the authority chain cannot be stored", e);
                }
            }
        }
    }

    private static Optional<ParsedCertificate> parse(CertificateTypeHandler handler, AdapterOperationResult entry) {
        if (entry.certificateData() == null) {
            return Optional.empty();
        }
        return handler.parseCertificate(Base64.getDecoder().decode(entry.certificateData()));
    }
}
