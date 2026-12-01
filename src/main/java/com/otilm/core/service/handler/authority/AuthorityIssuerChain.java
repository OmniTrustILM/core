package com.otilm.core.service.handler.authority;

import com.otilm.api.exception.AlreadyExistException;
import com.otilm.api.exception.CertificateRequestException;
import com.otilm.core.certificate.type.CertificateTypeHandler;
import com.otilm.core.certificate.type.ParsedCertificate;
import com.otilm.core.dao.entity.RaProfile;
import com.otilm.core.dao.repository.CertificateRepository;
import com.otilm.core.service.CertificateUploadService;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Optional;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

/**
 * The certificate chain of an authority as a type handler reads it, for a type whose requests are checked against it.
 * The chain is advisory: an authority that cannot give it, or gives certificates the handler does not read, leaves the
 * request unchecked and nothing stored, and the authority itself still decides on the request.
 */
@Component
public class AuthorityIssuerChain {

    private static final Logger logger = LoggerFactory.getLogger(AuthorityIssuerChain.class);

    private final AuthorityProviderAdapterFactory adapterFactory;
    private final CertificateRepository certificateRepository;
    private final CertificateUploadService uploadService;

    public AuthorityIssuerChain(AuthorityProviderAdapterFactory adapterFactory,
            CertificateRepository certificateRepository, CertificateUploadService uploadService) {
        this.adapterFactory = adapterFactory;
        this.certificateRepository = certificateRepository;
        this.uploadService = uploadService;
    }

    /**
     * @return the issuing certificate first and the root last, empty when the authority gives none the handler reads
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
     * Registers the certificates of the chain that the inventory does not hold yet.
     *
     * @throws CertificateRequestException when a certificate of the chain cannot be stored
     */
    public void store(List<ParsedCertificate> chain) throws CertificateRequestException {
        for (ParsedCertificate certificate : chain) {
            if (certificateRepository.findByFingerprint(certificate.properties().fingerprint()).isPresent()) {
                continue;
            }
            try {
                uploadService.upload(Base64.getEncoder().encodeToString(certificate.encoded()), List.of(), true);
            } catch (AlreadyExistException registeredMeanwhile) {
                // another request registered it since it was looked up
            } catch (Exception e) {
                throw new CertificateRequestException("A certificate of the authority chain cannot be stored", e);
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
