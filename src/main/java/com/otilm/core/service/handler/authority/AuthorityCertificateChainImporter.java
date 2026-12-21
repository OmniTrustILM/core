package com.otilm.core.service.handler.authority;

import com.otilm.api.exception.ConnectorException;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.model.client.attribute.RequestAttribute;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.certificate.CertificateType;
import com.otilm.core.aop.OutsideTransaction;
import com.otilm.core.attribute.engine.AttributeEngine;
import com.otilm.core.attribute.engine.records.ObjectAttributeContentInfo;
import com.otilm.core.certificate.type.CertificateTypeHandlerRegistry;
import com.otilm.core.dao.entity.AuthorityInstanceReference;
import com.otilm.core.dao.entity.RaProfile;
import com.otilm.core.dao.repository.RaProfileRepository;
import com.otilm.core.service.CertificateInternalService;
import com.otilm.core.service.writer.RaProfileWriter;
import com.otilm.core.util.CertificateUtil;
import java.security.NoSuchAlgorithmException;
import java.security.cert.CertificateEncodingException;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.Base64;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.annotation.Lazy;
import org.springframework.stereotype.Component;

/**
 * Imports the CA chain of an RA Profile's authority into the inventory and links the RA Profile to the issuing
 * certificate. A failure is only logged, because the authority still decides on every request.
 */
@Component
public class AuthorityCertificateChainImporter {

    private static final Logger logger = LoggerFactory.getLogger(AuthorityCertificateChainImporter.class);

    private final RaProfileRepository raProfileRepository;
    private final AuthorityProviderAdapterFactory adapterFactory;
    private final AttributeEngine attributeEngine;
    private final CertificateInternalService certificateService;
    private final RaProfileWriter raProfileWriter;
    private final CertificateTypeHandlerRegistry typeHandlers;

    public AuthorityCertificateChainImporter(RaProfileRepository raProfileRepository,
            AuthorityProviderAdapterFactory adapterFactory, AttributeEngine attributeEngine,
            @Lazy CertificateInternalService certificateService, RaProfileWriter raProfileWriter,
            CertificateTypeHandlerRegistry typeHandlers) {
        this.raProfileRepository = raProfileRepository;
        this.adapterFactory = adapterFactory;
        this.attributeEngine = attributeEngine;
        this.certificateService = certificateService;
        this.raProfileWriter = raProfileWriter;
        this.typeHandlers = typeHandlers;
    }

    /**
     * Runs once the RA Profile's data attributes are committed, because both authority adapters build the CA chain
     * request from them. An RA Profile moved off the given authority since then is left to the import of that move.
     */
    @OutsideTransaction
    public void importChain(UUID raProfileUuid, UUID authorityUuid) {
        try {
            Optional<RaProfile> raProfile = raProfileRepository
                    .findWithAuthorityByUuid(raProfileUuid)
                    .filter(found -> authorityUuid.equals(found.getAuthorityInstanceReferenceUuid()));
            if (raProfile.isPresent()) {
                fetchAndLinkChain(raProfile.get());
            }
        } catch (Exception e) {
            logger
                    .warn("The CA certificate chain of the authority of RA profile {} cannot be imported: {}",
                            raProfileUuid, e.getClass().getName());
        }
    }

    private void fetchAndLinkChain(RaProfile raProfile)
            throws ConnectorException, CertificateException, NoSuchAlgorithmException, NotFoundException {
        AuthorityInstanceReference authority = raProfile.getAuthorityInstanceReference();
        ObjectAttributeContentInfo raProfileAttributes = ObjectAttributeContentInfo
                .builder(Resource.RA_PROFILE, raProfile.getUuid())
                .connector(authority.getConnectorUuid())
                .build();
        List<RequestAttribute> fetchedWith = attributeEngine.getRequestObjectDataAttributesContent(raProfileAttributes);
        List<AdapterOperationResult> chain = adapterFactory
                .forAuthority(authority)
                .getCaCertificates(authority, raProfile);
        UUID issuingCertificateUuid = storeInInventory(chain, raProfile);
        raProfileWriter
                .linkAuthorityCertificate(raProfileAttributes, authority.getUuid(), fetchedWith,
                        issuingCertificateUuid);
    }

    /**
     * Stores the leading X.509 certificates of the chain, which the authority lists issuer first.
     *
     * @return the UUID of the issuing certificate; null for an empty chain or an issuer of another type
     * @throws CertificateException when the issuing certificate is unreadable, so the link stays as it is
     */
    private UUID storeInInventory(List<AdapterOperationResult> chain, RaProfile raProfile)
            throws CertificateException, NoSuchAlgorithmException, NotFoundException {
        if (chain.isEmpty() || isReadableIssuerOfAnotherType(chain.get(0))) {
            return null;
        }
        UUID issuingCertificateUuid = store(read(chain.get(0)));
        for (AdapterOperationResult entry : chain.subList(1, chain.size())) {
            X509Certificate certificate;
            try {
                certificate = read(entry);
            } catch (CertificateException e) {
                logger
                        .warn("The CA certificate chain of the authority of RA profile {} holds an unreadable "
                                + "certificate, so its remaining certificates are not imported", raProfile.getName());
                break;
            }
            store(certificate);
        }
        return issuingCertificateUuid;
    }

    /** An issuer that its own type reads, such as a CVC, has no X.509 certificate for the RA Profile to link. */
    private boolean isReadableIssuerOfAnotherType(AdapterOperationResult issuer) {
        CertificateType type = issuer.certificateType();
        if (type == null || type == CertificateType.X509 || issuer.certificateData() == null) {
            return false;
        }
        try {
            byte[] content = Base64.getDecoder().decode(issuer.certificateData());
            return typeHandlers.find(type.getCode()).flatMap(handler -> handler.parseCertificate(content)).isPresent();
        } catch (IllegalArgumentException malformedBase64) {
            return false;
        }
    }

    private UUID store(X509Certificate certificate)
            throws CertificateEncodingException, NoSuchAlgorithmException, NotFoundException {
        return certificateService.createDiscoveredCertificateAtomic(certificate).certificate().getUuid();
    }

    /** Malformed Base64 or missing data surfaces as a runtime exception, so it is reported as unreadable too. */
    private static X509Certificate read(AdapterOperationResult entry) throws CertificateException {
        try {
            return CertificateUtil.parseCertificate(entry.certificateData());
        } catch (RuntimeException e) {
            throw new CertificateException("The certificate data cannot be read", e);
        }
    }
}
