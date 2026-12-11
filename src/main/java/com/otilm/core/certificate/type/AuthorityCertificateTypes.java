package com.otilm.core.certificate.type;

import com.otilm.api.exception.ConnectorCommunicationException;
import com.otilm.api.exception.ConnectorException;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.exception.ValidationError;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.core.certificate.CertificateType;
import com.otilm.core.dao.entity.AuthorityInstanceReference;
import com.otilm.core.dao.entity.RaProfile;
import com.otilm.core.dao.repository.RaProfileRepository;
import com.otilm.core.service.handler.authority.AuthorityProviderAdapterFactory;
import java.util.Set;
import java.util.UUID;
import org.springframework.stereotype.Component;

/**
 * The certificate types the authority of an RA profile can issue, as its connector answers each time it is asked. A
 * connector that cannot say, or lists nothing, issues X.509 only.
 */
@Component
public class AuthorityCertificateTypes {

    private static final String CONNECTOR_UNAVAILABLE_MESSAGE = "Connector of the Authority is not available / deleted";

    private final RaProfileRepository raProfileRepository;
    private final AuthorityProviderAdapterFactory adapterFactory;

    public AuthorityCertificateTypes(RaProfileRepository raProfileRepository,
            AuthorityProviderAdapterFactory adapterFactory) {
        this.raProfileRepository = raProfileRepository;
        this.adapterFactory = adapterFactory;
    }

    /**
     * @throws NotFoundException when the RA profile does not exist or its authority has no connector
     * @throws CertificateTypesUnavailableException when the connector fails or its answer cannot be used
     */
    public Set<CertificateType> supportedTypes(UUID raProfileUuid) throws NotFoundException {
        RaProfile raProfile = raProfileRepository
                .findWithAuthorityByUuid(raProfileUuid)
                .orElseThrow(() -> new NotFoundException(RaProfile.class, raProfileUuid));
        AuthorityInstanceReference authority = raProfile.getAuthorityInstanceReference();
        if (authority.getConnector() == null) {
            throw new NotFoundException(CONNECTOR_UNAVAILABLE_MESSAGE);
        }
        try {
            return adapterFactory.forAuthority(authority).listCertificateTypes(authority, raProfile);
        } catch (ConnectorCommunicationException e) {
            throw new CertificateTypesConnectorUnreachableException(raProfile.getName(), authority.getConnector(), e);
        } catch (ConnectorException e) {
            throw new CertificateTypesUnavailableException(raProfile.getName(), authority.getConnector(), e);
        }
    }

    /**
     * Refuses an RA profile whose authority does not issue X.509 certificates, the only type a protocol enrolls. An RA
     * profile without an authority is left to the checks that need the authority.
     *
     * @throws CertificateTypesUnavailableException when the connector fails or its answer cannot be used
     */
    public void requireX509ForProtocol(RaProfile raProfile) {
        if (raProfile.getAuthorityInstanceReference() != null) {
            requireSupport(CertificateType.X509, raProfile);
        }
    }

    /**
     * Refuses a type the authority of the RA profile does not issue; a missing type is X.509.
     *
     * @throws CertificateTypesUnavailableException when the connector fails or its answer cannot be used
     */
    public void requireSupport(CertificateType type, RaProfile raProfile) {
        CertificateType effectiveType = type != null ? type : CertificateType.X509;
        Set<CertificateType> supported;
        try {
            supported = supportedTypes(raProfile.getUuid());
        } catch (NotFoundException e) {
            throw new ValidationException(ValidationError.create(e.getMessage()));
        }
        if (!supported.contains(effectiveType)) {
            throw UnsupportedCertificateTypeException
                    .notIssuedByAuthority(effectiveType.getCode(), raProfile.getName());
        }
    }
}
