package com.otilm.core.service.writer;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.otilm.api.model.client.attribute.RequestAttribute;
import com.otilm.core.attribute.engine.AttributeEngine;
import com.otilm.core.attribute.engine.records.ObjectAttributeContentInfo;
import com.otilm.core.dao.repository.RaProfileRepository;
import java.util.List;
import java.util.UUID;

/**
 * Writer bean for RA Profile changes.
 */
@Writer
public class RaProfileWriter {

    private final RaProfileRepository raProfileRepository;
    private final AttributeEngine attributeEngine;
    private final ObjectMapper objectMapper;

    public RaProfileWriter(RaProfileRepository raProfileRepository, AttributeEngine attributeEngine,
            ObjectMapper objectMapper) {
        this.raProfileRepository = raProfileRepository;
        this.attributeEngine = attributeEngine;
        this.objectMapper = objectMapper;
    }

    /**
     * Deactivates ACME on the RA Profiles that still use the ACME Profile, recording the given author on them.
     */
    public void removeAcmeProfile(UUID acmeProfileUuid, String author) {
        raProfileRepository.removeAcmeProfile(acmeProfileUuid, author);
    }

    /**
     * Links the RA Profile to the certificate, or clears the link for null, unless the RA Profile changed since its CA
     * chain was fetched.
     */
    public void linkAuthorityCertificate(ObjectAttributeContentInfo raProfileAttributes, UUID fetchedFromAuthorityUuid,
            List<RequestAttribute> fetchedWith, UUID authorityCertificateUuid) {
        raProfileRepository.findWithLockByUuid(raProfileAttributes.objectUuid()).ifPresent(raProfile -> {
            boolean sameAuthority = fetchedFromAuthorityUuid.equals(raProfile.getAuthorityInstanceReferenceUuid());
            if (sameAuthority && sameContent(attributeEngine.getRequestObjectDataAttributesContent(raProfileAttributes),
                    fetchedWith)) {
                raProfile.setAuthorityCertificateUuid(authorityCertificateUuid);
            }
        });
    }

    /** Request attributes inherit identity equality from {@link RequestAttribute}. */
    private boolean sameContent(List<RequestAttribute> attributes, List<RequestAttribute> otherAttributes) {
        return objectMapper.valueToTree(attributes).equals(objectMapper.valueToTree(otherAttributes));
    }
}
