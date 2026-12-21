package com.otilm.core.service.writer;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.otilm.api.model.client.attribute.RequestAttribute;
import com.otilm.core.attribute.engine.AttributeEngine;
import com.otilm.core.attribute.engine.records.ObjectAttributeContentInfo;
import com.otilm.core.dao.repository.RaProfileRepository;
import java.util.List;
import java.util.UUID;
import org.springframework.data.domain.AuditorAware;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Writer bean for RA Profile changes.
 */
@Service
public class RaProfileWriter {

    private final RaProfileRepository raProfileRepository;
    private final AuditorAware<String> auditorAware;
    private final AttributeEngine attributeEngine;
    private final ObjectMapper objectMapper;

    public RaProfileWriter(RaProfileRepository raProfileRepository, AuditorAware<String> auditorAware,
            AttributeEngine attributeEngine, ObjectMapper objectMapper) {
        this.raProfileRepository = raProfileRepository;
        this.auditorAware = auditorAware;
        this.attributeEngine = attributeEngine;
        this.objectMapper = objectMapper;
    }

    /**
     * Deactivates ACME on the RA Profiles that still use the ACME Profile, recording the caller as their author.
     */
    @Transactional
    public void removeAcmeProfile(UUID acmeProfileUuid) {
        raProfileRepository.removeAcmeProfile(acmeProfileUuid, auditorAware.getCurrentAuditor().orElse(null));
    }

    /**
     * Links the RA Profile to the issuing certificate of a CA chain fetched from the given authority with the given
     * data attributes, or clears the link when that chain was empty. A move or an edit since the fetch imports its own
     * chain, and the link is left to that import.
     */
    @Transactional
    public void linkAuthorityCertificate(ObjectAttributeContentInfo raProfileAttributes, UUID fetchedFromAuthorityUuid,
            List<RequestAttribute> fetchedWith, UUID authorityCertificateUuid) {
        raProfileRepository.findWithLockByUuid(raProfileAttributes.objectUuid()).ifPresent(raProfile -> {
            boolean sameAuthority = fetchedFromAuthorityUuid.equals(raProfile.getAuthorityInstanceReferenceUuid());
            List<RequestAttribute> storedNow = attributeEngine
                    .getRequestObjectDataAttributesContent(raProfileAttributes);
            if (sameAuthority && sameContent(storedNow, fetchedWith)) {
                raProfile.setAuthorityCertificateUuid(authorityCertificateUuid);
            }
        });
    }

    /** Request attributes inherit identity equality from {@link RequestAttribute}. */
    private boolean sameContent(List<RequestAttribute> attributes, List<RequestAttribute> otherAttributes) {
        return objectMapper.valueToTree(attributes).equals(objectMapper.valueToTree(otherAttributes));
    }
}
