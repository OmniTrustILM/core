package com.otilm.core.evaluator;

import com.otilm.api.exception.AttributeException;
import com.otilm.api.exception.CertificateOperationException;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.exception.RuleException;
import com.otilm.api.model.common.enums.cryptography.KeyType;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.search.FilterConditionOperator;
import com.otilm.api.model.core.search.FilterFieldSource;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.repository.CryptographicKeyItemRepository;
import com.otilm.core.enums.FilterField;
import com.otilm.core.security.authz.SecuredUUID;
import com.otilm.core.service.CertificateInternalService;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

@Component
@Transactional
public class CertificateTriggerEvaluator extends TriggerEvaluator<Certificate> {

    private CertificateInternalService certificateService;
    private CryptographicKeyItemRepository cryptographicKeyItemRepository;

    @Autowired
    public void setCertificateService(CertificateInternalService certificateService) {
        this.certificateService = certificateService;
    }

    @Autowired
    public void setCryptographicKeyItemRepository(CryptographicKeyItemRepository cryptographicKeyItemRepository) {
        this.cryptographicKeyItemRepository = cryptographicKeyItemRepository;
    }

    @Override
    protected boolean evaluatePropertyConditionItem(Certificate certificate, Resource resource, String fieldIdentifier,
            FilterConditionOperator operator, Object conditionValue) throws RuleException {
        if (FilterField.PRIVATE_KEY.name().equals(fieldIdentifier)) {
            return evaluateBooleanField(FilterField.PRIVATE_KEY.getLabel(), holdsPrivateKey(certificate), operator,
                    conditionValue);
        }
        return super.evaluatePropertyConditionItem(certificate, resource, fieldIdentifier, operator, conditionValue);
    }

    /**
     * Whether an item of the certificate's key is a private key, whatever its state, as the listing filter asks it. The
     * key is found by its UUID, not through the key association: the association is read-only, and a certificate just
     * linked to its key, as an upload links it, holds only the UUID until it is read again.
     */
    private boolean holdsPrivateKey(Certificate certificate) {
        UUID keyUuid = certificate.getKeyUuid();
        return keyUuid != null && cryptographicKeyItemRepository.existsByKeyUuidAndType(keyUuid, KeyType.PRIVATE_KEY);
    }

    @Override
    protected void performSetFieldPropertyExecution(String fieldIdentifier, Object actionData, Certificate object)
            throws RuleException, CertificateOperationException, NotFoundException, AttributeException {
        SecuredUUID certificateUuid = object.getSecuredUuid();
        FilterField searchableField;
        try {
            searchableField = Enum.valueOf(FilterField.class, fieldIdentifier);
        } catch (IllegalArgumentException e) {
            throw new RuleException("Field identifier '" + fieldIdentifier + "' is not supported.");
        }

        UUID propertyUuid = null;
        List<UUID> propertyUuids = null;
        boolean removeValue = actionData == null;
        if (!removeValue) {
            if (actionData instanceof Iterable<?> actionDataItems) {
                try {
                    propertyUuids = new ArrayList<>();
                    for (Object actionDataItem : actionDataItems) {
                        propertyUuids.add(UUID.fromString(actionDataItem.toString()));
                    }
                } catch (IllegalArgumentException ex) {
                    // TODO: handle illegal argument
                    propertyUuids = null;
                }
            } else {
                String propertyUuidStr = actionData.toString();
                try {
                    propertyUuid = UUID.fromString(propertyUuidStr);
                } catch (IllegalArgumentException e) {
                    // TODO: handle illegal argument
                }
            }
        }
        removeValue = removeValue || (propertyUuids != null && propertyUuids.isEmpty());

        if (!removeValue && propertyUuid == null && propertyUuids == null) {
            throw new RuleException(String
                    .format("Wrong action data for set field %s %s of %s %s: %s", FilterFieldSource.PROPERTY.getLabel(),
                            fieldIdentifier, Resource.CERTIFICATE.getLabel(), object.getUuid().toString(),
                            actionData.toString()));
        }

        SecuredUUID newPropertyUuid = removeValue
                ? null
                : SecuredUUID.fromUUID(propertyUuid != null ? propertyUuid : propertyUuids.getFirst());
        switch (searchableField) {
            // Trigger-driven switches carry no operator input, so no identify attributes are supplied.
            case RA_PROFILE_NAME -> certificateService.switchRaProfile(certificateUuid, newPropertyUuid, List.of());
            case GROUP_NAME -> certificateService
                    .updateCertificateGroups(object.getSecuredUuid(),
                            removeValue
                                    ? Set.of()
                                    : (propertyUuids == null
                                            ? Set.of(newPropertyUuid.getValue())
                                            : new HashSet<>(propertyUuids)));
            case OWNER -> certificateService
                    .updateOwner(certificateUuid, newPropertyUuid == null ? null : newPropertyUuid.toString());
            default -> throw new RuleException(
                    "Field identifier '%s' is not supported field to set for certificate.".formatted(fieldIdentifier));
        }
    }
}
