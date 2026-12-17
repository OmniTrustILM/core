package com.otilm.core.service.protocol;

import com.otilm.api.exception.AttributeException;
import com.otilm.api.exception.ConnectorException;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.exception.ValidationError;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.client.attribute.RequestAttribute;
import com.otilm.core.dao.entity.RaProfile;
import com.otilm.core.service.v2.ExtendedAttributeService;
import java.util.List;
import java.util.UUID;
import org.springframework.stereotype.Component;
import org.springframework.util.CollectionUtils;

/**
 * The issue and revoke attributes a protocol profile keeps for its default RA Profile. Without a connector on the RA
 * Profile's authority there is nothing to check them against, so such an RA Profile can be the default only without
 * them.
 */
@Component
public class ProtocolRaProfileAttributes {

    private final ExtendedAttributeService extendedAttributeService;

    public ProtocolRaProfileAttributes(ExtendedAttributeService extendedAttributeService) {
        this.extendedAttributeService = extendedAttributeService;
    }

    /**
     * The connector that checks and keys the attributes, or null when the RA Profile has no authority or its authority
     * no connector.
     */
    public static UUID connectorUuid(RaProfile raProfile) {
        if (raProfile == null || raProfile.getAuthorityInstanceReference() == null) {
            return null;
        }
        return raProfile.getAuthorityInstanceReference().getConnectorUuid();
    }

    public void validateIssueAttributes(RaProfile raProfile, List<RequestAttribute> issueAttributes)
            throws ConnectorException, AttributeException, NotFoundException {
        if (connectorUuid(raProfile) != null) {
            extendedAttributeService.mergeAndValidateIssueAttributes(raProfile, issueAttributes);
        } else if (!CollectionUtils.isEmpty(issueAttributes)) {
            throw new ValidationException(ValidationError
                    .create("Issue certificate attributes need an RA Profile whose authority has a connector"));
        }
    }

    public void validateRevokeAttributes(RaProfile raProfile, List<RequestAttribute> revokeAttributes)
            throws ConnectorException, AttributeException, NotFoundException {
        if (connectorUuid(raProfile) != null) {
            extendedAttributeService.mergeAndValidateRevokeAttributes(raProfile, revokeAttributes);
        } else if (!CollectionUtils.isEmpty(revokeAttributes)) {
            throw new ValidationException(ValidationError
                    .create("Revoke certificate attributes need an RA Profile whose authority has a connector"));
        }
    }
}
