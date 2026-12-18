package com.otilm.core.service.protocol;

import com.otilm.api.exception.AttributeException;
import com.otilm.api.exception.ConnectorException;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.exception.ValidationError;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.client.attribute.RequestAttribute;
import com.otilm.api.model.common.attribute.common.AttributeType;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.core.attribute.engine.AttributeEngine;
import com.otilm.core.attribute.engine.AttributeOperation;
import com.otilm.core.attribute.engine.records.ObjectAttributeContentInfo;
import com.otilm.core.certificate.type.AuthorityCertificateTypes;
import com.otilm.core.dao.entity.RaProfile;
import com.otilm.core.dao.repository.RaProfileRepository;
import com.otilm.core.events.transaction.TransactionHandler;
import com.otilm.core.security.authz.SecuredUUID;
import com.otilm.core.service.RaProfileInternalService;
import com.otilm.core.service.v2.ExtendedAttributeService;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;
import org.springframework.context.annotation.Lazy;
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
    private final AttributeEngine attributeEngine;
    private final RaProfileInternalService raProfileService;
    private final RaProfileRepository raProfileRepository;
    private final AuthorityCertificateTypes authorityCertificateTypes;
    private final TransactionHandler transactionHandler;

    public ProtocolRaProfileAttributes(ExtendedAttributeService extendedAttributeService,
            AttributeEngine attributeEngine, @Lazy RaProfileInternalService raProfileService,
            RaProfileRepository raProfileRepository, AuthorityCertificateTypes authorityCertificateTypes,
            TransactionHandler transactionHandler) {
        this.extendedAttributeService = extendedAttributeService;
        this.attributeEngine = attributeEngine;
        this.raProfileService = raProfileService;
        this.raProfileRepository = raProfileRepository;
        this.authorityCertificateTypes = authorityCertificateTypes;
        this.transactionHandler = transactionHandler;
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

    /**
     * Checks the default RA Profile a request names, with the issue attributes it sends, against the connector of the
     * RA Profile's authority. The caller runs this outside any transaction: the RA Profile is read in a short one of
     * its own, so no connection is held while the connector answers.
     */
    public void checkDefaultRaProfile(String raProfileUuid, List<RequestAttribute> issueAttributes)
            throws ConnectorException, AttributeException, NotFoundException {
        RaProfile raProfile = readWithAuthority(raProfileUuid);
        if (raProfile != null) {
            authorityCertificateTypes.requireX509ForProtocol(raProfile);
            validateIssueAttributes(raProfile, issueAttributes);
        }
    }

    /** As {@link #checkDefaultRaProfile(String, List)}, for a protocol that also keeps revoke attributes. */
    public void checkDefaultRaProfile(String raProfileUuid, List<RequestAttribute> issueAttributes,
            List<RequestAttribute> revokeAttributes) throws ConnectorException, AttributeException, NotFoundException {
        RaProfile raProfile = readWithAuthority(raProfileUuid);
        if (raProfile != null) {
            authorityCertificateTypes.requireX509ForProtocol(raProfile);
            validateIssueAttributes(raProfile, issueAttributes);
            validateRevokeAttributes(raProfile, revokeAttributes);
        }
    }

    /**
     * Deletes what a profile keeps for the default RA Profile it is about to leave. With the connector gone the
     * attributes cannot be told apart by it, and left in place they would apply again once a default on that connector
     * came back.
     */
    public void deleteStoredAttributes(Resource resource, UUID profileUuid, RaProfile previousRaProfile) {
        UUID previousConnectorUuid = connectorUuid(previousRaProfile);
        if (previousConnectorUuid == null) {
            deleteAttributesOfDetachedRaProfile(resource, profileUuid, previousRaProfile);
            return;
        }
        for (String operation : List.of(AttributeOperation.CERTIFICATE_ISSUE, AttributeOperation.CERTIFICATE_REVOKE)) {
            attributeEngine
                    .deleteOperationObjectAttributesContent(AttributeType.DATA,
                            ObjectAttributeContentInfo
                                    .builder(resource, profileUuid)
                                    .connector(previousConnectorUuid)
                                    .operation(operation)
                                    .build());
        }
    }

    /** Deletes what a profile keeps for a default RA Profile whose authority, or its connector, is gone. */
    public void deleteAttributesOfDetachedRaProfile(Resource resource, UUID profileUuid, RaProfile previousRaProfile) {
        if (previousRaProfile != null && connectorUuid(previousRaProfile) == null) {
            attributeEngine.deleteObjectAttributeContentByType(AttributeType.DATA, resource, profileUuid);
        }
    }

    /**
     * The authorized load decides whether the caller may use the RA Profile; the second read fetches its authority and
     * connector, which the connector call made outside the transaction cannot load lazily.
     */
    private RaProfile readWithAuthority(String raProfileUuid) throws NotFoundException {
        if (raProfileUuid == null || raProfileUuid.isEmpty()) {
            return null;
        }
        AtomicReference<NotFoundException> notFound = new AtomicReference<>();
        RaProfile raProfile = transactionHandler.runInTransaction(() -> {
            try {
                raProfileService.getRaProfileEntity(SecuredUUID.fromString(raProfileUuid));
                return raProfileRepository.findWithAuthorityByUuid(UUID.fromString(raProfileUuid)).orElse(null);
            } catch (NotFoundException e) {
                notFound.set(e);
                return null;
            }
        });
        if (notFound.get() != null) {
            throw notFound.get();
        }
        if (raProfile == null) {
            throw new NotFoundException(RaProfile.class, raProfileUuid);
        }
        return raProfile;
    }

    void validateIssueAttributes(RaProfile raProfile, List<RequestAttribute> issueAttributes)
            throws ConnectorException, AttributeException, NotFoundException {
        if (connectorUuid(raProfile) != null) {
            extendedAttributeService.mergeAndValidateIssueAttributes(raProfile, issueAttributes);
        } else if (!CollectionUtils.isEmpty(issueAttributes)) {
            throw new ValidationException(ValidationError
                    .create("Issue certificate attributes need an RA Profile whose authority has a connector"));
        }
    }

    void validateRevokeAttributes(RaProfile raProfile, List<RequestAttribute> revokeAttributes)
            throws ConnectorException, AttributeException, NotFoundException {
        if (connectorUuid(raProfile) != null) {
            extendedAttributeService.mergeAndValidateRevokeAttributes(raProfile, revokeAttributes);
        } else if (!CollectionUtils.isEmpty(revokeAttributes)) {
            throw new ValidationException(ValidationError
                    .create("Revoke certificate attributes need an RA Profile whose authority has a connector"));
        }
    }
}
