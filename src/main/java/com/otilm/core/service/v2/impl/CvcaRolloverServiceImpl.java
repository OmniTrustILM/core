package com.otilm.core.service.v2.impl;

import com.otilm.api.exception.AlreadyExistException;
import com.otilm.api.exception.AttributeException;
import com.otilm.api.exception.ConnectorEntityNotFoundException;
import com.otilm.api.exception.ConnectorException;
import com.otilm.api.exception.ConnectorProblemException;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.client.connector.v2.FeatureFlag;
import com.otilm.api.model.common.attribute.common.MetadataAttribute;
import com.otilm.api.model.connector.v3.authority.CvcaRolloverPrepareResponseDto;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.certificate.CertificateRelationType;
import com.otilm.api.model.core.certificate.CertificateState;
import com.otilm.api.model.core.certificate.CertificateType;
import com.otilm.api.model.core.v2.ClientCvcaRolloverPrepareRequestDto;
import com.otilm.api.model.core.v2.ClientCvcaRolloverPrepareResponseDto;
import com.otilm.core.attribute.engine.AttributeEngine;
import com.otilm.core.attribute.engine.records.ObjectAttributeContentInfo;
import com.otilm.core.certificate.type.CertificateTypeHandler;
import com.otilm.core.certificate.type.CertificateTypeHandlerRegistry;
import com.otilm.core.certificate.type.CvcRolloverCheck;
import com.otilm.core.certificate.type.ParsedCertificate;
import com.otilm.core.dao.entity.AuthorityInstanceReference;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.entity.CertificateRelation;
import com.otilm.core.dao.entity.CertificateRelationId;
import com.otilm.core.dao.entity.CvcCertificateEntity;
import com.otilm.core.dao.entity.RaProfile;
import com.otilm.core.dao.repository.CertificateRelationRepository;
import com.otilm.core.dao.repository.CertificateRepository;
import com.otilm.core.model.auth.ResourceAction;
import com.otilm.core.security.authz.ExternalAuthorization;
import com.otilm.core.security.authz.SecuredParentUUID;
import com.otilm.core.security.authz.SecuredUUID;
import com.otilm.core.service.CertificateInternalService;
import com.otilm.core.service.CertificateUploadService;
import com.otilm.core.service.handler.ConnectorCapabilityService;
import com.otilm.core.service.handler.authority.AuthorityProviderAdapter;
import com.otilm.core.service.handler.authority.AuthorityProviderAdapterFactory;
import com.otilm.core.service.handler.authority.CvcaKeyRolloverCapability;
import com.otilm.core.service.v2.CvcaRolloverExternalService;
import java.security.cert.CertificateException;
import java.util.Base64;
import java.util.List;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * The key rollover of a CVCA. The authority is asked outside any transaction, and the inventory changes only after it
 * answered, so a failed authority call leaves the inventory as it was. The certificates are stored by the upload, each
 * in a transaction of its own, and their relations and the metadata are saved together afterwards.
 */
@Service
public class CvcaRolloverServiceImpl implements CvcaRolloverExternalService {

    private static final String ROLE_CVCA = "cvca";

    private final CertificateRepository certificateRepository;
    private final CertificateRelationRepository certificateRelationRepository;
    private final AuthorityProviderAdapterFactory adapterFactory;
    private final ConnectorCapabilityService capabilityService;
    private final CertificateTypeHandlerRegistry typeHandlerRegistry;
    private final CertificateUploadService uploadService;
    private final CertificateInternalService certificateService;
    private final AttributeEngine attributeEngine;
    private final TransactionTemplate storing;

    @Autowired
    public CvcaRolloverServiceImpl(CertificateRepository certificateRepository,
            CertificateRelationRepository certificateRelationRepository, AuthorityProviderAdapterFactory adapterFactory,
            ConnectorCapabilityService capabilityService, CertificateTypeHandlerRegistry typeHandlerRegistry,
            CertificateUploadService uploadService, CertificateInternalService certificateService,
            AttributeEngine attributeEngine, PlatformTransactionManager transactionManager) {
        this.certificateRepository = certificateRepository;
        this.certificateRelationRepository = certificateRelationRepository;
        this.adapterFactory = adapterFactory;
        this.capabilityService = capabilityService;
        this.typeHandlerRegistry = typeHandlerRegistry;
        this.uploadService = uploadService;
        this.certificateService = certificateService;
        this.attributeEngine = attributeEngine;
        this.storing = new TransactionTemplate(transactionManager);
        this.storing.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRED);
    }

    @Override
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    @ExternalAuthorization(resource = Resource.RA_PROFILE, action = ResourceAction.DETAIL,
            parentResource = Resource.AUTHORITY, parentAction = ResourceAction.DETAIL)
    public ClientCvcaRolloverPrepareResponseDto prepareCvcaRollover(SecuredParentUUID authorityUuid,
            SecuredUUID raProfileUuid, String certificateUuid, ClientCvcaRolloverPrepareRequestDto request)
            throws NotFoundException, ConnectorException, CertificateException, AlreadyExistException,
            AttributeException {
        certificateService.checkCreatePermissions();
        Rollover rollover = load(authorityUuid, raProfileUuid, certificateUuid);
        String current = holderReferenceOf(rollover.cvca());
        if (request.getNextHolderReference().equals(current)) {
            throw new ValidationException("The next holder reference must differ from the one of the CVCA: it names "
                    + "the key, so it has a new sequence number");
        }

        CvcaRolloverPrepareResponseDto prepared = rollover
                .capability()
                .prepareCvcaRollover(rollover.authority(), rollover.raProfile(), contentOf(rollover.cvca()),
                        request.getNextHolderReference());
        try {
            return storing.execute(status -> {
                try {
                    return storePrepared(rollover, prepared, request.getNextHolderReference(), current);
                } catch (CertificateException | AlreadyExistException | AttributeException e) {
                    throw new StoringFailure(e);
                }
            });
        } catch (StoringFailure failure) {
            return failWith(failure);
        }
    }

    @Override
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    @ExternalAuthorization(resource = Resource.RA_PROFILE, action = ResourceAction.DETAIL,
            parentResource = Resource.AUTHORITY, parentAction = ResourceAction.DETAIL)
    public void activateCvcaRollover(SecuredParentUUID authorityUuid, SecuredUUID raProfileUuid, String certificateUuid)
            throws NotFoundException, ConnectorException {
        certificateService.evaluatePermissionChain(SecuredUUID.fromString(certificateUuid));
        Rollover rollover = load(authorityUuid, raProfileUuid, certificateUuid);
        try {
            rollover
                    .capability()
                    .activateCvcaRollover(rollover.authority(), rollover.raProfile(), contentOf(rollover.cvca()),
                            storedMetadata(rollover));
        } catch (ConnectorEntityNotFoundException | ConnectorProblemException e) {
            throw noRolloverOrRethrow(e);
        }
    }

    @Override
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    @ExternalAuthorization(resource = Resource.RA_PROFILE, action = ResourceAction.DETAIL,
            parentResource = Resource.AUTHORITY, parentAction = ResourceAction.DETAIL)
    public void cancelCvcaRollover(SecuredParentUUID authorityUuid, SecuredUUID raProfileUuid, String certificateUuid)
            throws NotFoundException, ConnectorException {
        certificateService.evaluatePermissionChain(SecuredUUID.fromString(certificateUuid));
        Rollover rollover = load(authorityUuid, raProfileUuid, certificateUuid);
        try {
            rollover
                    .capability()
                    .cancelCvcaRollover(rollover.authority(), rollover.raProfile(), contentOf(rollover.cvca()),
                            storedMetadata(rollover));
        } catch (ConnectorEntityNotFoundException | ConnectorProblemException e) {
            throw noRolloverOrRethrow(e);
        }
    }

    /** A connector that answers not found has no rollover prepared; any other failure of the connector stays. */
    private static ValidationException noRolloverOrRethrow(ConnectorException failure) throws ConnectorException {
        if (failure instanceof ConnectorProblemException problem && problem.getHttpStatus() != HttpStatus.NOT_FOUND) {
            throw failure;
        }
        return new ValidationException("No rollover is prepared for the CVCA");
    }

    private static ClientCvcaRolloverPrepareResponseDto failWith(StoringFailure failure)
            throws CertificateException, AlreadyExistException, AttributeException {
        switch (failure.getCause()) {
            case CertificateException e -> throw e;
            case AlreadyExistException e -> throw e;
            case AttributeException e -> throw e;
            default -> throw failure;
        }
    }

    private ClientCvcaRolloverPrepareResponseDto storePrepared(Rollover rollover,
            CvcaRolloverPrepareResponseDto prepared, String nextHolderReference, String currentHolderReference)
            throws CertificateException, AlreadyExistException, AttributeException {
        ParsedCertificate newCvca = parse(prepared.getNewCvcaCertificate());
        ParsedCertificate link = parse(prepared.getLinkCertificate());
        if (!nextHolderReference.equals(newCvca.properties().holder())) {
            throw new ValidationException("The authority returned a CVCA certificate with another holder reference "
                    + "than the one requested");
        }
        if (!nextHolderReference.equals(link.properties().holder())
                || !currentHolderReference.equals(link.properties().issuerReference())) {
            throw new ValidationException(
                    "The authority returned a link certificate that does not link the CVCA " + "to the new key");
        }
        CvcRolloverCheck
                .require(Base64.getDecoder().decode(contentOf(rollover.cvca())),
                        Base64.getDecoder().decode(prepared.getNewCvcaCertificate()),
                        Base64.getDecoder().decode(prepared.getLinkCertificate()));
        Certificate newCertificate = stored(prepared.getNewCvcaCertificate(), newCvca);
        Certificate linkCertificate = stored(prepared.getLinkCertificate(), link);
        relate(rollover.cvca(), newCertificate);
        relate(rollover.cvca(), linkCertificate);
        if (prepared.getMeta() != null && !prepared.getMeta().isEmpty()) {
            attributeEngine.updateMetadataAttributes(prepared.getMeta(), metadataOf(rollover));
        }
        ClientCvcaRolloverPrepareResponseDto response = new ClientCvcaRolloverPrepareResponseDto();
        response.setNewCvcaCertificateUuid(newCertificate.getUuid().toString());
        response.setLinkCertificateUuid(linkCertificate.getUuid().toString());
        return response;
    }

    /** The inventory certificate of the encoding: the one that exists, or the one the upload creates. */
    private Certificate stored(String encoded, ParsedCertificate parsed)
            throws CertificateException, AlreadyExistException {
        String fingerprint = parsed.properties().fingerprint();
        if (certificateRepository.findByFingerprint(fingerprint).isEmpty()) {
            uploadService.upload(encoded, List.of(), true);
        }
        return certificateRepository
                .findByFingerprint(fingerprint)
                .orElseThrow(() -> new CertificateException("The certificate was not stored"));
    }

    private void relate(Certificate predecessor, Certificate successor) {
        CertificateRelationId id = new CertificateRelationId(successor.getUuid(), predecessor.getUuid());
        if (certificateRelationRepository.existsById(id)) {
            return;
        }
        CertificateRelation relation = new CertificateRelation();
        relation.setId(id);
        relation.setPredecessorCertificate(predecessor);
        relation.setSuccessorCertificate(successor);
        relation.setRelationType(CertificateRelationType.LINK);
        certificateRelationRepository.save(relation);
    }

    private Rollover load(SecuredParentUUID authorityUuid, SecuredUUID raProfileUuid, String certificateUuid)
            throws NotFoundException {
        Certificate certificate = certificateRepository
                .findWithAuthorityAssociationsByUuid(UUID.fromString(certificateUuid))
                .orElseThrow(() -> new NotFoundException(Certificate.class, certificateUuid));
        RaProfile raProfile = certificate.getRaProfile();
        if (raProfile == null || !raProfile.getUuid().toString().equals(raProfileUuid.toString())
                || raProfile.getAuthorityInstanceReferenceUuid() == null
                || !raProfile.getAuthorityInstanceReferenceUuid().toString().equals(authorityUuid.toString())) {
            throw new ValidationException("The certificate does not belong to the RA profile of the request");
        }
        CvcCertificateEntity cvc = CvcCertificateEntity.fromOrNull(certificate);
        if (certificate.getCertificateType() != CertificateType.CVC || cvc == null || !ROLE_CVCA.equals(cvc.getRole())
                || certificate.getState() != CertificateState.ISSUED) {
            throw new ValidationException("The certificate is not an issued CVCA certificate");
        }
        AuthorityInstanceReference authority = raProfile.getAuthorityInstanceReference();
        AuthorityProviderAdapter adapter = adapterFactory.forAuthority(authority);
        if (!(adapter instanceof CvcaKeyRolloverCapability capability)
                || !capabilityService.supports(authority, FeatureFlag.CVCA_KEY_ROLLOVER)) {
            throw new ValidationException("The authority does not support CVCA key rollover");
        }
        return new Rollover(certificate, raProfile, authority, capability);
    }

    private ParsedCertificate parse(String encoded) {
        CertificateTypeHandler handler = typeHandlerRegistry.require(CertificateType.CVC.getCode());
        return handler
                .parseCertificate(Base64.getDecoder().decode(encoded))
                .orElseThrow(() -> new ValidationException("The authority returned a certificate that is no CVC"));
    }

    private static String holderReferenceOf(Certificate cvca) {
        return CvcCertificateEntity.from(cvca).getHolderReference();
    }

    private static String contentOf(Certificate cvca) {
        return cvca.getCertificateContent().getContent();
    }

    private List<MetadataAttribute> storedMetadata(Rollover rollover) {
        return attributeEngine.getMetadataAttributesDefinitionContent(metadataOf(rollover));
    }

    private static ObjectAttributeContentInfo metadataOf(Rollover rollover) {
        return ObjectAttributeContentInfo
                .builder(Resource.CERTIFICATE, rollover.cvca().getUuid())
                .connector(rollover.authority().getConnectorUuid())
                .build();
    }

    private record Rollover(Certificate cvca, RaProfile raProfile, AuthorityInstanceReference authority,
            CvcaKeyRolloverCapability capability) {
    }

    /** Carries a checked failure of the storing step out of the transaction callback. */
    private static final class StoringFailure extends RuntimeException {
        StoringFailure(Exception cause) {
            super(cause);
        }
    }
}
