package com.otilm.core.service.impl;

import com.otilm.api.exception.AlreadyExistException;
import com.otilm.api.exception.AttributeException;
import com.otilm.api.exception.ConnectorException;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.exception.ValidationError;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.client.attribute.RequestAttribute;
import com.otilm.api.model.client.certificate.SearchFilterRequestDto;
import com.otilm.api.model.client.cmp.CmpProfileEditRequestDto;
import com.otilm.api.model.client.cmp.CmpProfileRequestDto;
import com.otilm.api.model.common.BulkActionMessageDto;
import com.otilm.api.model.common.NameAndUuidDto;
import com.otilm.api.model.common.attribute.common.AttributeType;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.certificate.CertificateDto;
import com.otilm.api.model.core.cmp.CmpProfileDetailDto;
import com.otilm.api.model.core.cmp.CmpProfileDto;
import com.otilm.api.model.core.cmp.CmpProfileVariant;
import com.otilm.api.model.core.cmp.ProtectionMethod;
import com.otilm.api.model.core.protocol.ProtocolChallengeSource;
import com.otilm.api.model.core.scheduler.PaginationRequestDto;
import com.otilm.core.attribute.engine.AttributeEngine;
import com.otilm.core.attribute.engine.AttributeOperation;
import com.otilm.core.attribute.engine.records.ObjectAttributeContentInfo;
import com.otilm.core.certificate.type.AuthorityCertificateTypes;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.entity.ProtocolCertificateAssociations;
import com.otilm.core.dao.entity.RaProfile;
import com.otilm.core.dao.entity.UniquelyIdentifiedAndAudited;
import com.otilm.core.dao.entity.cmp.CmpProfile;
import com.otilm.core.dao.entity.cmp.CmpProfile_;
import com.otilm.core.dao.repository.ProtocolCertificateAssociationsRepository;
import com.otilm.core.dao.repository.cmp.CmpProfileRepository;
import com.otilm.core.model.auth.ResourceAction;
import com.otilm.core.security.authz.AnyPrincipalEndpoint;
import com.otilm.core.security.authz.ExternalAuthorization;
import com.otilm.core.security.authz.SecuredUUID;
import com.otilm.core.security.authz.SecurityFilter;
import com.otilm.core.service.CertificateInternalService;
import com.otilm.core.service.CmpProfileExternalService;
import com.otilm.core.service.CmpProfileInternalService;
import com.otilm.core.service.CommentInternalService;
import com.otilm.core.service.RaProfileInternalService;
import com.otilm.core.service.model.SecuredList;
import com.otilm.core.service.v2.ExtendedAttributeService;
import com.otilm.core.util.CertificateEligibilityUtil;
import jakarta.transaction.Transactional;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.stream.Collectors;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.util.CollectionUtils;

@Service(Resource.Codes.CMP_PROFILE)
@Transactional
public class CmpProfileServiceImpl implements CmpProfileExternalService, CmpProfileInternalService {

    private static final Logger logger = LoggerFactory.getLogger(CmpProfileServiceImpl.class);

    // -----------------------------------------------------------------------------------------------------------------
    // -----------------------------------------------------------------------------------------------------------------
    // Injectors
    // -----------------------------------------------------------------------------------------------------------------
    // -----------------------------------------------------------------------------------------------------------------

    private CmpProfileRepository cmpProfileRepository;
    private RaProfileInternalService raProfileService;
    private AuthorityCertificateTypes authorityCertificateTypes;
    private ExtendedAttributeService extendedAttributeService;
    private CertificateInternalService certificateService;
    private AttributeEngine attributeEngine;
    private ProtocolCertificateAssociationsRepository certificateAssociationRepository;

    private CommentInternalService commentService;

    @Autowired
    public void setCommentService(CommentInternalService commentService) {
        this.commentService = commentService;
    }

    @Autowired
    public void setCertificateAssociationRepository(
            ProtocolCertificateAssociationsRepository certificateAssociationRepository) {
        this.certificateAssociationRepository = certificateAssociationRepository;
    }

    @Autowired
    public void setCmpProfileRepository(CmpProfileRepository cmpProfileRepository) {
        this.cmpProfileRepository = cmpProfileRepository;
    }

    @Autowired
    public void setAttributeEngine(AttributeEngine attributeEngine) {
        this.attributeEngine = attributeEngine;
    }

    @Autowired
    public void setRaProfileService(RaProfileInternalService raProfileRepository) {
        this.raProfileService = raProfileRepository;
    }

    @Autowired
    public void setExtendedAttributeService(ExtendedAttributeService extendedAttributeService) {
        this.extendedAttributeService = extendedAttributeService;
    }

    @Autowired
    public void setCertificateService(CertificateInternalService certificateService) {
        this.certificateService = certificateService;
    }

    // -----------------------------------------------------------------------------------------------------------------
    // -----------------------------------------------------------------------------------------------------------------
    // Methods implementations
    // -----------------------------------------------------------------------------------------------------------------
    // -----------------------------------------------------------------------------------------------------------------

    @Override
    @ExternalAuthorization(resource = Resource.CMP_PROFILE, action = ResourceAction.LIST)
    public List<CmpProfileDto> listCmpProfile(SecurityFilter filter) {
        logger.debug("Getting all the CMP Profiles available in the database");
        return cmpProfileRepository
                .findUsingSecurityFilter(filter)
                .stream()
                .map(CmpProfile::mapToDto)
                .collect(Collectors.toList());
    }

    @Override
    @ExternalAuthorization(resource = Resource.CMP_PROFILE, action = ResourceAction.DETAIL)
    public CmpProfileDetailDto getCmpProfile(SecuredUUID cmpProfileUuid) throws NotFoundException {
        logger.info("Requesting the details for the CMP Profile with uuid {}", cmpProfileUuid);
        CmpProfile cmpProfile = getCmpProfileEntity(cmpProfileUuid);

        return mapToDetailDto(cmpProfile);
    }

    @Override
    @ExternalAuthorization(resource = Resource.CMP_PROFILE, action = ResourceAction.CREATE)
    public CmpProfileDetailDto createCmpProfile(CmpProfileRequestDto request) throws AlreadyExistException,
            ValidationException, ConnectorException, AttributeException, NotFoundException {
        if (cmpProfileRepository.existsByName(request.getName())) {
            throw new AlreadyExistException("CMP Profile " + request.getName() + " already exists");
        }

        CmpProfile cmpProfile = new CmpProfile();

        // An absent challengeSource keeps the entity's PROTOCOL_DEFAULT default on create.
        if (request.getChallengeSource() != null) {
            cmpProfile.setChallengeSource(request.getChallengeSource());
        }
        // Validate the registration rules before variant validation so its actionable messages win over the
        // variant's generic protection-method complaint.
        if (cmpProfile.getChallengeSource() == ProtocolChallengeSource.CERTIFICATE_REGISTRATION) {
            validateRegistrationChallengeSource(request);
        }

        // validate and set variant configuration
        validateAndSetVariantConfiguration(cmpProfile, request);

        // validate and set protection methods
        validateAndSetProtectionMethods(cmpProfile, request);

        // validate custom attributes
        attributeEngine.validateCustomAttributesContent(Resource.CMP_PROFILE, request.getCustomAttributes());

        // check if RA Profile is provided
        RaProfile raProfile = getProvidedRaProfile(request);

        // new CMP Profile is disabled by default
        cmpProfile.setEnabled(false);
        cmpProfile.setName(request.getName());
        cmpProfile.setDescription(request.getDescription());
        cmpProfile.setRaProfile(raProfile);
        cmpProfile.setRequestProtectionMethod(request.getRequestProtectionMethod());
        cmpProfile.setResponseProtectionMethod(request.getResponseProtectionMethod());

        if (request.getCertificateAssociations() != null && !request.getCertificateAssociations().isEmpty()) {
            ProtocolCertificateAssociations certificateAssociation = new ProtocolCertificateAssociations();
            certificateAssociation.setOwnerUuid(request.getCertificateAssociations().getOwnerUuid());
            certificateAssociation.setGroupUuids(request.getCertificateAssociations().getGroupUuids());
            certificateAssociation.setCustomAttributes(request.getCertificateAssociations().getCustomAttributes());
            certificateAssociationRepository.save(certificateAssociation);
            cmpProfile.setCertificateAssociations(certificateAssociation);
            cmpProfile.setCertificateAssociationsUuid(certificateAssociation.getUuid());
        }

        cmpProfile = cmpProfileRepository.save(cmpProfile);

        CmpProfileDetailDto dto = updateAndMapDtoAttributes(cmpProfile, raProfile,
                request.getIssueCertificateAttributes(), request.getRevokeCertificateAttributes(),
                request.getCustomAttributes());

        logger.info("CMP Profile created successfully: name={}, uuid={}", cmpProfile.getName(), cmpProfile.getUuid());

        return dto;
    }

    private static ProtocolCertificateAssociations getCertificateAssociation(CmpProfileEditRequestDto request,
            CmpProfile cmpProfile) {
        ProtocolCertificateAssociations certificateAssociation = cmpProfile.getCertificateAssociations();
        if (certificateAssociation == null) {
            certificateAssociation = new ProtocolCertificateAssociations();
        }
        certificateAssociation.setOwnerUuid(request.getCertificateAssociations().getOwnerUuid());
        certificateAssociation.setGroupUuids(request.getCertificateAssociations().getGroupUuids());
        certificateAssociation.setCustomAttributes(request.getCertificateAssociations().getCustomAttributes());
        return certificateAssociation;
    }

    @Override
    @ExternalAuthorization(resource = Resource.CMP_PROFILE, action = ResourceAction.UPDATE)
    public CmpProfileDetailDto editCmpProfile(SecuredUUID cmpProfileUuid, CmpProfileEditRequestDto request)
            throws ConnectorException, AttributeException, NotFoundException {
        CmpProfile cmpProfile = getCmpProfileEntity(cmpProfileUuid);

        // An absent challengeSource keeps the stored value on edit.
        if (request.getChallengeSource() != null) {
            cmpProfile.setChallengeSource(request.getChallengeSource());
        }
        // Validate the registration rules before variant validation so its actionable messages win over the
        // variant's generic protection-method complaint.
        if (cmpProfile.getChallengeSource() == ProtocolChallengeSource.CERTIFICATE_REGISTRATION) {
            validateRegistrationChallengeSource(request);
        }

        // validate and set variant configuration
        validateAndSetVariantConfiguration(cmpProfile, request);

        // validate and set protection methods
        validateAndSetProtectionMethods(cmpProfile, request);

        // validate custom attributes
        attributeEngine.validateCustomAttributesContent(Resource.CMP_PROFILE, request.getCustomAttributes());

        // check if RA Profile is provided
        RaProfile raProfile = getProvidedRaProfile(request);

        // delete old connector data attributes content
        UUID oldConnectorUuid = connectorUuid(cmpProfile.getRaProfile());
        if (oldConnectorUuid != null) {
            attributeEngine
                    .deleteOperationObjectAttributesContent(AttributeType.DATA,
                            ObjectAttributeContentInfo
                                    .builder(Resource.CMP_PROFILE, cmpProfile.getUuid())
                                    .connector(oldConnectorUuid)
                                    .operation(AttributeOperation.CERTIFICATE_ISSUE)
                                    .build());
        }

        cmpProfile.setDescription(request.getDescription());
        cmpProfile.setRaProfile(raProfile);
        cmpProfile.setRequestProtectionMethod(request.getRequestProtectionMethod());
        cmpProfile.setResponseProtectionMethod(request.getResponseProtectionMethod());

        UUID certificateAssociationUuid = null;
        ProtocolCertificateAssociations certificateAssociation = null;
        if (request.getCertificateAssociations() != null && !request.getCertificateAssociations().isEmpty()) {
            certificateAssociation = getCertificateAssociation(request, cmpProfile);
            certificateAssociationRepository.save(certificateAssociation);
            certificateAssociationUuid = certificateAssociation.getUuid();
        }

        cmpProfile.setCertificateAssociations(certificateAssociation);
        cmpProfile.setCertificateAssociationsUuid(certificateAssociationUuid);

        cmpProfileRepository.save(cmpProfile);

        CmpProfileDetailDto dto = updateAndMapDtoAttributes(cmpProfile, raProfile,
                request.getIssueCertificateAttributes(), request.getRevokeCertificateAttributes(),
                request.getCustomAttributes());

        logger.info("CMP Profile updated successfully: name={}, uuid={}", cmpProfile.getName(), cmpProfile.getUuid());

        return dto;
    }

    @Override
    @ExternalAuthorization(resource = Resource.CMP_PROFILE, action = ResourceAction.DELETE)
    public void deleteCmpProfile(SecuredUUID cmpProfileUuid) throws NotFoundException, ValidationException {
        CmpProfile cmpProfile = getCmpProfileEntity(cmpProfileUuid);
        deleteCmpProfile(cmpProfile);
    }

    @Override
    @ExternalAuthorization(resource = Resource.CMP_PROFILE, action = ResourceAction.DELETE)
    public List<BulkActionMessageDto> bulkDeleteCmpProfile(List<SecuredUUID> cmpProfileUuids) {
        List<BulkActionMessageDto> messages = new ArrayList<>();
        for (SecuredUUID cmpProfileUuid : cmpProfileUuids) {
            CmpProfile cmpProfile = null;
            try {
                cmpProfile = getCmpProfileEntity(cmpProfileUuid);
                deleteCmpProfile(cmpProfile);
            } catch (Exception e) {
                logger.error(e.getMessage());
                messages
                        .add(BulkActionMessageDto
                                .failure(cmpProfileUuid.toString(), cmpProfile != null ? cmpProfile.getName() : "", e,
                                        "Delete failed"));
            }
        }
        return messages;
    }

    @Override
    @ExternalAuthorization(resource = Resource.CMP_PROFILE, action = ResourceAction.DELETE)
    public List<BulkActionMessageDto> bulkForceRemoveCmpProfiles(List<SecuredUUID> cmpProfileUuids)
            throws ValidationException {
        List<BulkActionMessageDto> messages = new ArrayList<>();
        for (SecuredUUID cmpProfileUuid : cmpProfileUuids) {
            CmpProfile cmpProfile = null;
            try {
                cmpProfile = getCmpProfileEntity(cmpProfileUuid);
                SecuredList<RaProfile> raProfiles = raProfileService
                        .listRaProfilesAssociatedWithCmpProfile(cmpProfile.getUuid().toString(),
                                SecurityFilter.create());
                // CMP Profile only from allowed ones, but that would make the forbidden RA Profiles point to
                // non-existing CMP Profile.
                raProfileService
                        .bulkRemoveAssociatedCmpProfile(raProfiles
                                .getAll()
                                .stream()
                                .map(UniquelyIdentifiedAndAudited::getSecuredParentUuid)
                                .collect(Collectors.toList()));
                deleteCmpProfile(cmpProfile);
            } catch (Exception e) {
                logger.warn(e.getMessage());
                messages
                        .add(BulkActionMessageDto
                                .failure(cmpProfileUuid.toString(), cmpProfile != null ? cmpProfile.getName() : "", e,
                                        "Delete failed"));
            }
        }
        return messages;
    }

    @Override
    @ExternalAuthorization(resource = Resource.CMP_PROFILE, action = ResourceAction.ENABLE)
    public void enableCmpProfile(SecuredUUID cmpProfileUuid) throws NotFoundException {
        changeCmpStatus(cmpProfileUuid, true);
    }

    @Override
    @ExternalAuthorization(resource = Resource.CMP_PROFILE, action = ResourceAction.ENABLE)
    public void bulkEnableCmpProfile(List<SecuredUUID> cmpProfileUuids) {
        for (SecuredUUID cmpProfileUuid : cmpProfileUuids) {
            try {
                changeCmpStatus(cmpProfileUuid, true);
            } catch (NotFoundException e) {
                logger.warn(e.getMessage());
            }
        }
    }

    @Override
    @ExternalAuthorization(resource = Resource.CMP_PROFILE, action = ResourceAction.ENABLE)
    public void disableCmpProfile(SecuredUUID cmpProfileUuid) throws NotFoundException {
        changeCmpStatus(cmpProfileUuid, false);
    }

    @Override
    @ExternalAuthorization(resource = Resource.CMP_PROFILE, action = ResourceAction.ENABLE)
    public void bulkDisableCmpProfile(List<SecuredUUID> cmpProfileUuids) {
        for (SecuredUUID cmpProfileUuid : cmpProfileUuids) {
            try {
                changeCmpStatus(cmpProfileUuid, false);
            } catch (NotFoundException e) {
                logger.warn(e.getMessage());
            }
        }
    }

    @Override
    @ExternalAuthorization(resource = Resource.CMP_PROFILE, action = ResourceAction.UPDATE)
    public void updateRaProfile(SecuredUUID cmpProfileUuid, String raProfileUuid) throws NotFoundException {
        CmpProfile cmpProfile = getCmpProfileEntity(cmpProfileUuid);
        cmpProfile.setRaProfile(getX509RaProfile(raProfileUuid));
        cmpProfileRepository.save(cmpProfile);
    }

    @Override
    @AnyPrincipalEndpoint
    public List<CertificateDto> listCmpSigningCertificates() {
        return certificateService.listCmpSigningCertificates(SecurityFilter.create());
    }

    @Override
    public NameAndUuidDto getResourceObjectInternal(UUID objectUuid) throws NotFoundException {
        return cmpProfileRepository.findResourceObject(objectUuid, CmpProfile_.name);
    }

    @Override
    @ExternalAuthorization(resource = Resource.CMP_PROFILE, action = ResourceAction.DETAIL)
    public NameAndUuidDto getResourceObjectExternal(SecuredUUID objectUuid) throws NotFoundException {
        return cmpProfileRepository.findResourceObject(objectUuid.getValue(), CmpProfile_.name);
    }

    @Override
    @ExternalAuthorization(resource = Resource.CMP_PROFILE, action = ResourceAction.LIST)
    public List<NameAndUuidDto> listResourceObjects(SecurityFilter filter, List<SearchFilterRequestDto> filters,
            PaginationRequestDto pagination) {
        return cmpProfileRepository.listResourceObjects(filter, CmpProfile_.name);
    }

    @Override
    @ExternalAuthorization(resource = Resource.CMP_PROFILE, action = ResourceAction.UPDATE)
    public void evaluatePermissionChain(SecuredUUID uuid) throws NotFoundException {
        getCmpProfileEntity(uuid);
        // Since there are is no parent to the CMP Profile, exclusive parent permission evaluation need not be done
    }

    // -----------------------------------------------------------------------------------------------------------------
    // -----------------------------------------------------------------------------------------------------------------
    // Helper private methods
    // -----------------------------------------------------------------------------------------------------------------
    // -----------------------------------------------------------------------------------------------------------------

    /**
     * Validate the variant configuration for the CMP Profile
     *
     * @param cmpProfile CMP Profile entity
     * @param request CMP Profile request DTO
     * @throws ValidationException When the variant configuration is not valid
     */
    private void validateAndSetVariantConfiguration(CmpProfile cmpProfile, CmpProfileRequestDto request)
            throws ValidationException {
        switch (request.getVariant()) {
            case V2 -> {
                // when the response protection method is shared secret, the request protection method must be shared
                // secret, because they share the same secret and the client must know the secret to decrypt
                // the response
                if (request.getResponseProtectionMethod() == ProtectionMethod.SHARED_SECRET
                        && request.getRequestProtectionMethod() != ProtectionMethod.SHARED_SECRET) {
                    throw new ValidationException(ValidationError
                            .create("Request protection method for the CMPv2 must be "
                                    + ProtectionMethod.SHARED_SECRET.getCode())
                            + " when response protection method is " + ProtectionMethod.SHARED_SECRET.getCode());
                }
                // when the request protection method is signature, the response protection method must be signature
                // because the client does not have knowledge of the shared secret
                if (request.getRequestProtectionMethod() == ProtectionMethod.SIGNATURE
                        && request.getResponseProtectionMethod() != ProtectionMethod.SIGNATURE) {
                    throw new ValidationException(ValidationError
                            .create("Response protection method for the CMPv2 must be "
                                    + ProtectionMethod.SIGNATURE.getCode())
                            + " when request protection method is " + ProtectionMethod.SIGNATURE.getCode());
                }
                cmpProfile.setVariant(CmpProfileVariant.V2);
            }
            case V2_3GPP -> {
                if (request.getRequestProtectionMethod() != ProtectionMethod.SIGNATURE) {
                    throw new ValidationException(ValidationError
                            .create("Request protection method for the 3GPP CMP request must be "
                                    + ProtectionMethod.SIGNATURE.getCode()));
                }
                if (request.getResponseProtectionMethod() != ProtectionMethod.SIGNATURE) {
                    throw new ValidationException(ValidationError
                            .create("Response protection method for the 3GPP CMP response must be "
                                    + ProtectionMethod.SIGNATURE.getCode()));
                }
                cmpProfile.setVariant(CmpProfileVariant.V2_3GPP);
            }
            case V3 -> throw new ValidationException(ValidationError.create("CMPv3 is not supported yet"));
            default ->
                throw new ValidationException(ValidationError.create("Variant for the CMP Profile not supported"));
        }
    }

    /**
     * Validate and set the protection methods for the CMP Profile
     *
     * @param cmpProfile CMP Profile entity
     * @param request CMP Profile request DTO
     * @throws NotFoundException When the certificate for signature response protection is not found
     */
    private void validateAndSetProtectionMethods(CmpProfile cmpProfile, CmpProfileRequestDto request)
            throws NotFoundException {
        // Registration rules were validated ahead of variant validation; here only the secret is cleared.
        boolean registrationMode = cmpProfile.getChallengeSource() == ProtocolChallengeSource.CERTIFICATE_REGISTRATION;

        // validate and set request protection method
        switch (request.getRequestProtectionMethod()) {
            // In registration mode the per-registration challenge is the MAC secret; a stored profile secret
            // must not survive as a latent second credential.
            case SHARED_SECRET -> {
                if (registrationMode) {
                    cmpProfile.setSharedSecret(null);
                } else {
                    applySharedSecret(cmpProfile, request);
                }
            }
            case SIGNATURE -> cmpProfile.setSharedSecret(null);
            default -> throw new ValidationException(
                    ValidationError.create("Protection method for the CMP request not supported"));
        }

        // validate and set response protection method
        switch (request.getResponseProtectionMethod()) {
            case SHARED_SECRET -> cmpProfile.setSigningCertificateUuid(null);
            case SIGNATURE -> {
                if (request.getSigningCertificateUuid() == null || request.getSigningCertificateUuid().isEmpty()) {
                    throw new ValidationException(ValidationError.create("Signing certificate cannot be empty"));
                }
                Certificate certificate = certificateService
                        .getCertificateEntity(SecuredUUID.fromString(request.getSigningCertificateUuid()));
                if (!CertificateEligibilityUtil.isCertificateCmpAcceptable(certificate)) {
                    throw new ValidationException(
                            ValidationError.create("Signing certificate cannot be used for CMP Profile"));
                }
                cmpProfile.setSigningCertificateUuid(UUID.fromString(request.getSigningCertificateUuid()));
            }
            default -> throw new ValidationException(
                    ValidationError.create("Protection method for the CMP response not supported"));
        }
    }

    /**
     * Rules of the certificate-registration challenge source: the per-registration challenge is the MAC key, so the
     * profile stores no shared secret; MAC/shared-secret request protection exists only on the V2 variant (V2_3GPP
     * forces signature both ways, V3 is unsupported), so registration mode requires V2 and shared-secret request
     * protection.
     */
    private static void validateRegistrationChallengeSource(CmpProfileRequestDto request) {
        if (request.getVariant() != CmpProfileVariant.V2) {
            throw new ValidationException(
                    ValidationError.create("Certificate registration challenge source requires the CMP v2 variant"));
        }
        if (request.getRequestProtectionMethod() != ProtectionMethod.SHARED_SECRET) {
            throw new ValidationException(ValidationError
                    .create("Certificate registration challenge source requires shared-secret request protection"));
        }
        if (request.getSharedSecret() != null && !request.getSharedSecret().isBlank()) {
            throw new ValidationException(ValidationError
                    .create("A shared secret cannot be configured when the challenge source is certificate registration"));
        }
    }

    /**
     * Applies the write-only shared secret when the request protection method is shared secret. The edit form does not
     * prefill the stored secret, so a blank or omitted value keeps the stored one; a non-blank value replaces it.
     * Rejected only when there is nothing to keep — on create, or on edit of a profile without a stored secret.
     */
    private static void applySharedSecret(CmpProfile cmpProfile, CmpProfileRequestDto request) {
        boolean valueProvided = request.getSharedSecret() != null && !request.getSharedSecret().isBlank();
        if (valueProvided) {
            cmpProfile.setSharedSecret(request.getSharedSecret());
        } else if (cmpProfile.getSharedSecret() == null || cmpProfile.getSharedSecret().isBlank()) {
            throw new ValidationException(ValidationError
                    .create("Shared secret is required when request protection method is "
                            + ProtectionMethod.SHARED_SECRET.getCode()));
        }
    }

    /**
     * Get the RA Profile entity from the provided RA Profile UUID, if available
     *
     * @param request CMP Profile request DTO
     * @return RA Profile entity
     * @throws ConnectorException When the RA Profile is not found, or connector is not available
     * @throws AttributeException When the attributes are not valid
     */
    private RaProfile getProvidedRaProfile(CmpProfileRequestDto request)
            throws AttributeException, ConnectorException, NotFoundException {
        // check if RA Profile is provided
        RaProfile raProfile = null;
        if (request.getRaProfileUuid() != null && !request.getRaProfileUuid().isEmpty()) {
            raProfile = getX509RaProfile(request.getRaProfileUuid());
            validateConnectorAttributes(raProfile, request.getIssueCertificateAttributes(),
                    request.getRevokeCertificateAttributes());
        }
        return raProfile;
    }

    private CmpProfileDetailDto mapToDetailDto(CmpProfile cmpProfile) {
        CmpProfileDetailDto dto = cmpProfile.mapToDetailDto();
        dto
                .setCustomAttributes(
                        attributeEngine.getObjectCustomAttributesContent(Resource.CMP_PROFILE, cmpProfile.getUuid()));
        UUID raProfileConnectorUuid = connectorUuid(cmpProfile.getRaProfile());
        if (raProfileConnectorUuid != null) {
            dto
                    .setIssueCertificateAttributes(attributeEngine
                            .getObjectDataAttributesContent(ObjectAttributeContentInfo
                                    .builder(Resource.CMP_PROFILE, cmpProfile.getUuid())
                                    .connector(raProfileConnectorUuid)
                                    .operation(AttributeOperation.CERTIFICATE_ISSUE)
                                    .build()));
            dto
                    .setRevokeCertificateAttributes(attributeEngine
                            .getObjectDataAttributesContent(ObjectAttributeContentInfo
                                    .builder(Resource.CMP_PROFILE, cmpProfile.getUuid())
                                    .connector(raProfileConnectorUuid)
                                    .operation(AttributeOperation.CERTIFICATE_REVOKE)
                                    .build()));
        }

        if (cmpProfile.getCertificateAssociations() != null) {
            dto
                    .setCertificateAssociations(cmpProfile
                            .getCertificateAssociations()
                            .mapToDto((attributeType, connectorUuid, requestAttributes) -> attributeEngine
                                    .loadResponseAttributes(attributeType, connectorUuid, requestAttributes)));
        }

        return dto;
    }

    private CmpProfileDetailDto updateAndMapDtoAttributes(CmpProfile cmpProfile, RaProfile raProfile,
            List<RequestAttribute> issueCertificateAttributes, List<RequestAttribute> revokeCertificateAttributes,
            List<RequestAttribute> customAttributes) throws NotFoundException, AttributeException {
        CmpProfileDetailDto dto = cmpProfile.mapToDetailDto();
        dto
                .setCustomAttributes(attributeEngine
                        .updateObjectCustomAttributesContent(Resource.CMP_PROFILE, cmpProfile.getUuid(),
                                customAttributes));
        UUID raProfileConnectorUuid = connectorUuid(raProfile);
        if (raProfileConnectorUuid != null) {
            dto
                    .setIssueCertificateAttributes(attributeEngine
                            .updateObjectDataAttributesContent(ObjectAttributeContentInfo
                                    .builder(Resource.CMP_PROFILE, cmpProfile.getUuid())
                                    .connector(raProfileConnectorUuid)
                                    .operation(AttributeOperation.CERTIFICATE_ISSUE)
                                    .build(), issueCertificateAttributes));
            dto
                    .setRevokeCertificateAttributes(attributeEngine
                            .updateObjectDataAttributesContent(ObjectAttributeContentInfo
                                    .builder(Resource.CMP_PROFILE, cmpProfile.getUuid())
                                    .connector(raProfileConnectorUuid)
                                    .operation(AttributeOperation.CERTIFICATE_REVOKE)
                                    .build(), revokeCertificateAttributes));
        }

        if (cmpProfile.getCertificateAssociations() != null) {
            dto
                    .setCertificateAssociations(cmpProfile
                            .getCertificateAssociations()
                            .mapToDto((attributeType, connectorUuid, requestAttributes) -> attributeEngine
                                    .loadResponseAttributes(attributeType, connectorUuid, requestAttributes)));
        }

        return dto;
    }

    private CmpProfile getCmpProfileEntity(SecuredUUID cmpProfileUuid) throws NotFoundException {
        return cmpProfileRepository
                .findByUuid(cmpProfileUuid)
                .orElseThrow(() -> new NotFoundException(CmpProfile.class, cmpProfileUuid));
    }

    private RaProfile getX509RaProfile(String raProfileUuid) throws NotFoundException {
        RaProfile raProfile = raProfileService.getRaProfileEntity(SecuredUUID.fromString(raProfileUuid));
        authorityCertificateTypes.requireX509ForProtocol(raProfile);
        return raProfile;
    }

    private void deleteCmpProfile(CmpProfile cmpProfile) {
        SecuredList<RaProfile> raProfiles = raProfileService
                .listRaProfilesAssociatedWithCmpProfile(cmpProfile.getUuid().toString(), SecurityFilter.create());
        if (!raProfiles.isEmpty()) {
            throw new ValidationException(ValidationError
                    .create(String
                            .format("Cannot remove as there are associated RA Profiles (%d): %s", raProfiles.size(),
                                    raProfiles
                                            .getAllowed()
                                            .stream()
                                            .map(RaProfile::getName)
                                            .collect(Collectors.joining(",")))));
        } else {
            attributeEngine.deleteObjectAttributeContent(Resource.CMP_PROFILE, cmpProfile.getUuid());
            commentService.removeObjectComments(Resource.CMP_PROFILE, cmpProfile.getUuid());
            cmpProfileRepository.delete(cmpProfile);
        }
    }

    private void changeCmpStatus(SecuredUUID cmpProfileUuid, boolean enabled) throws NotFoundException {
        CmpProfile cmpProfile = getCmpProfileEntity(cmpProfileUuid);
        cmpProfile.setEnabled(enabled);
        cmpProfileRepository.save(cmpProfile);
    }

    @Autowired
    public void setAuthorityCertificateTypes(AuthorityCertificateTypes authorityCertificateTypes) {
        this.authorityCertificateTypes = authorityCertificateTypes;
    }

    /**
     * Without a connector on the RA Profile's authority there is nothing to check the attributes against, so such an RA
     * Profile can be the default only without them.
     */
    private void validateConnectorAttributes(RaProfile raProfile, List<RequestAttribute> issueAttributes,
            List<RequestAttribute> revokeAttributes) throws ConnectorException, AttributeException, NotFoundException {
        if (connectorUuid(raProfile) != null) {
            extendedAttributeService.mergeAndValidateIssueAttributes(raProfile, issueAttributes);
            extendedAttributeService.mergeAndValidateRevokeAttributes(raProfile, revokeAttributes);
        } else if (!CollectionUtils.isEmpty(issueAttributes) || !CollectionUtils.isEmpty(revokeAttributes)) {
            throw new ValidationException(ValidationError
                    .create("Issue and revoke certificate attributes need an RA Profile whose authority has a connector"));
        }
    }

    private static UUID connectorUuid(RaProfile raProfile) {
        if (raProfile == null || raProfile.getAuthorityInstanceReference() == null) {
            return null;
        }
        return raProfile.getAuthorityInstanceReference().getConnectorUuid();
    }
}
