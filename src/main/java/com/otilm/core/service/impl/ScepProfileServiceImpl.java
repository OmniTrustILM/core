package com.otilm.core.service.impl;

import com.otilm.api.exception.AlreadyExistException;
import com.otilm.api.exception.AttributeException;
import com.otilm.api.exception.ConnectorException;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.exception.ValidationError;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.client.attribute.RequestAttribute;
import com.otilm.api.model.client.certificate.SearchFilterRequestDto;
import com.otilm.api.model.client.scep.BaseScepProfileRequestDto;
import com.otilm.api.model.client.scep.ScepProfileEditRequestDto;
import com.otilm.api.model.client.scep.ScepProfileRequestDto;
import com.otilm.api.model.common.BulkActionMessageDto;
import com.otilm.api.model.common.NameAndUuidDto;
import com.otilm.api.model.common.attribute.common.AttributeType;
import com.otilm.api.model.common.enums.cryptography.KeyAlgorithm;
import com.otilm.api.model.common.enums.cryptography.KeyType;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.certificate.CertificateDto;
import com.otilm.api.model.core.protocol.ProtocolChallengeSource;
import com.otilm.api.model.core.scep.ScepProfileDetailDto;
import com.otilm.api.model.core.scep.ScepProfileDto;
import com.otilm.api.model.core.scheduler.PaginationRequestDto;
import com.otilm.core.attribute.engine.AttributeEngine;
import com.otilm.core.attribute.engine.AttributeOperation;
import com.otilm.core.attribute.engine.records.ObjectAttributeContentInfo;
import com.otilm.core.certificate.type.AuthorityCertificateTypes;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.entity.ProtocolCertificateAssociations;
import com.otilm.core.dao.entity.RaProfile;
import com.otilm.core.dao.entity.UniquelyIdentifiedAndAudited;
import com.otilm.core.dao.entity.scep.ScepProfile;
import com.otilm.core.dao.entity.scep.ScepProfile_;
import com.otilm.core.dao.repository.CertificateRepository;
import com.otilm.core.dao.repository.ProtocolCertificateAssociationsRepository;
import com.otilm.core.dao.repository.scep.ScepProfileRepository;
import com.otilm.core.model.auth.ResourceAction;
import com.otilm.core.security.authz.AnyPrincipalEndpoint;
import com.otilm.core.security.authz.ExternalAuthorization;
import com.otilm.core.security.authz.SecuredUUID;
import com.otilm.core.security.authz.SecurityFilter;
import com.otilm.core.security.authz.SecurityResourceFilter;
import com.otilm.core.service.CertificateInternalService;
import com.otilm.core.service.CommentInternalService;
import com.otilm.core.service.RaProfileInternalService;
import com.otilm.core.service.ScepProfileExternalService;
import com.otilm.core.service.ScepProfileInternalService;
import com.otilm.core.service.model.SecuredList;
import com.otilm.core.service.v2.ExtendedAttributeService;
import com.otilm.core.util.CertificateEligibilityUtil;
import com.otilm.core.util.ValidatorUtil;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.stream.Collectors;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service(Resource.Codes.SCEP_PROFILE)
@Transactional
public class ScepProfileServiceImpl implements ScepProfileExternalService, ScepProfileInternalService {

    private static final Logger logger = LoggerFactory.getLogger(ScepProfileServiceImpl.class);
    private final ScepProfileRepository scepProfileRepository;
    private RaProfileInternalService raProfileService;
    private AuthorityCertificateTypes authorityCertificateTypes;
    private ExtendedAttributeService extendedAttributeService;
    private CertificateInternalService certificateService;
    private AttributeEngine attributeEngine;
    private ProtocolCertificateAssociationsRepository certificateAssociationRepository;
    private CertificateRepository certificateRepository;

    private CommentInternalService commentService;

    @Autowired
    public void setCommentService(CommentInternalService commentService) {
        this.commentService = commentService;
    }

    @Autowired
    public void setCertificateRepository(CertificateRepository certificateRepository) {
        this.certificateRepository = certificateRepository;
    }

    @Autowired
    public void setCertificateAssociationRepository(
            ProtocolCertificateAssociationsRepository certificateAssociationRepository) {
        this.certificateAssociationRepository = certificateAssociationRepository;
    }

    @Autowired
    public ScepProfileServiceImpl(ScepProfileRepository scepProfileRepository) {
        this.scepProfileRepository = scepProfileRepository;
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

    @Override
    @ExternalAuthorization(resource = Resource.SCEP_PROFILE, action = ResourceAction.LIST)
    public List<ScepProfileDto> listScepProfile(SecurityFilter filter) {
        logger.debug("Getting all the SCEP Profiles available in the database");
        return scepProfileRepository
                .findUsingSecurityFilter(filter)
                .stream()
                .map(ScepProfile::mapToDto)
                .collect(Collectors.toList());
    }

    @Override
    @ExternalAuthorization(resource = Resource.SCEP_PROFILE, action = ResourceAction.DETAIL)
    public ScepProfileDetailDto getScepProfile(SecuredUUID uuid) throws NotFoundException {
        logger.info("Requesting the details for the SCEP Profile with uuid {}", uuid);
        ScepProfile scepProfile = getScepProfileEntity(uuid);

        return mapToDetailDto(scepProfile);
    }

    @Override
    @ExternalAuthorization(resource = Resource.SCEP_PROFILE, action = ResourceAction.CREATE)
    public ScepProfileDetailDto createScepProfile(ScepProfileRequestDto request) throws AlreadyExistException,
            ValidationException, ConnectorException, AttributeException, NotFoundException {
        if (request.getName() == null || request.getName().isEmpty()) {
            throw new ValidationException(ValidationError.create("Name cannot be empty"));
        }
        if (ValidatorUtil.containsUnreservedCharacters(request.getName())) {
            throw new ValidationException(ValidationError
                    .create("Name can contain only unreserved URI characters (alphanumeric, hyphen, period, underscore, and tilde)"));
        }
        if (scepProfileRepository.existsByName(request.getName())) {
            throw new AlreadyExistException("SCEP Profile with same name already exists");
        }
        if (request.getCaCertificateUuid() == null || request.getCaCertificateUuid().isEmpty()) {
            throw new ValidationException(ValidationError.create("CA Certificate cannot be empty"));
        }

        boolean intuneEnabled = Boolean.TRUE.equals(request.getEnableIntune());
        Certificate certificate = certificateService
                .getCertificateEntity(SecuredUUID.fromString(request.getCaCertificateUuid()));
        if (!CertificateEligibilityUtil.isCertificateScepCaCertAcceptable(certificate, intuneEnabled)) {
            throw new ValidationException(
                    ValidationError.create("CA Certificate is not acceptable as SCEP CA certificate for this profile"));
        }

        if (request.getChallengeSource() == ProtocolChallengeSource.CERTIFICATE_REGISTRATION) {
            validateRegistrationChallengeSource(request, intuneEnabled, certificate);
        }

        if (intuneEnabled && (request.getIntuneTenant() == null || request.getIntuneTenant().isBlank()
                || request.getIntuneApplicationId() == null || request.getIntuneApplicationId().isBlank()
                || !isIntuneKeyProvided(request))) {
            throw new ValidationException(ValidationError
                    .create("Invalid Intune configuration. Intune tenant, application ID and application key are required when Intune is enabled"));
        }

        RaProfile raProfile = null;
        attributeEngine.validateCustomAttributesContent(Resource.SCEP_PROFILE, request.getCustomAttributes());
        if (request.getRaProfileUuid() != null && !request.getRaProfileUuid().isEmpty()) {
            raProfile = getX509RaProfile(request.getRaProfileUuid());

            extendedAttributeService
                    .mergeAndValidateIssueAttributes(raProfile, request.getIssueCertificateAttributes());
        }

        logger.info("Creating a new SCEP Profile");

        ScepProfile scepProfile = new ScepProfile();
        scepProfile.setEnabled(false);
        scepProfile.setName(request.getName());
        scepProfile.setDescription(request.getDescription());
        // The value 0 will be considered as half life of the certificate for SCEP protocol
        scepProfile.setRenewalThreshold(request.getRenewalThreshold());
        scepProfile.setIncludeCaCertificateChain(request.isIncludeCaCertificateChain());
        scepProfile.setIncludeCaCertificate(request.isIncludeCaCertificate());
        // An absent challengeSource keeps the entity's PROTOCOL_DEFAULT initializer.
        if (request.getChallengeSource() != null) {
            scepProfile.setChallengeSource(request.getChallengeSource());
        }
        if (request.getChallengeSource() != ProtocolChallengeSource.CERTIFICATE_REGISTRATION) {
            applyChallengePassword(scepProfile, request);
        }
        scepProfile.setRequireManualApproval(false);
        scepProfile.setCaCertificateUuid(UUID.fromString(request.getCaCertificateUuid()));
        applyIntuneConfig(scepProfile, request, intuneEnabled);
        scepProfile.setRaProfile(raProfile);

        if (request.getCertificateAssociations() != null && !request.getCertificateAssociations().isEmpty()) {
            ProtocolCertificateAssociations certificateAssociation = new ProtocolCertificateAssociations();
            certificateAssociation.setOwnerUuid(request.getCertificateAssociations().getOwnerUuid());
            certificateAssociation.setGroupUuids(request.getCertificateAssociations().getGroupUuids());
            certificateAssociation.setCustomAttributes(request.getCertificateAssociations().getCustomAttributes());
            certificateAssociationRepository.save(certificateAssociation);
            scepProfile.setCertificateAssociations(certificateAssociation);
            scepProfile.setCertificateAssociationsUuid(certificateAssociation.getUuid());
        }

        scepProfile = scepProfileRepository.save(scepProfile);

        return updateAndMapDtoAttributes(scepProfile, raProfile, request.getIssueCertificateAttributes(),
                request.getCustomAttributes(), attributeEngine.loadCustomAttributesSecurityResourceFilter());
    }

    @Override
    @ExternalAuthorization(resource = Resource.SCEP_PROFILE, action = ResourceAction.UPDATE)
    public ScepProfileDetailDto editScepProfile(SecuredUUID uuid, ScepProfileEditRequestDto request)
            throws ConnectorException, AttributeException, NotFoundException {
        if (request.getCaCertificateUuid() == null || request.getCaCertificateUuid().isEmpty()) {
            throw new ValidationException(ValidationError.create("CA Certificate cannot be empty"));
        }

        // Before any lock: the permission lookup may call out, and the attribute merge below locks
        SecurityResourceFilter customAttributesFilter = attributeEngine.loadCustomAttributesSecurityResourceFilter();
        boolean intuneEnabled = Boolean.TRUE.equals(request.getEnableIntune());
        Certificate certificate = certificateService
                .getCertificateEntity(SecuredUUID.fromString(request.getCaCertificateUuid()));
        if (!CertificateEligibilityUtil.isCertificateScepCaCertAcceptable(certificate, intuneEnabled)) {
            throw new ValidationException(
                    ValidationError.create("CA Certificate is not acceptable as SCEP CA certificate for this profile"));
        }
        ScepProfile scepProfile = getScepProfileEntity(uuid);

        // An absent challengeSource keeps the stored value — collapsing it would silently flip
        // registration-mode profiles back to the password regime for clients omitting the field.
        ProtocolChallengeSource challengeSource = request.getChallengeSource() != null
                ? request.getChallengeSource()
                : scepProfile.getChallengeSource();
        if (challengeSource == ProtocolChallengeSource.CERTIFICATE_REGISTRATION) {
            validateRegistrationChallengeSource(request, intuneEnabled, certificate);
        }

        // The Intune application key is write-only: when Intune stays enabled and the request omits the key,
        // keep the stored one (the form does not prefill it). Requiring re-entry otherwise would 422 or wipe it.
        if (intuneEnabled && (request.getIntuneTenant() == null || request.getIntuneTenant().isBlank()
                || request.getIntuneApplicationId() == null || request.getIntuneApplicationId().isBlank()
                || (!isIntuneKeyProvided(request) && scepProfile.getIntuneApplicationKey() == null))) {
            throw new ValidationException(ValidationError
                    .create("Invalid Intune configuration. Intune tenant, application ID and application key are required when Intune is enabled (the application key may be omitted only if one is already stored)"));
        }

        attributeEngine.validateCustomAttributesContent(Resource.SCEP_PROFILE, request.getCustomAttributes());

        RaProfile raProfile = null;
        if (request.getRaProfileUuid() != null) {
            raProfile = getX509RaProfile(request.getRaProfileUuid());
            extendedAttributeService
                    .mergeAndValidateIssueAttributes(raProfile, request.getIssueCertificateAttributes());
        }
        // After the connector calls and before the profile row is written, which a deletion of the certificate clears
        // under its lock
        if (certificateRepository.lockAsReferenced(certificate.getUuid()).isEmpty()) {
            throw new NotFoundException(Certificate.class, certificate.getUuid());
        }

        scepProfile.setRequireManualApproval(false);
        scepProfile.setIncludeCaCertificate(request.isIncludeCaCertificate());
        scepProfile.setIncludeCaCertificateChain(request.isIncludeCaCertificateChain());
        if (request.getRenewalThreshold() != null) {
            scepProfile.setRenewalThreshold(request.getRenewalThreshold());
        }
        scepProfile.setChallengeSource(challengeSource);
        if (challengeSource == ProtocolChallengeSource.CERTIFICATE_REGISTRATION) {
            // The registration challenge lives on each certificate registration; a leftover profile
            // password must not survive the switch as a latent second credential.
            scepProfile.setChallengePassword(null);
        } else {
            applyChallengePassword(scepProfile, request);
        }

        // delete old connector data attributes content
        UUID oldConnectorUuid = scepProfile.getRaProfile() == null
                ? null
                : scepProfile.getRaProfile().getAuthorityInstanceReference().getConnectorUuid();
        if (oldConnectorUuid != null) {
            attributeEngine
                    .deleteOperationObjectAttributesContent(AttributeType.DATA,
                            ObjectAttributeContentInfo
                                    .builder(Resource.SCEP_PROFILE, scepProfile.getUuid())
                                    .connector(oldConnectorUuid)
                                    .operation(AttributeOperation.CERTIFICATE_ISSUE)
                                    .build());
        }

        scepProfile.setRaProfile(raProfile);
        scepProfile.setDescription(request.getDescription());
        scepProfile.setCaCertificateUuid(UUID.fromString(request.getCaCertificateUuid()));
        applyIntuneConfig(scepProfile, request, intuneEnabled);

        UUID certificateAssociationUuid = null;
        ProtocolCertificateAssociations certificateAssociation = null;
        if (request.getCertificateAssociations() != null && !request.getCertificateAssociations().isEmpty()) {
            certificateAssociation = getCertificateAssociation(request, scepProfile);
            certificateAssociationRepository.save(certificateAssociation);
            certificateAssociationUuid = certificateAssociation.getUuid();
        }

        scepProfile.setCertificateAssociations(certificateAssociation);
        scepProfile.setCertificateAssociationsUuid(certificateAssociationUuid);

        scepProfile = scepProfileRepository.save(scepProfile);

        return updateAndMapDtoAttributes(scepProfile, raProfile, request.getIssueCertificateAttributes(),
                request.getCustomAttributes(), customAttributesFilter);
    }

    private ScepProfileDetailDto mapToDetailDto(ScepProfile scepProfile) {
        ScepProfileDetailDto dto = scepProfile.mapToDetailDto();
        dto
                .setCustomAttributes(
                        attributeEngine.getObjectCustomAttributesContent(Resource.SCEP_PROFILE, scepProfile.getUuid()));
        if (scepProfile.getRaProfile() != null) {
            dto
                    .setIssueCertificateAttributes(attributeEngine
                            .getObjectDataAttributesContent(ObjectAttributeContentInfo
                                    .builder(Resource.SCEP_PROFILE, scepProfile.getUuid())
                                    .connector(scepProfile
                                            .getRaProfile()
                                            .getAuthorityInstanceReference()
                                            .getConnectorUuid())
                                    .operation(AttributeOperation.CERTIFICATE_ISSUE)
                                    .build()));
        }
        if (scepProfile.getCertificateAssociations() != null) {
            dto
                    .setCertificateAssociations(scepProfile
                            .getCertificateAssociations()
                            .mapToDto((attributeType, connectorUuid, requestAttributes) -> attributeEngine
                                    .loadResponseAttributes(attributeType, connectorUuid, requestAttributes)));
        }
        return dto;
    }

    private ScepProfileDetailDto updateAndMapDtoAttributes(ScepProfile scepProfile, RaProfile raProfile,
            List<RequestAttribute> issueCertificateAttributes, List<RequestAttribute> customAttributes,
            SecurityResourceFilter customAttributesFilter) throws NotFoundException, AttributeException {
        ScepProfileDetailDto dto = scepProfile.mapToDetailDto();
        dto
                .setCustomAttributes(attributeEngine
                        .updateObjectCustomAttributesContent(Resource.SCEP_PROFILE, scepProfile.getUuid(),
                                customAttributes, customAttributesFilter));
        if (raProfile != null) {
            dto
                    .setIssueCertificateAttributes(attributeEngine
                            .updateObjectDataAttributesContent(ObjectAttributeContentInfo
                                    .builder(Resource.SCEP_PROFILE, scepProfile.getUuid())
                                    .connector(raProfile.getAuthorityInstanceReference().getConnectorUuid())
                                    .operation(AttributeOperation.CERTIFICATE_ISSUE)
                                    .build(), issueCertificateAttributes));
        }
        if (scepProfile.getCertificateAssociations() != null) {
            dto
                    .setCertificateAssociations(scepProfile
                            .getCertificateAssociations()
                            .mapToDto((attributeType, connectorUuid, requestAttributes) -> attributeEngine
                                    .loadResponseAttributes(attributeType, connectorUuid, requestAttributes)));
        }

        return dto;
    }

    /**
     * Persists the Intune sub-config, shared by create and edit. When Intune is enabled the tenant and application id
     * are set from the request and the application key is treated as a write-only secret — kept as stored when the
     * request omits it (blank on a fresh entity means no key). When Intune is disabled the whole sub-config is cleared
     * so no stale secret lingers or is silently reused on re-enable.
     */
    private void applyIntuneConfig(ScepProfile scepProfile, BaseScepProfileRequestDto request, boolean intuneEnabled) {
        scepProfile.setIntuneEnabled(intuneEnabled);
        if (intuneEnabled) {
            scepProfile.setIntuneTenant(request.getIntuneTenant());
            scepProfile.setIntuneApplicationId(request.getIntuneApplicationId());
            if (isIntuneKeyProvided(request)) {
                scepProfile.setIntuneApplicationKey(request.getIntuneApplicationKey());
            }
        } else {
            scepProfile.setIntuneTenant(null);
            scepProfile.setIntuneApplicationId(null);
            scepProfile.setIntuneApplicationKey(null);
        }
    }

    private static boolean isIntuneKeyProvided(BaseScepProfileRequestDto request) {
        return request.getIntuneApplicationKey() != null && !request.getIntuneApplicationKey().isBlank();
    }

    /**
     * Rules of the certificate-registration challenge source: each registration carries its own challenge, so a profile
     * password is forbidden; Intune validates challenges in its own regime; and the CA certificate must hold an RSA
     * decryption key, because without a shared password the platform can only decrypt requests enveloped via RSA key
     * transport.
     */
    private static void validateRegistrationChallengeSource(BaseScepProfileRequestDto request, boolean intuneEnabled,
            Certificate caCertificate) {
        if (Boolean.TRUE.equals(request.getEnableChallengePassword())
                || (request.getChallengePassword() != null && !request.getChallengePassword().isBlank())) {
            throw new ValidationException(ValidationError
                    .create("A challenge password cannot be configured when the challenge source is certificate registration"));
        }
        if (intuneEnabled) {
            throw new ValidationException(
                    ValidationError.create("Intune requires the profile challenge password as the challenge source"));
        }
        if (!hasRsaDecryptionKey(caCertificate)) {
            throw new ValidationException(ValidationError
                    .create("Certificate registration challenge source requires an RSA CA certificate; requests enveloped to a non-RSA CA key need a shared challenge password to decrypt"));
        }
    }

    private static boolean hasRsaDecryptionKey(Certificate caCertificate) {
        return caCertificate.getKey() != null && caCertificate
                .getKey()
                .getItems()
                .stream()
                .anyMatch(item -> item.getType() == KeyType.PRIVATE_KEY && item.getKeyAlgorithm() == KeyAlgorithm.RSA);
    }

    /**
     * Applies the write-only challenge password according to the tri-state {@code enableChallengePassword} toggle. The
     * toggle MUST be treated as keep-when-null: an absent toggle (legacy clients, or clients that do not send the
     * field) must never wipe a stored password. Do NOT collapse it with {@code Boolean.TRUE.equals(...)} the way
     * {@code enableIntune} is handled — that would turn a missing toggle into {@code false} and silently clear the
     * stored secret.
     *
     * <ul>
     * <li>toggle {@code null} — set when a value is supplied, otherwise leave the entity untouched (keep on edit, no
     * password on create).</li>
     * <li>toggle {@code false} — clear the challenge password.</li>
     * <li>toggle {@code true} + non-blank value — set the new password.</li>
     * <li>toggle {@code true} + blank value — keep the stored password, or reject when none is stored.</li>
     * </ul>
     */
    private void applyChallengePassword(ScepProfile scepProfile, BaseScepProfileRequestDto request) {
        Boolean enable = request.getEnableChallengePassword();
        boolean valueProvided = request.getChallengePassword() != null && !request.getChallengePassword().isBlank();

        if (enable == null) {
            if (valueProvided) {
                scepProfile.setChallengePassword(request.getChallengePassword());
            }
            return;
        }
        if (!enable) {
            scepProfile.setChallengePassword(null);
            return;
        }
        if (valueProvided) {
            scepProfile.setChallengePassword(request.getChallengePassword());
        } else if (scepProfile.getChallengePassword() == null) {
            throw new ValidationException(ValidationError
                    .create("Challenge password is required when challenge password protection is enabled"));
        }
    }

    private static ProtocolCertificateAssociations getCertificateAssociation(ScepProfileEditRequestDto request,
            ScepProfile scepProfile) {
        ProtocolCertificateAssociations certificateAssociation = scepProfile.getCertificateAssociations();
        if (certificateAssociation == null) {
            certificateAssociation = new ProtocolCertificateAssociations();
        }
        certificateAssociation.setOwnerUuid(request.getCertificateAssociations().getOwnerUuid());
        certificateAssociation.setGroupUuids(request.getCertificateAssociations().getGroupUuids());
        certificateAssociation.setCustomAttributes(request.getCertificateAssociations().getCustomAttributes());
        return certificateAssociation;
    }

    @Override
    @ExternalAuthorization(resource = Resource.SCEP_PROFILE, action = ResourceAction.DELETE)
    public void deleteScepProfile(SecuredUUID uuid) throws NotFoundException, ValidationException {
        ScepProfile scepProfile = getScepProfileEntity(uuid);
        deleteScepProfile(scepProfile);
    }

    @Override
    @ExternalAuthorization(resource = Resource.SCEP_PROFILE, action = ResourceAction.ENABLE)
    public void enableScepProfile(SecuredUUID uuid) throws NotFoundException {
        enable(uuid);
    }

    @Override
    @ExternalAuthorization(resource = Resource.SCEP_PROFILE, action = ResourceAction.ENABLE)
    public void disableScepProfile(SecuredUUID uuid) throws NotFoundException {
        disable(uuid);
    }

    @Override
    @ExternalAuthorization(resource = Resource.SCEP_PROFILE, action = ResourceAction.ENABLE)
    public void bulkEnableScepProfile(List<SecuredUUID> uuids) {
        for (SecuredUUID uuid : uuids) {
            try {
                enable(uuid);
            } catch (NotFoundException e) {
                logger.warn(e.getMessage());
            }
        }
    }

    @Override
    @ExternalAuthorization(resource = Resource.SCEP_PROFILE, action = ResourceAction.ENABLE)
    public void bulkDisableScepProfile(List<SecuredUUID> uuids) {
        for (SecuredUUID uuid : uuids) {
            try {
                disable(uuid);
            } catch (NotFoundException e) {
                logger.warn(e.getMessage());
            }
        }
    }

    @Override
    @ExternalAuthorization(resource = Resource.SCEP_PROFILE, action = ResourceAction.DELETE)
    public List<BulkActionMessageDto> bulkDeleteScepProfile(List<SecuredUUID> uuids) {
        List<BulkActionMessageDto> messages = new ArrayList<>();
        for (SecuredUUID uuid : uuids) {
            ScepProfile scepProfile = null;
            try {
                scepProfile = getScepProfileEntity(uuid);
                deleteScepProfile(scepProfile);
            } catch (Exception e) {
                logger.error(e.getMessage());
                messages
                        .add(BulkActionMessageDto
                                .failure(uuid.toString(), scepProfile != null ? scepProfile.getName() : "", e,
                                        "Delete failed"));
            }
        }
        return messages;
    }

    @Override
    @ExternalAuthorization(resource = Resource.SCEP_PROFILE, action = ResourceAction.UPDATE)
    public void updateRaProfile(SecuredUUID uuid, String raProfileUuid) throws NotFoundException {
        ScepProfile scepProfile = getScepProfileEntity(uuid);
        scepProfile.setRaProfile(getX509RaProfile(raProfileUuid));
        scepProfileRepository.save(scepProfile);
    }

    @Override
    @ExternalAuthorization(resource = Resource.SCEP_PROFILE, action = ResourceAction.DELETE)
    public List<BulkActionMessageDto> bulkForceRemoveScepProfiles(List<SecuredUUID> uuids) {
        List<BulkActionMessageDto> messages = new ArrayList<>();
        for (SecuredUUID uuid : uuids) {
            ScepProfile scepProfile = null;
            try {
                scepProfile = getScepProfileEntity(uuid);
                SecuredList<RaProfile> raProfiles = raProfileService
                        .listRaProfilesAssociatedWithScepProfile(scepProfile.getUuid().toString(),
                                SecurityFilter.create());
                // SCEP profile only from allowed ones, but that would make the forbidden ra profiles point to
                // nonexistent SCEP profile.
                raProfileService
                        .bulkRemoveAssociatedScepProfile(raProfiles
                                .getAll()
                                .stream()
                                .map(UniquelyIdentifiedAndAudited::getSecuredParentUuid)
                                .collect(Collectors.toList()));
                deleteScepProfile(scepProfile);
            } catch (Exception e) {
                logger.warn(e.getMessage());
                messages
                        .add(BulkActionMessageDto
                                .failure(uuid.toString(), scepProfile != null ? scepProfile.getName() : "", e,
                                        "Delete failed"));
            }
        }
        return messages;
    }

    @Override
    public NameAndUuidDto getResourceObjectInternal(UUID objectUuid) throws NotFoundException {
        return scepProfileRepository.findResourceObject(objectUuid, ScepProfile_.name);
    }

    @Override
    @ExternalAuthorization(resource = Resource.SCEP_PROFILE, action = ResourceAction.DETAIL)
    public NameAndUuidDto getResourceObjectExternal(SecuredUUID objectUuid) throws NotFoundException {
        return getResourceObjectInternal(objectUuid.getValue());
    }

    @Override
    @ExternalAuthorization(resource = Resource.SCEP_PROFILE, action = ResourceAction.LIST)
    public List<NameAndUuidDto> listResourceObjects(SecurityFilter filter, List<SearchFilterRequestDto> filters,
            PaginationRequestDto pagination) {
        return scepProfileRepository.listResourceObjects(filter, ScepProfile_.name);
    }

    @Override
    @ExternalAuthorization(resource = Resource.SCEP_PROFILE, action = ResourceAction.UPDATE)
    public void evaluatePermissionChain(SecuredUUID uuid) throws NotFoundException {
        getScepProfileEntity(uuid);
        // Since there are is no parent to the SCEP Profile, exclusive parent permission evaluation need not be done
    }

    @Override
    @AnyPrincipalEndpoint
    public List<CertificateDto> listScepCaCertificates(boolean intuneEnabled) {
        return certificateService.listScepCaCertificates(SecurityFilter.create(), intuneEnabled);
    }

    private RaProfile getX509RaProfile(String uuid) throws NotFoundException {
        RaProfile raProfile = raProfileService.getRaProfileEntity(SecuredUUID.fromString(uuid));
        authorityCertificateTypes.requireX509ForProtocol(raProfile);
        return raProfile;
    }

    private ScepProfile getScepProfileEntity(SecuredUUID uuid) throws NotFoundException {
        return scepProfileRepository.findByUuid(uuid).orElseThrow(() -> new NotFoundException(ScepProfile.class, uuid));
    }

    private void enable(SecuredUUID uuid) throws NotFoundException {
        ScepProfile scepProfile = getScepProfileEntity(uuid);
        scepProfile.setEnabled(true);
        scepProfileRepository.save(scepProfile);
    }

    private void disable(SecuredUUID uuid) throws NotFoundException {
        ScepProfile scepProfile = getScepProfileEntity(uuid);
        scepProfile.setEnabled(false);
        scepProfileRepository.save(scepProfile);
    }

    private void deleteScepProfile(ScepProfile scepProfile) {
        SecuredList<RaProfile> raProfiles = raProfileService
                .listRaProfilesAssociatedWithScepProfile(scepProfile.getUuid().toString(), SecurityFilter.create());
        if (!raProfiles.isEmpty()) {
            throw new ValidationException(ValidationError
                    .create(String
                            .format("Dependent SCEP Profiles (%d): %s", raProfiles.size(),
                                    raProfiles
                                            .getAllowed()
                                            .stream()
                                            .map(RaProfile::getName)
                                            .collect(Collectors.joining(",")))));
        } else {
            attributeEngine.deleteObjectAttributeContent(Resource.SCEP_PROFILE, scepProfile.getUuid());
            commentService.removeObjectComments(Resource.SCEP_PROFILE, scepProfile.getUuid());
            scepProfileRepository.delete(scepProfile);
        }
    }

    @Autowired
    public void setAuthorityCertificateTypes(AuthorityCertificateTypes authorityCertificateTypes) {
        this.authorityCertificateTypes = authorityCertificateTypes;
    }
}
