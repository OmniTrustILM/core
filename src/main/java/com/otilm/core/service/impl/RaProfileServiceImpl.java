package com.otilm.core.service.impl;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.otilm.api.exception.AlreadyExistException;
import com.otilm.api.exception.AttributeException;
import com.otilm.api.exception.ConnectorException;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.exception.ValidationError;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.client.approvalprofile.ApprovalProfileDto;
import com.otilm.api.model.client.approvalprofile.ApprovalProfileRelationDto;
import com.otilm.api.model.client.attribute.RequestAttribute;
import com.otilm.api.model.client.attribute.ResponseAttribute;
import com.otilm.api.model.client.certificate.SearchFilterRequestDto;
import com.otilm.api.model.client.compliance.SimplifiedComplianceProfileDto;
import com.otilm.api.model.client.connector.v2.FeatureFlag;
import com.otilm.api.model.client.raprofile.ActivateAcmeForRaProfileRequestDto;
import com.otilm.api.model.client.raprofile.ActivateCmpForRaProfileRequestDto;
import com.otilm.api.model.client.raprofile.ActivateEstForRaProfileRequestDto;
import com.otilm.api.model.client.raprofile.ActivateScepForRaProfileRequestDto;
import com.otilm.api.model.client.raprofile.AddRaProfileRequestDto;
import com.otilm.api.model.client.raprofile.EditRaProfileRequestDto;
import com.otilm.api.model.client.raprofile.RaProfileAcmeDetailResponseDto;
import com.otilm.api.model.client.raprofile.RaProfileCmpDetailResponseDto;
import com.otilm.api.model.client.raprofile.RaProfileEstDetailResponseDto;
import com.otilm.api.model.client.raprofile.RaProfileScepDetailResponseDto;
import com.otilm.api.model.common.NameAndUuidDto;
import com.otilm.api.model.common.attribute.common.BaseAttribute;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.certificate.CertificateDetail;
import com.otilm.api.model.core.certificate.CertificateType;
import com.otilm.api.model.core.certificate.SupportedCertificateTypeDto;
import com.otilm.api.model.core.raprofile.AttributeSetMergeMode;
import com.otilm.api.model.core.raprofile.RaProfileCertificateRequestAttributesUpdateDto;
import com.otilm.api.model.core.raprofile.RaProfileCertificateValidationSettingsUpdateDto;
import com.otilm.api.model.core.raprofile.RaProfileDto;
import com.otilm.api.model.core.raprofile.RaProfileRenewalSettingsUpdateDto;
import com.otilm.api.model.core.scheduler.PaginationRequestDto;
import com.otilm.core.aop.OutsideTransaction;
import com.otilm.core.attribute.engine.AttributeEngine;
import com.otilm.core.attribute.engine.records.ObjectAttributeContentInfo;
import com.otilm.core.certificate.type.AuthorityCertificateTypes;
import com.otilm.core.certificate.type.CertificateTypeHandlerRegistry;
import com.otilm.core.certificate.type.CertificateTypesUnavailableException;
import com.otilm.core.dao.entity.ApprovalProfileRelation;
import com.otilm.core.dao.entity.AuthorityInstanceReference;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.entity.CertificateContent;
import com.otilm.core.dao.entity.RaProfile;
import com.otilm.core.dao.entity.RaProfileProtocolAttribute;
import com.otilm.core.dao.entity.RaProfile_;
import com.otilm.core.dao.entity.X509CertificateEntity;
import com.otilm.core.dao.entity.acme.AcmeProfile;
import com.otilm.core.dao.entity.cmp.CmpProfile;
import com.otilm.core.dao.entity.est.EstProfile;
import com.otilm.core.dao.entity.scep.ScepProfile;
import com.otilm.core.dao.repository.AcmeProfileRepository;
import com.otilm.core.dao.repository.ApprovalProfileRelationRepository;
import com.otilm.core.dao.repository.AuthorityInstanceReferenceRepository;
import com.otilm.core.dao.repository.CertificateContentRepository;
import com.otilm.core.dao.repository.CertificateRepository;
import com.otilm.core.dao.repository.RaProfileProtocolAttributeRepository;
import com.otilm.core.dao.repository.RaProfileRepository;
import com.otilm.core.dao.repository.acme.AcmeAccountRepository;
import com.otilm.core.dao.repository.cmp.CmpProfileRepository;
import com.otilm.core.dao.repository.est.EstProfileRepository;
import com.otilm.core.dao.repository.scep.ScepProfileRepository;
import com.otilm.core.mapper.est.EstProfileMapper;
import com.otilm.core.model.auth.ResourceAction;
import com.otilm.core.security.authz.AuthorizationEnforcer;
import com.otilm.core.security.authz.ExternalAuthorization;
import com.otilm.core.security.authz.ListingParent;
import com.otilm.core.security.authz.SecuredParentUUID;
import com.otilm.core.security.authz.SecuredUUID;
import com.otilm.core.security.authz.SecurityFilter;
import com.otilm.core.serialization.ObjectMapperFactory;
import com.otilm.core.service.ApprovalProfileExternalService;
import com.otilm.core.service.CommentInternalService;
import com.otilm.core.service.ComplianceInternalService;
import com.otilm.core.service.RaProfileCertificateRequestAttributeService;
import com.otilm.core.service.RaProfileExternalService;
import com.otilm.core.service.RaProfileInternalService;
import com.otilm.core.service.est.EstLabels;
import com.otilm.core.service.handler.ConnectorCapabilityService;
import com.otilm.core.service.handler.authority.AdapterOperationResult;
import com.otilm.core.service.handler.authority.AuthorityProviderAdapter;
import com.otilm.core.service.handler.authority.AuthorityProviderAdapterFactory;
import com.otilm.core.service.model.SecuredList;
import com.otilm.core.service.renewal.RenewalWindowWriter;
import com.otilm.core.service.renewal.refresh.RenewalInfoEnrolment;
import com.otilm.core.service.v2.ComplianceProfileExternalService;
import com.otilm.core.service.v2.ExtendedAttributeService;
import com.otilm.core.service.writer.AcmeProfileWriter;
import com.otilm.core.service.writer.ComplianceProfileAssociationWriter;
import com.otilm.core.util.AttributeDefinitionUtils;
import com.otilm.core.util.CertificateUtil;
import com.otilm.core.util.ValidatorUtil;
import com.otilm.core.util.X509ObjectToString;
import jakarta.transaction.Transactional;
import java.security.NoSuchAlgorithmException;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import org.apache.commons.lang3.StringUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.aop.framework.AopContext;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Lazy;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;

@Service(Resource.Codes.RA_PROFILE)
@Transactional
public class RaProfileServiceImpl implements RaProfileExternalService, RaProfileInternalService {

    private static final Logger logger = LoggerFactory.getLogger(RaProfileServiceImpl.class);

    private static final ObjectMapper ATTRIBUTE_SERIALIZER = ObjectMapperFactory.attributeContent();

    private static final String AUTHORITY_REF_PROPERTY = "authorityInstanceReferenceUuid";

    private RaProfileRepository raProfileRepository;
    private AuthorityInstanceReferenceRepository authorityInstanceReferenceRepository;
    private CertificateRepository certificateRepository;
    private AcmeProfileRepository acmeProfileRepository;
    private ExtendedAttributeService extendedAttributeService;
    private ComplianceInternalService complianceService;
    private ComplianceProfileExternalService complianceProfileService;
    private AttributeEngine attributeEngine;
    private AuthorizationEnforcer authorizationEnforcer;
    private RaProfileProtocolAttributeRepository raProfileProtocolAttributeRepository;
    private RaProfileCertificateRequestAttributeService requestAttributeService;
    private ScepProfileRepository scepProfileRepository;
    private CmpProfileRepository cmpProfileRepository;
    private EstProfileRepository estProfileRepository;
    private ApprovalProfileRelationRepository approvalProfileRelationRepository;
    private CertificateContentRepository certificateContentRepository;
    private ApprovalProfileExternalService approvalProfileService;
    private AuthorityProviderAdapterFactory authorityProviderAdapterFactory;
    private TransactionTemplate transactionTemplate;
    private TransactionTemplate separateReadOnlyTransactions;

    @Override
    @ExternalAuthorization(resource = Resource.RA_PROFILE, action = ResourceAction.LIST,
            parentResource = Resource.AUTHORITY, parentAction = ResourceAction.LIST)
    public List<RaProfileDto> listRaProfiles(SecurityFilter filter, Optional<Boolean> enabled) {
        filter.setParentRefProperty(AUTHORITY_REF_PROPERTY);
        return enabled
                .map(isEnabled -> raProfileRepository
                        .findUsingSecurityFilter(filter, isEnabled)
                        .stream()
                        .map(RaProfile::mapToDtoSimple)
                        .toList())
                .orElseGet(() -> raProfileRepository
                        .findUsingSecurityFilter(filter)
                        .stream()
                        .map(RaProfile::mapToDtoSimple)
                        .toList());
    }

    @Override
    @ExternalAuthorization(resource = Resource.RA_PROFILE, action = ResourceAction.LIST)
    public SecuredList<RaProfile> listRaProfilesAssociatedWithAcmeProfile(String acmeProfileUuid,
            SecurityFilter filter) {
        List<RaProfile> raProfiles = raProfileRepository.findAllByAcmeProfileUuid(UUID.fromString(acmeProfileUuid));
        return SecuredList.fromFilter(filter, raProfiles);
    }

    @Override
    @ExternalAuthorization(resource = Resource.RA_PROFILE, action = ResourceAction.CREATE,
            parentResource = Resource.AUTHORITY, parentAction = ResourceAction.DETAIL)
    public RaProfileDto addRaProfile(SecuredParentUUID authorityInstanceUuid, AddRaProfileRequestDto request)
            throws AlreadyExistException, ValidationException, ConnectorException, AttributeException,
            NotFoundException {
        if (StringUtils.isBlank(request.getName())) {
            throw new ValidationException(ValidationError.create("RA profile name must not be empty"));
        }

        Optional<RaProfile> o = raProfileRepository.findByName(request.getName());
        if (o.isPresent()) {
            throw new AlreadyExistException(RaProfile.class, request.getName());
        }

        AuthorityInstanceReference authorityInstanceRef = authorityInstanceReferenceRepository
                .findByUuid(authorityInstanceUuid)
                .orElseThrow(() -> new NotFoundException(AuthorityInstanceReference.class, authorityInstanceUuid));
        attributeEngine.validateCustomAttributesContent(Resource.RA_PROFILE, request.getCustomAttributes());
        mergeAndValidateAttributes(authorityInstanceRef, request.getAttributes());

        RaProfile raProfile = createRaProfile(request, authorityInstanceRef);
        raProfileRepository.save(raProfile);

        setAuthorityCertificates(authorityInstanceRef, raProfile);

        RaProfileDto raProfileDto = toDto(raProfile);
        raProfileDto
                .setCustomAttributes(attributeEngine
                        .updateObjectCustomAttributesContent(Resource.RA_PROFILE, raProfile.getUuid(),
                                request.getCustomAttributes()));
        raProfileDto
                .setAttributes(attributeEngine
                        .updateObjectDataAttributesContent(ObjectAttributeContentInfo
                                .builder(Resource.RA_PROFILE, raProfile.getUuid())
                                .connector(authorityInstanceRef.getConnectorUuid())
                                .build(), request.getAttributes()));

        return raProfileDto;
    }

    @Override
    @ExternalAuthorization(resource = Resource.RA_PROFILE, action = ResourceAction.DETAIL)
    public RaProfileDto getRaProfile(SecuredUUID uuid) throws NotFoundException {
        RaProfile raProfile = raProfileRepository
                .findByUuid(uuid)
                .orElseThrow(() -> new NotFoundException(RaProfile.class, uuid));
        RaProfileDto dto = toDto(raProfile);
        if (raProfile.getAuthorityInstanceReference() != null
                && raProfile.getAuthorityInstanceReference().getConnectorUuid() != null) {
            dto
                    .setAttributes(attributeEngine
                            .getObjectDataAttributesContent(ObjectAttributeContentInfo
                                    .builder(Resource.RA_PROFILE, raProfile.getUuid())
                                    .connector(raProfile.getAuthorityInstanceReference().getConnectorUuid())
                                    .build()));
        }
        dto
                .setCustomAttributes(
                        attributeEngine.getObjectCustomAttributesContent(Resource.RA_PROFILE, raProfile.getUuid()));
        dto.setCertificateRequestAttributes(requestAttributeService.getConfiguration(raProfile));
        return dto;
    }

    @Override
    @ExternalAuthorization(resource = Resource.RA_PROFILE, action = ResourceAction.DETAIL,
            parentResource = Resource.AUTHORITY, parentAction = ResourceAction.DETAIL)
    public RaProfileDto getRaProfile(SecuredParentUUID authorityUuid, SecuredUUID uuid) throws NotFoundException {
        RaProfile raProfile = raProfileRepository
                .findByUuid(uuid)
                .orElseThrow(() -> new NotFoundException(RaProfile.class, uuid));
        requireUnderAuthority(raProfile, authorityUuid, uuid);

        RaProfileDto dto = toDto(raProfile);
        if (raProfile.getAuthorityInstanceReference() != null
                && raProfile.getAuthorityInstanceReference().getConnectorUuid() != null) {
            dto
                    .setAttributes(attributeEngine
                            .getObjectDataAttributesContent(ObjectAttributeContentInfo
                                    .builder(Resource.RA_PROFILE, raProfile.getUuid())
                                    .connector(raProfile.getAuthorityInstanceReference().getConnectorUuid())
                                    .build()));
        }
        dto
                .setCustomAttributes(
                        attributeEngine.getObjectCustomAttributesContent(Resource.RA_PROFILE, raProfile.getUuid()));
        dto.setCertificateRequestAttributes(requestAttributeService.getConfiguration(raProfile));
        return dto;
    }

    @Override
    @ExternalAuthorization(resource = Resource.RA_PROFILE, action = ResourceAction.UPDATE,
            parentResource = Resource.AUTHORITY, parentAction = ResourceAction.DETAIL)
    public RaProfileDto editRaProfile(SecuredParentUUID authorityInstanceUuid, SecuredUUID uuid,
            EditRaProfileRequestDto request) throws ConnectorException, AttributeException, NotFoundException {
        RaProfile raProfile = raProfileRepository
                .findByUuid(uuid)
                .orElseThrow(() -> new NotFoundException(RaProfile.class, uuid));
        UUID authorityLeftUuid = raProfile.getAuthorityInstanceReferenceUuid();
        requireDetailOfAuthorityLeft(authorityLeftUuid, authorityInstanceUuid);

        AuthorityInstanceReference authorityInstanceRef = authorityInstanceReferenceRepository
                .findByUuid(authorityInstanceUuid)
                .orElseThrow(() -> new NotFoundException(AuthorityInstanceReference.class, authorityInstanceUuid));

        attributeEngine.validateCustomAttributesContent(Resource.RA_PROFILE, request.getCustomAttributes());
        mergeAndValidateAttributes(authorityInstanceRef, request.getAttributes());

        updateRaProfile(raProfile, authorityInstanceRef, request);
        raProfileRepository.save(raProfile);
        requireAuthorityLeftUnchanged(raProfile.getUuid(), authorityLeftUuid);

        RaProfileDto raProfileDto = toDto(raProfile);
        raProfileDto
                .setCustomAttributes(attributeEngine
                        .updateObjectCustomAttributesContent(Resource.RA_PROFILE, raProfile.getUuid(),
                                request.getCustomAttributes()));
        raProfileDto
                .setAttributes(attributeEngine
                        .updateObjectDataAttributesContent(ObjectAttributeContentInfo
                                .builder(Resource.RA_PROFILE, raProfile.getUuid())
                                .connector(authorityInstanceRef.getConnectorUuid())
                                .build(), request.getAttributes()));
        requireX509WhileServingAProtocol(raProfile);

        return raProfileDto;
    }

    @Override
    @ExternalAuthorization(resource = Resource.RA_PROFILE, action = ResourceAction.UPDATE,
            parentResource = Resource.AUTHORITY, parentAction = ResourceAction.DETAIL)
    public RaProfileDto updateRaProfileValidationConfiguration(SecuredParentUUID authorityUuid,
            SecuredUUID raProfileUuid, RaProfileCertificateValidationSettingsUpdateDto request)
            throws NotFoundException {
        RaProfile raProfile = getRaProfileEntity(raProfileUuid);
        requireUnderAuthority(raProfile, authorityUuid, raProfileUuid);
        raProfile.setValidationEnabled(request.getEnabled());
        if (Boolean.TRUE.equals(request.getEnabled())) {
            raProfile.setValidationFrequency(request.getFrequency());
            raProfile.setExpiringThreshold(request.getExpiringThreshold());
        } else {
            raProfile.setValidationFrequency(null);
            raProfile.setExpiringThreshold(null);
        }
        raProfileRepository.save(raProfile);
        return toDto(raProfile);
    }

    @Override
    @ExternalAuthorization(resource = Resource.RA_PROFILE, action = ResourceAction.UPDATE,
            parentResource = Resource.AUTHORITY, parentAction = ResourceAction.DETAIL)
    public RaProfileDto updateRaProfileRenewalSettings(SecuredParentUUID authorityUuid, SecuredUUID raProfileUuid,
            RaProfileRenewalSettingsUpdateDto request) throws NotFoundException {
        RaProfile raProfile = getRaProfileEntity(raProfileUuid);
        requireUnderAuthority(raProfile, authorityUuid, raProfileUuid);
        boolean policyWindowChanged = raProfile.isRenewalWindowEnabled() != request.isWindowEnabled()
                || request.isWindowEnabled()
                        && (raProfile.getRenewalWindowStartPercent() != request.getWindowStartPercent()
                                || raProfile.getRenewalWindowEndPercent() != request.getWindowEndPercent());
        raProfile.setRenewalWindowEnabled(request.isWindowEnabled());
        raProfile.setRenewalWindowStartPercent(request.getWindowStartPercent());
        raProfile.setRenewalWindowEndPercent(request.getWindowEndPercent());
        boolean authorityInfoChanged = raProfile.isRenewalUseAuthorityInfo() != request.isUseAuthorityRenewalInfo();
        raProfile.setRenewalUseAuthorityInfo(request.isUseAuthorityRenewalInfo());
        raProfile.setAutoRenewalEnabled(request.isAutoRenewalEnabled());
        raProfile.setAutoRenewalMaxAttempts(request.getAutoRenewalMaxAttempts());
        raProfileRepository.save(raProfile);
        if (policyWindowChanged) {
            renewalWindowWriter.recomputePolicy(raProfile);
        }
        if (authorityInfoChanged && raProfile.isRenewalUseAuthorityInfo()) {
            renewalInfoEnrolment.start(raProfile);
        } else if (authorityInfoChanged) {
            renewalInfoEnrolment.stop(raProfile);
            renewalWindowWriter.dropAuthorityWindows(raProfile);
        }
        return toDto(raProfile);
    }

    @Override
    @ExternalAuthorization(resource = Resource.RA_PROFILE, action = ResourceAction.UPDATE,
            parentResource = Resource.AUTHORITY, parentAction = ResourceAction.DETAIL)
    // NOT_SUPPORTED opens no transaction, so the rollback rule S8989 asks for never applies.
    @SuppressWarnings("java:S8989")
    @OutsideTransaction
    public RaProfileDto updateRaProfileRequestAttributesConfiguration(SecuredParentUUID authorityUuid,
            SecuredUUID raProfileUuid, RaProfileCertificateRequestAttributesUpdateDto request)
            throws NotFoundException {
        // Each database step in a transaction of its own, so that no connection stays bound while the connector is
        // asked which certificate types the authority issues.
        // The row is locked while the profile and the attributes the lookup of the certificate types uses are read, so
        // that a move between the two cannot pass the comparison under the lock.
        record Checked(RaProfile raProfile, UUID connectorUuid, String attributes) {
        }
        Optional<Checked> read = Objects.requireNonNull(transactionTemplate.execute(status -> {
            raProfileRepository.findWithLockByUuid(raProfileUuid.getValue());
            return raProfileRepository.findWithAuthorityByUuid(raProfileUuid.getValue()).map(found -> {
                UUID connector = found.getAuthorityInstanceReference() != null
                        ? found.getAuthorityInstanceReference().getConnectorUuid()
                        : null;
                return new Checked(found, connector, serializedAttributesOf(found.getUuid(), connector));
            });
        }));
        Checked checked = read.orElseThrow(() -> new NotFoundException(RaProfile.class, raProfileUuid));
        RaProfile raProfile = checked.raProfile();
        UUID connectorUuid = checked.connectorUuid();
        String checkedAttributes = checked.attributes();
        requireUnderAuthority(raProfile, authorityUuid, raProfileUuid);
        boolean configuresRequestAttributes = configuresRequestAttributes(request);
        if (configuresRequestAttributes && issuesOnlyCvc(raProfile)) {
            throw new ValidationException(
                    "The RA profile issues only CVC certificates, whose request attributes are fixed, so it takes no "
                            + "request attribute configuration of its own");
        }
        Optional<RaProfileDto> updated = transactionTemplate.execute(status -> {
            requireSameAttributesUnderLock(raProfile, connectorUuid, checkedAttributes);
            return raProfileRepository.findByUuid(raProfileUuid).map(entity -> {
                requestAttributeService.updateConfiguration(entity, request);
                RaProfileDto dto = toDto(entity);
                dto.setCertificateRequestAttributes(requestAttributeService.getConfiguration(entity));
                return dto;
            });
        });
        return Objects.requireNonNull(updated).orElseThrow(() -> new NotFoundException(RaProfile.class, raProfileUuid));
    }

    /** Whether the request sets anything about request attributes, as opposed to clearing it. */
    private static boolean configuresRequestAttributes(RaProfileCertificateRequestAttributesUpdateDto request) {
        return !Objects.requireNonNullElse(request.getRequestAttributes(), List.of()).isEmpty()
                || request.getMergeMode() != null && request.getMergeMode() != AttributeSetMergeMode.STATIC_ONLY
                || !Objects.requireNonNullElse(request.getValueSourceBindings(), List.of()).isEmpty()
                || request.getExternalCsrValidationStrict() != null;
    }

    /**
     * Whether the authority of the RA profile issues only CVC certificates. An authority without a connector issues
     * none. A connector that cannot say is not taken for one that issues X.509, which would let a write through that
     * the answer might forbid, so the failure reaches the caller.
     *
     * @throws CertificateTypesUnavailableException when the connector fails or its answer cannot be used
     */
    private boolean issuesOnlyCvc(RaProfile raProfile) {
        if (raProfile.getAuthorityInstanceReference() == null) {
            return false;
        }
        try {
            return authorityCertificateTypes.supportedTypes(raProfile.getUuid()).equals(Set.of(CertificateType.CVC));
        } catch (NotFoundException e) {
            return false;
        }
    }

    @Override
    @ExternalAuthorization(resource = Resource.RA_PROFILE, action = ResourceAction.DELETE,
            parentResource = Resource.AUTHORITY, parentAction = ResourceAction.DETAIL)
    public void deleteRaProfile(SecuredParentUUID authorityUuid, SecuredUUID uuid) throws NotFoundException {
        requireUnderAuthority(getRaProfileEntity(uuid), authorityUuid, uuid);
        deleteRaProfileInt(uuid);
    }

    @Override
    @ExternalAuthorization(resource = Resource.RA_PROFILE, action = ResourceAction.DELETE)
    public void deleteRaProfile(SecuredUUID uuid) throws NotFoundException {
        deleteRaProfileInt(uuid);
    }

    @Override
    @ExternalAuthorization(resource = Resource.RA_PROFILE, action = ResourceAction.ENABLE,
            parentResource = Resource.AUTHORITY, parentAction = ResourceAction.DETAIL)
    public void enableRaProfile(SecuredParentUUID authorityUuid, SecuredUUID uuid) throws NotFoundException {
        RaProfile entity = raProfileRepository
                .findByUuid(uuid)
                .orElseThrow(() -> new NotFoundException(RaProfile.class, uuid));
        requireUnderAuthority(entity, authorityUuid, uuid);

        entity.setEnabled(true);
        raProfileRepository.save(entity);
    }

    @Override
    @ExternalAuthorization(resource = Resource.RA_PROFILE, action = ResourceAction.ENABLE,
            parentResource = Resource.AUTHORITY, parentAction = ResourceAction.DETAIL)
    public void disableRaProfile(SecuredParentUUID authorityUuid, SecuredUUID uuid) throws NotFoundException {
        RaProfile entity = raProfileRepository
                .findByUuid(uuid)
                .orElseThrow(() -> new NotFoundException(RaProfile.class, uuid));
        requireUnderAuthority(entity, authorityUuid, uuid);

        entity.setEnabled(false);
        raProfileRepository.save(entity);
    }

    @Override
    @ExternalAuthorization(resource = Resource.RA_PROFILE, action = ResourceAction.DELETE)
    public void bulkDeleteRaProfile(List<SecuredUUID> uuids) {
        // UUID order, as the compliance profile associate takes them, so their per-object locks cannot deadlock
        List<SecuredUUID> orderedUuids = uuids.stream().sorted(Comparator.comparing(SecuredUUID::getValue)).toList();
        Set<UUID> lockedCertificates = lockForDeletion(orderedUuids.stream().map(SecuredUUID::getValue).toList());
        for (SecuredUUID uuid : orderedUuids) {
            try {
                deleteReleasedRaProfile(uuid, lockedCertificates);
            } catch (NotFoundException e) {
                logger.warn("Unable to find RA Profile with uuid {}. It may have already been deleted", uuid);
            }
        }
    }

    @Override
    @ExternalAuthorization(resource = Resource.RA_PROFILE, action = ResourceAction.ENABLE)
    public void bulkDisableRaProfile(List<SecuredUUID> uuids) {
        for (SecuredUUID uuid : inLockOrder(uuids)) {
            try {
                RaProfile entity = raProfileRepository
                        .findByUuid(uuid)
                        .orElseThrow(() -> new NotFoundException(RaProfile.class, uuid));

                entity.setEnabled(false);
                raProfileRepository.save(entity);
            } catch (NotFoundException e) {
                logger.warn("Unable to disable RA Profile with uuid {}. It may have been deleted", uuid);
            }
        }
    }

    @Override
    @ExternalAuthorization(resource = Resource.RA_PROFILE, action = ResourceAction.ENABLE)
    public void bulkEnableRaProfile(List<SecuredUUID> uuids) {
        for (SecuredUUID uuid : inLockOrder(uuids)) {
            try {
                RaProfile entity = raProfileRepository
                        .findByUuid(uuid)
                        .orElseThrow(() -> new NotFoundException(RaProfile.class, uuid));

                entity.setEnabled(true);
                raProfileRepository.save(entity);
            } catch (NotFoundException e) {
                logger.warn("Unable to enable RA Profile with uuid {}. It may have been deleted", uuids);
            }
        }
    }

    @Override
    @ExternalAuthorization(resource = Resource.RA_PROFILE, action = ResourceAction.UPDATE)
    public void checkUpdatePermissions(List<SecuredUUID> uuids) {
        // The authorization annotation is the whole check; there is nothing to do once it passes.
    }

    @Override
    public void bulkRemoveAssociatedScepProfile(List<SecuredUUID> uuids) {
        List<RaProfile> raProfiles = raProfileRepository
                .findAllByUuidIn(uuids.stream().map(SecuredUUID::getValue).toList());
        raProfiles.forEach(raProfile -> raProfile.setScepProfile(null));
        raProfileRepository.saveAll(raProfiles);
    }

    @Override
    @ExternalAuthorization(resource = Resource.RA_PROFILE, action = ResourceAction.DETAIL,
            parentResource = Resource.AUTHORITY, parentAction = ResourceAction.DETAIL)
    // TODO - use acme service to obtain ACME profile
    public RaProfileAcmeDetailResponseDto getAcmeForRaProfile(SecuredParentUUID authorityUuid, SecuredUUID uuid)
            throws NotFoundException {
        RaProfile raProfile = getRaProfileEntity(uuid);
        requireUnderAuthority(raProfile, authorityUuid, uuid);
        return raProfile.mapToAcmeDto();
    }

    @Override
    @ExternalAuthorization(resource = Resource.RA_PROFILE, action = ResourceAction.UPDATE,
            parentResource = Resource.AUTHORITY, parentAction = ResourceAction.DETAIL)
    public RaProfileAcmeDetailResponseDto activateAcmeForRaProfile(SecuredParentUUID authorityUuid, SecuredUUID uuid,
            SecuredUUID acmeProfileUuid, ActivateAcmeForRaProfileRequestDto request)
            throws ConnectorException, ValidationException, AttributeException, NotFoundException {
        RaProfile raProfile = getRaProfileEntity(uuid);
        requireUnderAuthority(raProfile, authorityUuid, uuid);
        if (ValidatorUtil.containsUnreservedCharacters(raProfile.getName())) {
            throw new ValidationException(ValidationError
                    .create("RA Profile name can contain only unreserved URI characters (alphanumeric, hyphen, period, underscore, and tilde)"));
        }
        if (raProfile.getAuthorityInstanceReference() == null
                || raProfile.getAuthorityInstanceReference().getConnectorUuid() == null) {
            throw new ValidationException(ValidationError
                    .create("Cannot activate ACME protocol for RA profile without associated authority and its connector"));
        }
        acmeProfileRepository
                .findByUuid(acmeProfileUuid)
                .orElseThrow(() -> new NotFoundException(AcmeProfile.class, acmeProfileUuid));
        UUID connectorUuid = raProfile.getAuthorityInstanceReference().getConnectorUuid();
        String checkedAttributes = serializedAttributesOf(raProfile.getUuid(), connectorUuid);
        authorityCertificateTypes.requireSupport(CertificateType.X509, raProfile);

        extendedAttributeService.mergeAndValidateIssueAttributes(raProfile, request.getIssueCertificateAttributes());
        extendedAttributeService.mergeAndValidateRevokeAttributes(raProfile, request.getRevokeCertificateAttributes());
        AcmeProfile acmeProfile = lockAcmeProfileBeforeTheRaProfile(acmeProfileUuid);
        requireSameAttributesUnderLock(raProfile, connectorUuid, checkedAttributes);

        RaProfileProtocolAttribute raProfileProtocolAttribute = raProfile.getProtocolAttribute();
        raProfileProtocolAttribute
                .setAcmeIssueCertificateAttributes(AttributeDefinitionUtils
                        .serializeData(attributeEngine
                                .getDataAttributesByContent(
                                        raProfile.getAuthorityInstanceReference().getConnectorUuid(),
                                        request.getIssueCertificateAttributes())));
        raProfileProtocolAttribute
                .setAcmeRevokeCertificateAttributes(AttributeDefinitionUtils
                        .serializeData(attributeEngine
                                .getDataAttributesByContent(
                                        raProfile.getAuthorityInstanceReference().getConnectorUuid(),
                                        request.getRevokeCertificateAttributes())));
        raProfileProtocolAttribute.setRaProfile(raProfile);
        raProfileProtocolAttributeRepository.save(raProfileProtocolAttribute);

        raProfile.setAcmeProfile(acmeProfile);
        raProfile.setProtocolAttribute(raProfileProtocolAttribute);
        raProfileRepository.save(raProfile);

        return raProfile.mapToAcmeDto();
    }

    @Override
    @ExternalAuthorization(resource = Resource.RA_PROFILE, action = ResourceAction.UPDATE,
            parentResource = Resource.AUTHORITY, parentAction = ResourceAction.DETAIL)
    public void deactivateAcmeForRaProfile(SecuredParentUUID authorityUuid, SecuredUUID uuid) throws NotFoundException {
        RaProfile raProfile = getRaProfileEntity(uuid);
        requireUnderAuthority(raProfile, authorityUuid, uuid);
        raProfile.setAcmeProfile(null);
        RaProfileProtocolAttribute raProfileProtocolAttribute = raProfile.getProtocolAttribute();
        raProfileProtocolAttribute.setAcmeRevokeCertificateAttributes(null);
        raProfileProtocolAttribute.setAcmeIssueCertificateAttributes(null);
        raProfile.setProtocolAttribute(raProfileProtocolAttribute);
        raProfileRepository.save(raProfile);
    }

    @Override
    @ExternalAuthorization(resource = Resource.RA_PROFILE, action = ResourceAction.UPDATE,
            parentResource = Resource.AUTHORITY, parentAction = ResourceAction.DETAIL)
    public RaProfileScepDetailResponseDto activateScepForRaProfile(SecuredParentUUID authorityUuid, SecuredUUID uuid,
            SecuredUUID scepProfileUuid, ActivateScepForRaProfileRequestDto request)
            throws ConnectorException, ValidationException, AttributeException, NotFoundException {
        RaProfile raProfile = getRaProfileEntity(uuid);
        requireUnderAuthority(raProfile, authorityUuid, uuid);
        ScepProfile scepProfile = scepProfileRepository
                .findByUuid(scepProfileUuid)
                .orElseThrow(() -> new NotFoundException(ScepProfile.class, scepProfileUuid));

        if (raProfile.getAuthorityInstanceReference() == null
                || raProfile.getAuthorityInstanceReference().getConnectorUuid() == null) {
            throw new ValidationException(ValidationError
                    .create("Cannot activate SCEP protocol for RA profile without associated authority and its connector"));
        }
        UUID connectorUuid = raProfile.getAuthorityInstanceReference().getConnectorUuid();
        String checkedAttributes = serializedAttributesOf(raProfile.getUuid(), connectorUuid);
        authorityCertificateTypes.requireSupport(CertificateType.X509, raProfile);

        extendedAttributeService.mergeAndValidateIssueAttributes(raProfile, request.getIssueCertificateAttributes());
        requireSameAttributesUnderLock(raProfile, connectorUuid, checkedAttributes);

        RaProfileProtocolAttribute raProfileProtocolAttribute = raProfile.getProtocolAttribute();
        raProfileProtocolAttribute
                .setScepIssueCertificateAttributes(AttributeDefinitionUtils
                        .serializeData(attributeEngine
                                .getDataAttributesByContent(
                                        raProfile.getAuthorityInstanceReference().getConnectorUuid(),
                                        request.getIssueCertificateAttributes())));
        raProfileProtocolAttribute.setRaProfile(raProfile);
        raProfileProtocolAttributeRepository.save(raProfileProtocolAttribute);

        raProfile.setScepProfile(scepProfile);
        raProfile.setProtocolAttribute(raProfileProtocolAttribute);
        raProfileRepository.save(raProfile);

        return raProfile.mapToScepDto();
    }

    @Override
    @ExternalAuthorization(resource = Resource.RA_PROFILE, action = ResourceAction.UPDATE,
            parentResource = Resource.AUTHORITY, parentAction = ResourceAction.DETAIL)
    public void deactivateScepForRaProfile(SecuredParentUUID authorityUuid, SecuredUUID uuid) throws NotFoundException {
        RaProfile raProfile = getRaProfileEntity(uuid);
        requireUnderAuthority(raProfile, authorityUuid, uuid);
        raProfile.setScepProfile(null);
        RaProfileProtocolAttribute raProfileProtocolAttribute = raProfile.getProtocolAttribute();
        raProfileProtocolAttribute.setScepIssueCertificateAttributes(null);
        raProfile.setProtocolAttribute(raProfileProtocolAttribute);
        raProfileRepository.save(raProfile);
    }

    // -----------------------------------------------------------------------------------------------------------------
    // -----------------------------------------------------------------------------------------------------------------
    // CMP protocol
    // -----------------------------------------------------------------------------------------------------------------
    // -----------------------------------------------------------------------------------------------------------------

    @Override
    @ExternalAuthorization(resource = Resource.RA_PROFILE, action = ResourceAction.DETAIL,
            parentResource = Resource.AUTHORITY, parentAction = ResourceAction.DETAIL)
    public RaProfileCmpDetailResponseDto getCmpForRaProfile(SecuredParentUUID authorityInstanceUuid,
            SecuredUUID raProfileUuid) throws NotFoundException {
        RaProfile raProfile = getRaProfileEntity(raProfileUuid);
        requireUnderAuthority(raProfile, authorityInstanceUuid, raProfileUuid);
        return raProfile.mapToCmpDto();
    }

    @Override
    @ExternalAuthorization(resource = Resource.RA_PROFILE, action = ResourceAction.UPDATE,
            parentResource = Resource.AUTHORITY, parentAction = ResourceAction.DETAIL)
    public RaProfileCmpDetailResponseDto activateCmpForRaProfile(SecuredParentUUID authorityUuid, SecuredUUID uuid,
            SecuredUUID cmpProfileUuid, ActivateCmpForRaProfileRequestDto request)
            throws ConnectorException, ValidationException, AttributeException, NotFoundException {
        RaProfile raProfile = getRaProfileEntity(uuid);
        requireUnderAuthority(raProfile, authorityUuid, uuid);
        CmpProfile cmpProfile = cmpProfileRepository
                .findByUuid(cmpProfileUuid)
                .orElseThrow(() -> new NotFoundException(CmpProfile.class, cmpProfileUuid));

        if (raProfile.getAuthorityInstanceReference() == null
                || raProfile.getAuthorityInstanceReference().getConnectorUuid() == null) {
            throw new ValidationException(ValidationError
                    .create("Cannot activate CMP protocol for RA profile without associated authority and its connector"));
        }
        UUID connectorUuid = raProfile.getAuthorityInstanceReference().getConnectorUuid();
        String checkedAttributes = serializedAttributesOf(raProfile.getUuid(), connectorUuid);
        authorityCertificateTypes.requireSupport(CertificateType.X509, raProfile);

        extendedAttributeService.mergeAndValidateIssueAttributes(raProfile, request.getIssueCertificateAttributes());
        extendedAttributeService.mergeAndValidateRevokeAttributes(raProfile, request.getRevokeCertificateAttributes());
        requireSameAttributesUnderLock(raProfile, connectorUuid, checkedAttributes);

        RaProfileProtocolAttribute raProfileProtocolAttribute = raProfile.getProtocolAttribute();
        raProfileProtocolAttribute
                .setCmpIssueCertificateAttributes(AttributeDefinitionUtils
                        .serializeData(attributeEngine
                                .getDataAttributesByContent(
                                        raProfile.getAuthorityInstanceReference().getConnectorUuid(),
                                        request.getIssueCertificateAttributes())));
        raProfileProtocolAttribute
                .setCmpRevokeCertificateAttributes(AttributeDefinitionUtils
                        .serializeData(attributeEngine
                                .getDataAttributesByContent(
                                        raProfile.getAuthorityInstanceReference().getConnectorUuid(),
                                        request.getRevokeCertificateAttributes())));
        raProfileProtocolAttribute.setRaProfile(raProfile);
        raProfileProtocolAttributeRepository.save(raProfileProtocolAttribute);

        raProfile.setCmpProfile(cmpProfile);
        raProfile.setProtocolAttribute(raProfileProtocolAttribute);
        raProfileRepository.save(raProfile);

        return raProfile.mapToCmpDto();
    }

    @Override
    @ExternalAuthorization(resource = Resource.RA_PROFILE, action = ResourceAction.UPDATE,
            parentResource = Resource.AUTHORITY, parentAction = ResourceAction.DETAIL)
    public void deactivateCmpForRaProfile(SecuredParentUUID authorityUuid, SecuredUUID uuid) throws NotFoundException {
        RaProfile raProfile = getRaProfileEntity(uuid);
        requireUnderAuthority(raProfile, authorityUuid, uuid);
        raProfile.setCmpProfile(null);
        RaProfileProtocolAttribute raProfileProtocolAttribute = raProfile.getProtocolAttribute();
        raProfileProtocolAttribute.setCmpRevokeCertificateAttributes(null);
        raProfileProtocolAttribute.setCmpIssueCertificateAttributes(null);
        raProfile.setProtocolAttribute(raProfileProtocolAttribute);
        raProfileRepository.save(raProfile);
    }

    @Override
    @ExternalAuthorization(resource = Resource.RA_PROFILE, action = ResourceAction.LIST)
    public SecuredList<RaProfile> listRaProfilesAssociatedWithCmpProfile(String cmpProfileUuid, SecurityFilter filter) {
        List<RaProfile> raProfiles = raProfileRepository.findAllByCmpProfileUuid(UUID.fromString(cmpProfileUuid));
        return SecuredList.fromFilter(filter, raProfiles);
    }

    @Override
    @ExternalAuthorization(resource = Resource.RA_PROFILE, action = ResourceAction.LIST)
    public SecuredList<RaProfile> listRaProfilesAssociatedWithEstProfile(UUID estProfileUuid, SecurityFilter filter) {
        return SecuredList.fromFilter(filter, raProfileRepository.findAllByEstProfileUuid(estProfileUuid));
    }

    @Override
    public void bulkRemoveAssociatedCmpProfile(List<SecuredUUID> uuids) {
        List<RaProfile> raProfiles = raProfileRepository
                .findAllByUuidIn(uuids.stream().map(SecuredUUID::getValue).toList());
        raProfiles.forEach(raProfile -> raProfile.setCmpProfile(null));
        raProfileRepository.saveAll(raProfiles);
    }

    @Override
    @ExternalAuthorization(resource = Resource.RA_PROFILE, action = ResourceAction.DETAIL,
            parentResource = Resource.AUTHORITY, parentAction = ResourceAction.DETAIL)
    public RaProfileEstDetailResponseDto getEstForRaProfile(SecuredParentUUID authorityUuid, SecuredUUID uuid,
            String origin) throws NotFoundException {
        RaProfile raProfile = getRaProfileEntity(uuid);
        requireUnderAuthority(raProfile, authorityUuid, uuid);
        List<ResponseAttribute> issueAttributes = estIssueAttributes(
                raProfile.getProtocolAttribute().getEstIssueCertificateAttributes());
        return EstProfileMapper.toRaProfileDetail(raProfile, issueAttributes, origin);
    }

    /**
     * The connector is asked about the attributes without a transaction, since it can take long to answer, and the
     * activation is written afterwards in one transaction of its own. That transaction reads the RA Profile again,
     * under its row lock, and checks it again: the copy read before the connector call may be older than the row by the
     * time the connector has answered, and a change still in progress is waited for.
     */
    @Override
    @ExternalAuthorization(resource = Resource.RA_PROFILE, action = ResourceAction.UPDATE,
            parentResource = Resource.AUTHORITY, parentAction = ResourceAction.DETAIL)
    // NOT_SUPPORTED opens no transaction, so the rollback rule S8989 asks for never applies.
    @SuppressWarnings("java:S8989")
    @OutsideTransaction
    public RaProfileEstDetailResponseDto activateEstForRaProfile(SecuredParentUUID authorityUuid, SecuredUUID uuid,
            UUID estProfileUuid, ActivateEstForRaProfileRequestDto request, String origin)
            throws ConnectorException, ValidationException, AttributeException, NotFoundException {
        // Each read in a transaction of its own, so that no connection stays bound while the connector is asked.
        RaProfile raProfile = transactionTemplate
                .execute(status -> raProfileRepository.findWithAuthorityByUuid(uuid.getValue()))
                .orElseThrow(() -> new NotFoundException(RaProfile.class, uuid));
        requireUnderAuthority(raProfile, authorityUuid, uuid);
        transactionTemplate.executeWithoutResult(status -> requireNameFreeAsEstLabel(raProfile.getName()));
        EstProfile estProfile = resolveEstProfile(estProfileUuid);
        UUID connectorUuid = requireConnectorUuid(raProfile);
        // read before the connector is asked, so that an edit that lands while it answers is noticed under the lock
        String checkedAttributes = transactionTemplate
                .execute(status -> serializedAttributesOf(raProfile.getUuid(), connectorUuid));
        authorityCertificateTypes.requireSupport(CertificateType.X509, raProfile);

        List<RequestAttribute> issueAttributes = Objects
                .requireNonNullElse(request.getIssueCertificateAttributes(), List.of());
        extendedAttributeService.mergeAndValidateIssueAttributes(raProfile, issueAttributes);
        String storedAttributes = AttributeDefinitionUtils
                .serializeData(attributeEngine.getDataAttributesByContent(connectorUuid, issueAttributes));

        Optional<RaProfile> stored = transactionTemplate
                .execute(status -> storeEstActivation(authorityUuid, uuid, connectorUuid, estProfile, storedAttributes,
                        checkedAttributes));
        RaProfile activated = Objects
                .requireNonNull(stored)
                .orElseThrow(() -> new NotFoundException(RaProfile.class, uuid));
        return EstProfileMapper.toRaProfileDetail(activated, estIssueAttributes(storedAttributes), origin);
    }

    /**
     * The RA Profile is read under its row lock, so it is checked to be under the authority as a change in progress
     * leaves it.
     */
    @Override
    @ExternalAuthorization(resource = Resource.RA_PROFILE, action = ResourceAction.UPDATE,
            parentResource = Resource.AUTHORITY, parentAction = ResourceAction.DETAIL)
    public void deactivateEstForRaProfile(SecuredParentUUID authorityUuid, SecuredUUID uuid) throws NotFoundException {
        RaProfile raProfile = raProfileRepository
                .findWithLockByUuid(uuid.getValue())
                .orElseThrow(() -> new NotFoundException(RaProfile.class, uuid));
        requireUnderAuthority(raProfile, authorityUuid, uuid);
        raProfile.setEstProfile(null);
        raProfile.getProtocolAttribute().setEstIssueCertificateAttributes(null);
        raProfileRepository.save(raProfile);
    }

    @Override
    @ExternalAuthorization(resource = Resource.RA_PROFILE, action = ResourceAction.ANY,
            parentResource = Resource.AUTHORITY, parentAction = ResourceAction.ANY)
    public List<BaseAttribute> listRevokeCertificateAttributes(SecuredParentUUID authorityUuid, SecuredUUID uuid)
            throws ConnectorException, NotFoundException {
        RaProfile raProfile = getRaProfileEntity(uuid);
        requireUnderAuthority(raProfile, authorityUuid, uuid);
        return extendedAttributeService.listRevokeCertificateAttributes(raProfile);
    }

    @Override
    @ExternalAuthorization(resource = Resource.RA_PROFILE, action = ResourceAction.ANY,
            parentResource = Resource.AUTHORITY, parentAction = ResourceAction.ANY)
    public List<BaseAttribute> listIssueCertificateAttributes(SecuredParentUUID authorityUuid, SecuredUUID uuid)
            throws ConnectorException, NotFoundException {
        RaProfile raProfile = getRaProfileEntity(uuid);
        requireUnderAuthority(raProfile, authorityUuid, uuid);
        return extendedAttributeService.listIssueCertificateAttributes(raProfile);
    }

    @Override
    @OutsideTransaction
    @ExternalAuthorization(resource = Resource.RA_PROFILE, action = ResourceAction.ANY,
            parentResource = Resource.AUTHORITY, parentAction = ResourceAction.ANY)
    public List<SupportedCertificateTypeDto> listSupportedCertificateTypes(SecuredParentUUID authorityUuid,
            SecuredUUID uuid) throws NotFoundException {
        RaProfile raProfile = getRaProfileEntity(uuid);
        requireUnderAuthority(raProfile, authorityUuid, uuid);
        return authorityCertificateTypes
                .supportedTypes(raProfile.getUuid())
                .stream()
                .map(SupportedCertificateTypeDto::of)
                .toList();
    }

    @Override
    @ExternalAuthorization(resource = Resource.RA_PROFILE, action = ResourceAction.ANY,
            parentResource = Resource.AUTHORITY, parentAction = ResourceAction.ANY)
    public List<BaseAttribute> listRenewCertificateAttributes(SecuredParentUUID authorityUuid, SecuredUUID uuid)
            throws ConnectorException, NotFoundException {
        RaProfile raProfile = getRaProfileEntity(uuid);
        requireUnderAuthority(raProfile, authorityUuid, uuid);
        return extendedAttributeService.listRenewCertificateAttributes(raProfile);
    }

    @Override
    @ExternalAuthorization(resource = Resource.RA_PROFILE, action = ResourceAction.ANY,
            parentResource = Resource.AUTHORITY, parentAction = ResourceAction.ANY)
    public List<BaseAttribute> listIdentifyCertificateAttributes(SecuredParentUUID authorityUuid, SecuredUUID uuid)
            throws ConnectorException, NotFoundException {
        RaProfile raProfile = getRaProfileEntity(uuid);
        requireUnderAuthority(raProfile, authorityUuid, uuid);
        return extendedAttributeService.listIdentifyCertificateAttributes(raProfile);
    }

    @Override
    // TODO - remove, service should not allow modifying RaProfile entity outside of it.
    public RaProfile updateRaProfileEntity(RaProfile raProfile) {
        raProfileRepository.save(raProfile);
        return raProfile;
    }

    @Override
    @Async
    @ExternalAuthorization(resource = Resource.RA_PROFILE, action = ResourceAction.CHECK_COMPLIANCE)
    public void checkCompliance(List<SecuredUUID> uuids) {
        for (SecuredUUID uuid : uuids) {
            logger.info("Checking compliance for RA Profile: {}", uuid);
            try {
                complianceService.checkResourceObjectCompliance(Resource.RA_PROFILE, uuid.getValue());
            } catch (Exception e) {
                logger.error("Compliance check failed.", e);
            }
        }
    }

    @Override
    @ExternalAuthorization(resource = Resource.RA_PROFILE, action = ResourceAction.LIST,
            parentResource = Resource.AUTHORITY, parentAction = ResourceAction.LIST)
    public Long statisticsRaProfilesCount(SecurityFilter filter) {
        filter.setParentRefProperty(AUTHORITY_REF_PROPERTY);
        return raProfileRepository.countUsingSecurityFilter(filter, null);
    }

    @Override
    @ExternalAuthorization(resource = Resource.COMPLIANCE_PROFILE, action = ResourceAction.LIST)
    public List<SimplifiedComplianceProfileDto> getComplianceProfiles(String authorityUuid, String raProfileUuid,
            SecurityFilter filter) throws NotFoundException {
        // Evaluate RA profile permissions
        ((RaProfileExternalService) AopContext.currentProxy())
                .getRaProfile(SecuredParentUUID.fromString(authorityUuid), SecuredUUID.fromString(raProfileUuid));
        return complianceProfileService
                .getAssociatedComplianceProfiles(Resource.RA_PROFILE, UUID.fromString(raProfileUuid))
                .stream()
                .map(cp -> {
                    SimplifiedComplianceProfileDto dto = new SimplifiedComplianceProfileDto();
                    dto.setUuid(cp.getUuid().toString());
                    dto.setName(cp.getName());
                    dto.setDescription(cp.getDescription());
                    return dto;
                })
                .toList();
    }

    @Override
    @ExternalAuthorization(resource = Resource.CERTIFICATE, action = ResourceAction.DETAIL,
            parentResource = Resource.RA_PROFILE, parentAction = ResourceAction.MEMBERS)
    public void evaluateCertificateRaProfilePermissions(SecuredUUID certificateUuid, SecuredParentUUID raProfileUuid) {
    }

    @Override
    public SecuredList<RaProfile> listRaProfilesAssociatedWithScepProfile(String scepProfileUuid,
            SecurityFilter filter) {
        List<RaProfile> raProfiles = raProfileRepository.findAllByScepProfileUuid(UUID.fromString(scepProfileUuid));
        return SecuredList.fromFilter(filter, raProfiles);
    }

    @Override
    @ExternalAuthorization(resource = Resource.RA_PROFILE, action = ResourceAction.DETAIL,
            parentResource = Resource.AUTHORITY, parentAction = ResourceAction.DETAIL)
    public RaProfileScepDetailResponseDto getScepForRaProfile(SecuredParentUUID authorityInstanceUuid,
            SecuredUUID raProfileUuid) throws NotFoundException {
        RaProfile raProfile = getRaProfileEntity(raProfileUuid);
        requireUnderAuthority(raProfile, authorityInstanceUuid, raProfileUuid);
        return raProfile.mapToScepDto();
    }

    @Override
    public Optional<ListingParent> listingParent() {
        return Optional.of(new ListingParent(Resource.AUTHORITY, ResourceAction.LIST, AUTHORITY_REF_PROPERTY));
    }

    @Override
    public NameAndUuidDto getResourceObjectInternal(UUID objectUuid) throws NotFoundException {
        return raProfileRepository.findResourceObject(objectUuid, RaProfile_.name);
    }

    @Override
    @ExternalAuthorization(resource = Resource.RA_PROFILE, action = ResourceAction.DETAIL)
    public NameAndUuidDto getResourceObjectExternal(SecuredUUID objectUuid) throws NotFoundException {
        RaProfile raProfile = raProfileRepository
                .findByUuid(objectUuid)
                .orElseThrow(() -> new NotFoundException(RaProfile.class, objectUuid.getValue()));
        if (raProfile.getAuthorityInstanceReference() != null) {
            authorizationEnforcer
                    .enforce(Resource.AUTHORITY, ResourceAction.DETAIL,
                            raProfile.getAuthorityInstanceReference().getSecuredUuid());
        }
        return new NameAndUuidDto(String.valueOf(objectUuid), raProfile.getName());
    }

    @Override
    @ExternalAuthorization(resource = Resource.RA_PROFILE, action = ResourceAction.LIST)
    public List<NameAndUuidDto> listResourceObjects(SecurityFilter filter, List<SearchFilterRequestDto> filters,
            PaginationRequestDto pagination) {
        return raProfileRepository.listResourceObjects(filter, RaProfile_.name);
    }

    @ExternalAuthorization(resource = Resource.RA_PROFILE, action = ResourceAction.DETAIL)
    // TODO - make private, service should not allow modifying RaProfile entity outside of it.
    public RaProfile getRaProfileEntity(SecuredUUID uuid) throws NotFoundException {
        return raProfileRepository.findByUuid(uuid).orElseThrow(() -> new NotFoundException(RaProfile.class, uuid));
    }

    @Override
    @ExternalAuthorization(resource = Resource.RA_PROFILE, action = ResourceAction.UPDATE)
    public void evaluatePermissionChain(SecuredUUID uuid) throws NotFoundException {
        RaProfile profile = getRaProfileEntity(uuid);
        if (profile.getAuthorityInstanceReference() == null) {
            return;
        }
        // Parent Permission evaluation - Authority Instance
        authorizationEnforcer
                .enforce(Resource.AUTHORITY, ResourceAction.DETAIL,
                        profile.getAuthorityInstanceReference().getSecuredUuid());

    }

    @Override
    @ExternalAuthorization(resource = Resource.APPROVAL_PROFILE, action = ResourceAction.LIST)
    public List<ApprovalProfileDto> getAssociatedApprovalProfiles(final String authorityInstanceUuid,
            final String raProfileUuid, final SecurityFilter securityFilter) throws NotFoundException {
        // Evaluate RA profile permissions
        ((RaProfileExternalService) AopContext.currentProxy())
                .getRaProfile(SecuredParentUUID.fromString(authorityInstanceUuid),
                        SecuredUUID.fromString(raProfileUuid));
        return approvalProfileService
                .getAssociatedApprovalProfiles(Resource.RA_PROFILE, UUID.fromString(raProfileUuid));
    }

    @Override
    @ExternalAuthorization(resource = Resource.APPROVAL_PROFILE, action = ResourceAction.DETAIL)
    public ApprovalProfileRelationDto associateApprovalProfile(String authorityInstanceUuid, String raProfileUuid,
            SecuredUUID approvalProfileUuid) throws NotFoundException {
        // Evaluate RA profile permissions
        ((RaProfileExternalService) AopContext.currentProxy())
                .getRaProfile(SecuredParentUUID.fromString(authorityInstanceUuid),
                        SecuredUUID.fromString(raProfileUuid));
        try {
            approvalProfileService
                    .associateApprovalProfile(approvalProfileUuid, Resource.RA_PROFILE, UUID.fromString(raProfileUuid));
        } catch (AlreadyExistException e) {
            throw new ValidationException(e.getMessage());
        }
        logger
                .info("There was registered new relation between Approval profile {} and RA profile {}",
                        approvalProfileUuid.getValue(), raProfileUuid);
        List<ApprovalProfileRelation> approvalProfileRelation = approvalProfileRelationRepository
                .findByResourceUuidAndResource(UUID.fromString(raProfileUuid), Resource.RA_PROFILE)
                .orElseThrow(() -> new NotFoundException(String
                        .format("Approval profile relation for RA Profile with UUID %s and Approval Profile with UUID %s not found",
                                raProfileUuid, approvalProfileUuid.getValue())));
        return approvalProfileRelation.getFirst().mapToDto();
    }

    @Override
    @ExternalAuthorization(resource = Resource.APPROVAL_PROFILE, action = ResourceAction.DETAIL)
    public void disassociateApprovalProfile(String authorityInstanceUuid, String raProfileUuid,
            SecuredUUID approvalProfileUuid) throws NotFoundException {
        // Evaluate RA profile permissions
        ((RaProfileExternalService) AopContext.currentProxy())
                .getRaProfile(SecuredParentUUID.fromString(authorityInstanceUuid),
                        SecuredUUID.fromString(raProfileUuid));
        approvalProfileService
                .disassociateApprovalProfile(approvalProfileUuid, Resource.RA_PROFILE, UUID.fromString(raProfileUuid));
    }

    @Override
    @ExternalAuthorization(resource = Resource.RA_PROFILE, action = ResourceAction.DETAIL,
            parentResource = Resource.AUTHORITY, parentAction = ResourceAction.DETAIL)
    public List<CertificateDetail> getAuthorityCertificateChain(SecuredParentUUID authorityUuid,
            SecuredUUID raProfileUuid) throws ConnectorException, NotFoundException {
        RaProfile raProfile = getRaProfileEntity(raProfileUuid);
        requireUnderAuthority(raProfile, authorityUuid, raProfileUuid);
        AuthorityInstanceReference authorityInstanceReference = authorityInstanceReferenceRepository
                .findByUuid(authorityUuid)
                .orElseThrow(() -> new NotFoundException(AuthorityInstanceReference.class, authorityUuid));
        AuthorityProviderAdapter adapter = authorityProviderAdapterFactory.forAuthority(authorityInstanceReference);
        List<AdapterOperationResult> caCertificatesResponse = adapter
                .getCaCertificates(authorityInstanceReference, raProfile);
        List<CertificateDetail> certificateDetailDtos = new ArrayList<>();
        for (AdapterOperationResult certificateDataResponse : caCertificatesResponse) {
            X509Certificate certificate;
            String fingerprint;
            try {
                certificate = CertificateUtil.parseCertificate(certificateDataResponse.certificateData());
                fingerprint = CertificateUtil.getThumbprint(certificate);
            } catch (java.security.cert.CertificateException | NoSuchAlgorithmException e) {
                logger
                        .warn("Cannot process certificate from CA certificate chain returned from authority of RA profile {}",
                                raProfile.getName());
                break;
            }

            Optional<Certificate> existingCertificate = certificateRepository.findByFingerprint(fingerprint);
            if (existingCertificate.isPresent()) {
                certificateDetailDtos.add(toDetail(existingCertificate.get()));
            } else {
                X509CertificateEntity modal = new X509CertificateEntity();
                CertificateUtil.prepareIssuedCertificate(modal, certificate);
                CertificateContent certificateContent = certificateContentRepository.findByFingerprint(fingerprint);
                if (certificateContent == null) {
                    certificateContent = new CertificateContent();
                    certificateContent
                            .setContent(
                                    CertificateUtil.normalizeCertificateContent(X509ObjectToString.toPem(certificate)));
                    certificateContent.setFingerprint(fingerprint);
                    certificateContentRepository.save(certificateContent);
                }
                modal.setFingerprint(fingerprint);
                modal.setCertificateContent(certificateContent);
                modal.setCertificateContentId(certificateContent.getId());
                certificateRepository.save(modal);
                certificateDetailDtos.add(toDetail(modal));
            }
        }
        return certificateDetailDtos;
    }

    private CertificateDetail toDetail(Certificate certificate) {
        CertificateDetail detail = certificate.mapToDto();
        typeHandlerRegistry.declareSupportedOperations(detail);
        return detail;
    }

    private void mergeAndValidateAttributes(AuthorityInstanceReference authorityInstanceRef,
            List<RequestAttribute> attributes) throws ConnectorException, AttributeException {
        logger
                .debug("Merging and validating attributes on authority instance {}. Request Attributes are: {}",
                        authorityInstanceRef, attributes);
        if (authorityInstanceRef.getConnector() == null) {
            throw new ValidationException(
                    ValidationError.create("Connector of the Authority is not available / deleted"));
        }

        AuthorityProviderAdapter adapter = authorityProviderAdapterFactory.forAuthority(authorityInstanceRef);

        // validate first by connector — rejection surfaces as ValidationException from the client,
        // infrastructure failures propagate as ConnectorException
        adapter.validateRaProfileAttributes(authorityInstanceRef, attributes);

        // list definitions
        List<BaseAttribute> definitions = adapter.listRaProfileAttributes(authorityInstanceRef);

        // validate and update definitions with attribute engine
        attributeEngine
                .validateUpdateDataAttributes(authorityInstanceRef.getConnectorUuid(), null, definitions, attributes);
    }

    private RaProfile createRaProfile(AddRaProfileRequestDto dto, AuthorityInstanceReference authorityInstanceRef) {
        RaProfile entity = new RaProfile();
        entity.setName(dto.getName());
        entity.setDescription(dto.getDescription());
        entity.setAuthorityInstanceReference(authorityInstanceRef);
        entity.setEnabled(dto.isEnabled() != null && dto.isEnabled());
        entity.setAuthorityInstanceName(authorityInstanceRef.getName());
        return entity;
    }

    /**
     * An edit through another authority moves the RA Profile there. The caller was authorized on the authority the URL
     * names, so the authority the RA Profile leaves is checked as well.
     */
    private void requireDetailOfAuthorityLeft(UUID authorityLeftUuid, SecuredParentUUID authorityUuid) {
        if (authorityLeftUuid != null && !authorityLeftUuid.equals(authorityUuid.getValue())) {
            authorizationEnforcer
                    .enforce(Resource.AUTHORITY, ResourceAction.DETAIL, SecuredUUID.fromUUID(authorityLeftUuid));
        }
    }

    /**
     * Holds the RA Profile's row lock until commit, so the authority read here, in a transaction of its own, is the one
     * this edit replaces. If another request moved the RA Profile after this edit checked the authority it leaves, the
     * edit is refused instead of taking the RA Profile out of an authority it was not checked against.
     */
    private void requireAuthorityLeftUnchanged(UUID raProfileUuid, UUID authorityLeftUuid) {
        raProfileRepository.findWithLockByUuid(raProfileUuid);
        UUID committedAuthorityUuid = separateReadOnlyTransactions
                .execute(status -> raProfileRepository
                        .findAuthorityInstanceReferenceUuidByUuid(raProfileUuid)
                        .orElse(null));
        if (!Objects.equals(committedAuthorityUuid, authorityLeftUuid)) {
            throw new ValidationException(ValidationError
                    .create("RA Profile was moved to another authority while it was being edited. Load it again and retry."));
        }
    }

    private void updateRaProfile(RaProfile entity, AuthorityInstanceReference authorityInstanceRef,
            EditRaProfileRequestDto dto) {
        entity.setDescription(dto.getDescription());
        entity.setAuthorityInstanceReference(authorityInstanceRef);
        if (dto.isEnabled() != null) {
            entity.setEnabled(dto.isEnabled() != null && dto.isEnabled());
        }
        entity.setAuthorityInstanceName(authorityInstanceRef.getName());

        setAuthorityCertificates(authorityInstanceRef, entity);
    }

    private RaProfileDto toDto(RaProfile raProfile) {
        RaProfileDto dto = raProfile.mapToDto();
        dto
                .getRenewalSettings()
                .setAuthorityRenewalInfoSupported(connectorCapabilityService
                        .supports(raProfile.getAuthorityInstanceReference(), FeatureFlag.CERTIFICATE_RENEWAL_INFO));
        return dto;
    }

    /**
     * Each RA Profile is written before the next is read, so a bulk change locks them one by one in this order: the
     * UUID order a deletion of RA Profiles or of ACME Profiles locks them in. The canonical text of a UUID sorts as
     * PostgreSQL sorts the uuid type.
     */
    private static List<SecuredUUID> inLockOrder(List<SecuredUUID> uuids) {
        return uuids.stream().sorted(Comparator.comparing(uuid -> uuid.getValue().toString())).toList();
    }

    private void deleteRaProfileInt(SecuredUUID uuid) throws NotFoundException {
        Set<UUID> lockedCertificates = lockForDeletion(List.of(uuid.getValue()));
        deleteReleasedRaProfile(uuid, lockedCertificates);
    }

    /**
     * Takes what deleting the RA Profiles writes in the order every other path takes it, before the first is deleted:
     * the ACME Profiles that default to them are released first, as an ACME Profile deletion or an activation of ACME
     * locks them before an RA Profile, then the RA Profiles, the ACME Accounts the database deletes with them and the
     * certificates detached from them are locked, each in UUID order.
     *
     * @return the certificates locked, the only ones the deletion detaches
     */
    private Set<UUID> lockForDeletion(List<UUID> raProfileUuids) {
        if (raProfileUuids.isEmpty()) {
            return Set.of();
        }
        acmeProfileWriter.removeDefaultRaProfiles(raProfileUuids);
        raProfileRepository.lockForDeletion(raProfileUuids);
        acmeAccountRepository.lockForDeletionByRaProfileUuids(raProfileUuids);
        return new HashSet<>(certificateRepository.lockByRaProfileUuids(raProfileUuids));
    }

    /**
     * Deletes an RA Profile once {@link #lockForDeletion} has run for it; a bulk deletion runs it for every RA Profile
     * it deletes before it deletes the first. A certificate moved to the RA Profile after the lock is left alone.
     */
    private void deleteReleasedRaProfile(SecuredUUID uuid, Set<UUID> lockedCertificates) throws NotFoundException {
        RaProfile raProfile = raProfileRepository
                .findByUuid(uuid)
                .orElseThrow(() -> new NotFoundException(RaProfile.class, uuid));
        requireNotEstDefault(raProfile);
        List<Certificate> certificates = certificateRepository
                .findByRaProfile(raProfile)
                .stream()
                .filter(certificate -> lockedCertificates.contains(certificate.getUuid()))
                .toList();
        for (Certificate certificate : certificates) {
            certificate.setRaProfile(null);
            certificate.setRaProfileUuid(null);
            certificateRepository.save(certificate);
            renewalWindowWriter.onRaProfileChanged(certificate, raProfile);
        }

        attributeEngine.deleteObjectAttributeContent(Resource.RA_PROFILE, raProfile.getUuid());
        commentService.removeObjectComments(Resource.RA_PROFILE, raProfile.getUuid());
        complianceProfileAssociationWriter.deleteAllForObject(Resource.RA_PROFILE, raProfile.getUuid());
        raProfileRepository.delete(raProfile);
    }

    /**
     * A protocol enrolls X.509 certificates only, so an RA Profile that one of them uses, whether it is activated for
     * the protocol or is the default of a protocol profile, must keep an authority that issues them. It is checked once
     * the edited authority and attributes are stored, because the connector answers from them, and the refusal rolls
     * the edit back. The activation is read after the row lock was taken, so one committed meanwhile counts.
     */
    private void requireX509WhileServingAProtocol(RaProfile raProfile) {
        boolean activated = raProfileRepository.isActivatedForAProtocol(raProfile.getUuid());
        boolean isDefault = !acmeProfileRepository.findByRaProfile(raProfile).isEmpty()
                || !scepProfileRepository.findByRaProfile(raProfile).isEmpty()
                || !cmpProfileRepository.findByRaProfile(raProfile).isEmpty()
                || !estProfileRepository.findAllByRaProfileUuid(raProfile.getUuid()).isEmpty();
        if (activated || isDefault) {
            authorityCertificateTypes.requireX509ForProtocol(raProfile);
        }
    }

    /**
     * An EST Profile serves its own label through its default RA Profile, so the RA Profile stays while one does. The
     * refusal counts them and names none: naming those the caller may list would ask the authorization service inside
     * this transaction, which in a bulk delete already holds the locks of the earlier items.
     */
    private void requireNotEstDefault(RaProfile raProfile) {
        int estProfiles = estProfileRepository.findAllByRaProfileUuid(raProfile.getUuid()).size();
        if (estProfiles > 0) {
            throw new ValidationException(
                    "Cannot remove as RA Profile is the default of EST Profiles (%d)".formatted(estProfiles));
        }
    }

    /**
     * The caller was authorized on the authority the URL names, so an RA Profile under another authority, or under
     * none, is not found there, in the words used for one that does not exist: the caller learns nothing of where it
     * is.
     */
    private static void requireUnderAuthority(RaProfile raProfile, SecuredParentUUID authorityUuid, SecuredUUID uuid)
            throws NotFoundException {
        if (!isUnderAuthority(raProfile, authorityUuid)) {
            throw new NotFoundException(RaProfile.class, uuid);
        }
    }

    private static boolean isUnderAuthority(RaProfile raProfile, SecuredParentUUID authorityUuid) {
        if (authorityUuid.getValue().equals(raProfile.getAuthorityInstanceReferenceUuid())) {
            return true;
        }
        logger.debug("RA Profile {} is not under authority {}", raProfile.getUuid(), authorityUuid);
        return false;
    }

    /** Authorized before the lookup, so a caller who may not see EST Profiles cannot tell which UUIDs exist. */
    private EstProfile resolveEstProfile(UUID estProfileUuid) throws NotFoundException {
        SecuredUUID securedUuid = SecuredUUID.fromUUID(estProfileUuid);
        authorizationEnforcer.enforce(Resource.EST_PROFILE, ResourceAction.DETAIL, securedUuid);
        return transactionTemplate
                .execute(status -> estProfileRepository.findByUuid(securedUuid))
                .orElseThrow(() -> new NotFoundException(EstProfile.class, estProfileUuid));
    }

    private void requireNameFreeAsEstLabel(String raProfileName) {
        if (!EstLabels.isUsable(raProfileName)) {
            throw new ValidationException("RA Profile name cannot be used as an EST label");
        }
        requireNoEstProfileNamed(raProfileName);
    }

    /** EST Profile names and the names of RA Profiles with EST activated share one namespace of EST labels. */
    private void requireNoEstProfileNamed(String raProfileName) {
        Optional<EstProfile> labelHolder = estProfileRepository.findByName(raProfileName);
        if (labelHolder.isPresent()) {
            throw new ValidationException(
                    "RA Profile name is already the label of EST Profile " + labelHolder.get().getName());
        }
    }

    private static UUID requireConnectorUuid(RaProfile raProfile) {
        AuthorityInstanceReference authority = raProfile.getAuthorityInstanceReference();
        if (authority == null || authority.getConnectorUuid() == null) {
            throw new ValidationException(
                    "Cannot activate EST protocol for RA profile without associated authority and its connector");
        }
        return authority.getConnectorUuid();
    }

    /**
     * What the activation was authorized and validated for is checked again under the RA Profile's row lock, since the
     * connector may have taken long to answer: an RA Profile moved to another authority meanwhile is not found, as one
     * not under the authority is, and one whose authority now has another connector had its issue attributes validated
     * by the wrong one. The label is checked again too: an EST Profile may have taken the name meanwhile.
     */
    private Optional<RaProfile> storeEstActivation(SecuredParentUUID authorityUuid, SecuredUUID uuid,
            UUID connectorUuid, EstProfile estProfile, String issueAttributes, String checkedAttributes) {
        return raProfileRepository
                .findWithLockByUuid(uuid.getValue())
                .filter(raProfile -> isUnderAuthority(raProfile, authorityUuid))
                .map(raProfile -> {
                    requireSameConnector(raProfile, connectorUuid);
                    requireSameAttributes(raProfile, connectorUuid, checkedAttributes);
                    requireNoEstProfileNamed(raProfile.getName());
                    RaProfileProtocolAttribute protocolAttribute = raProfile.getProtocolAttribute();
                    protocolAttribute.setEstIssueCertificateAttributes(issueAttributes);
                    protocolAttribute.setRaProfile(raProfile);
                    raProfileProtocolAttributeRepository.save(protocolAttribute);
                    raProfile.setEstProfile(estProfile);
                    raProfile.setProtocolAttribute(protocolAttribute);
                    return raProfileRepository.save(raProfile);
                });
    }

    /**
     * Locks the ACME profile before the RA Profile row, in the order a force delete of ACME profiles takes them, so
     * that neither waits for a row the other holds while holding one it needs. Throws when the profile was deleted
     * meanwhile.
     */
    private AcmeProfile lockAcmeProfileBeforeTheRaProfile(SecuredUUID acmeProfileUuid) throws NotFoundException {
        return acmeProfileRepository
                .findAndLockByUuid(acmeProfileUuid.getValue())
                .orElseThrow(() -> new NotFoundException(AcmeProfile.class, acmeProfileUuid));
    }

    /** For an activation that holds no lock while the connector answers: locks the row, then compares. */
    private void requireSameAttributesUnderLock(RaProfile raProfile, UUID connectorUuid, String checkedAttributes) {
        raProfileRepository.findWithLockByUuid(raProfile.getUuid());
        requireSameAttributes(raProfile, connectorUuid, checkedAttributes);
    }

    private void requireSameAttributes(RaProfile raProfile, UUID connectorUuid, String checkedAttributes) {
        if (!checkedAttributes.equals(serializedAttributesOf(raProfile.getUuid(), connectorUuid))) {
            throw new ValidationException(
                    "The attributes of the RA Profile changed at the same time; repeat the request");
        }
    }

    /**
     * The authority of the RA profile and the attributes of both, as the lookup of the certificate types reads them.
     */
    private String serializedAttributesOf(UUID raProfileUuid, UUID connectorUuid) {
        UUID authorityUuid = raProfileRepository.findAuthorityInstanceReferenceUuidByUuid(raProfileUuid).orElse(null);
        try {
            String authorityAttributes = authorityUuid == null
                    ? ""
                    : ATTRIBUTE_SERIALIZER
                            .writeValueAsString(attributeEngine
                                    .getObjectDataAttributesContent(ObjectAttributeContentInfo
                                            .builder(Resource.AUTHORITY, authorityUuid)
                                            .connector(connectorUuid)
                                            .build()));
            return authorityUuid + authorityAttributes
                    + ATTRIBUTE_SERIALIZER
                            .writeValueAsString(attributeEngine
                                    .getObjectDataAttributesContent(ObjectAttributeContentInfo
                                            .builder(Resource.RA_PROFILE, raProfileUuid)
                                            .connector(connectorUuid)
                                            .build()));
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("The attributes of the RA Profile cannot be compared", e);
        }
    }

    private static void requireSameConnector(RaProfile raProfile, UUID connectorUuid) {
        if (!connectorUuid.equals(raProfile.getAuthorityInstanceReference().getConnectorUuid())) {
            throw new ValidationException(
                    "The connector of the RA Profile's authority changed at the same time; repeat the request");
        }
    }

    private static List<ResponseAttribute> estIssueAttributes(String storedAttributes) {
        return AttributeEngine
                .getResponseAttributesFromBaseAttributes(
                        AttributeDefinitionUtils.deserialize(storedAttributes, BaseAttribute.class));
    }

    private void setAuthorityCertificates(AuthorityInstanceReference authorityInstanceRef, RaProfile raProfile) {
        try {
            List<CertificateDetail> certificateChain = getAuthorityCertificateChain(
                    SecuredParentUUID.fromUUID(authorityInstanceRef.getUuid()),
                    SecuredUUID.fromUUID(raProfile.getUuid()));
            raProfile
                    .setAuthorityCertificateUuid(
                            certificateChain.isEmpty() ? null : UUID.fromString(certificateChain.get(0).getUuid()));
        } catch (NotFoundException ignored) {
            // exception ignored since get CA certs from connector is optional
            logger
                    .debug("CA certificate chain not implemented for connector {}: {}",
                            authorityInstanceRef.getConnector().getName(),
                            authorityInstanceRef.getConnector().getUuid());
        } catch (Exception e) {
            logger.warn("CA certificate chain from RA profile authority could not be retrieved: {}", e.getMessage());
        }
    }

    // SETTERs

    private CommentInternalService commentService;
    private AuthorityCertificateTypes authorityCertificateTypes;
    private ComplianceProfileAssociationWriter complianceProfileAssociationWriter;
    private AcmeProfileWriter acmeProfileWriter;
    private AcmeAccountRepository acmeAccountRepository;
    private ConnectorCapabilityService connectorCapabilityService;
    private RenewalWindowWriter renewalWindowWriter;
    private RenewalInfoEnrolment renewalInfoEnrolment;

    @Autowired
    public void setRenewalInfoEnrolment(RenewalInfoEnrolment renewalInfoEnrolment) {
        this.renewalInfoEnrolment = renewalInfoEnrolment;
    }

    @Autowired
    public void setConnectorCapabilityService(ConnectorCapabilityService connectorCapabilityService) {
        this.connectorCapabilityService = connectorCapabilityService;
    }

    @Autowired
    public void setAcmeProfileWriter(AcmeProfileWriter acmeProfileWriter) {
        this.acmeProfileWriter = acmeProfileWriter;
    }

    @Autowired
    public void setAcmeAccountRepository(AcmeAccountRepository acmeAccountRepository) {
        this.acmeAccountRepository = acmeAccountRepository;
    }

    @Autowired
    public void setRenewalWindowWriter(RenewalWindowWriter renewalWindowWriter) {
        this.renewalWindowWriter = renewalWindowWriter;
    }

    private CertificateTypeHandlerRegistry typeHandlerRegistry;

    @Autowired
    public void setTypeHandlerRegistry(CertificateTypeHandlerRegistry typeHandlerRegistry) {
        this.typeHandlerRegistry = typeHandlerRegistry;
    }

    @Autowired
    public void setAuthorityCertificateTypes(AuthorityCertificateTypes authorityCertificateTypes) {
        this.authorityCertificateTypes = authorityCertificateTypes;
    }

    @Autowired
    public void setCommentService(CommentInternalService commentService) {
        this.commentService = commentService;
    }

    @Autowired
    public void setComplianceProfileAssociationWriter(
            ComplianceProfileAssociationWriter complianceProfileAssociationWriter) {
        this.complianceProfileAssociationWriter = complianceProfileAssociationWriter;
    }

    @Autowired
    public void setRaProfileRepository(RaProfileRepository raProfileRepository) {
        this.raProfileRepository = raProfileRepository;
    }

    @Autowired
    public void setAuthorityInstanceReferenceRepository(
            AuthorityInstanceReferenceRepository authorityInstanceReferenceRepository) {
        this.authorityInstanceReferenceRepository = authorityInstanceReferenceRepository;
    }

    @Autowired
    public void setCertificateRepository(CertificateRepository certificateRepository) {
        this.certificateRepository = certificateRepository;
    }

    @Autowired
    public void setAcmeProfileRepository(AcmeProfileRepository acmeProfileRepository) {
        this.acmeProfileRepository = acmeProfileRepository;
    }

    @Autowired
    public void setExtendedAttributeService(ExtendedAttributeService extendedAttributeService) {
        this.extendedAttributeService = extendedAttributeService;
    }

    @Autowired
    public void setComplianceService(ComplianceInternalService complianceService) {
        this.complianceService = complianceService;
    }

    @Autowired
    public void setComplianceProfileService(ComplianceProfileExternalService complianceProfileService) {
        this.complianceProfileService = complianceProfileService;
    }

    @Autowired
    public void setAuthorizationEnforcer(AuthorizationEnforcer authorizationEnforcer) {
        this.authorizationEnforcer = authorizationEnforcer;
    }

    @Autowired
    public void setRaProfileProtocolAttributeRepository(
            RaProfileProtocolAttributeRepository raProfileProtocolAttributeRepository) {
        this.raProfileProtocolAttributeRepository = raProfileProtocolAttributeRepository;
    }

    @Autowired
    public void setScepProfileRepository(ScepProfileRepository scepProfileRepository) {
        this.scepProfileRepository = scepProfileRepository;
    }

    @Autowired
    public void setCmpProfileRepository(CmpProfileRepository cmpProfileRepository) {
        this.cmpProfileRepository = cmpProfileRepository;
    }

    @Autowired
    public void setEstProfileRepository(EstProfileRepository estProfileRepository) {
        this.estProfileRepository = estProfileRepository;
    }

    @Autowired
    public void setApprovalProfileRelationRepository(
            ApprovalProfileRelationRepository approvalProfileRelationRepository) {
        this.approvalProfileRelationRepository = approvalProfileRelationRepository;
    }

    @Autowired
    public void setCertificateContentRepository(CertificateContentRepository certificateContentRepository) {
        this.certificateContentRepository = certificateContentRepository;
    }

    @Autowired
    public void setAttributeEngine(AttributeEngine attributeEngine) {
        this.attributeEngine = attributeEngine;
    }

    @Autowired
    public void setApprovalProfileService(ApprovalProfileExternalService approvalProfileService) {
        this.approvalProfileService = approvalProfileService;
    }

    @Autowired
    public void setRequestAttributeService(@Lazy RaProfileCertificateRequestAttributeService requestAttributeService) {
        this.requestAttributeService = requestAttributeService;
    }

    @Autowired
    public void setAuthorityProviderAdapterFactory(AuthorityProviderAdapterFactory authorityProviderAdapterFactory) {
        this.authorityProviderAdapterFactory = authorityProviderAdapterFactory;
    }

    @Autowired
    public void setTransactionManager(PlatformTransactionManager transactionManager) {
        this.transactionTemplate = new TransactionTemplate(transactionManager);
        separateReadOnlyTransactions = new TransactionTemplate(transactionManager);
        separateReadOnlyTransactions.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
        separateReadOnlyTransactions.setReadOnly(true);
    }
}
