package com.otilm.core.service.v2.impl;

import com.otilm.api.exception.AlreadyExistException;
import com.otilm.api.exception.AttributeException;
import com.otilm.api.exception.ConnectorException;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.client.certificate.SearchFilterRequestDto;
import com.otilm.api.model.client.compliance.v2.ComplianceInternalRuleRequestDto;
import com.otilm.api.model.client.compliance.v2.ComplianceProfileGroupsPatchRequestDto;
import com.otilm.api.model.client.compliance.v2.ComplianceProfileRequestDto;
import com.otilm.api.model.client.compliance.v2.ComplianceProfileRulesPatchRequestDto;
import com.otilm.api.model.client.compliance.v2.ComplianceProfileUpdateRequestDto;
import com.otilm.api.model.common.BulkActionMessageDto;
import com.otilm.api.model.common.NameAndUuidDto;
import com.otilm.api.model.connector.compliance.ComplianceGroupsResponseDto;
import com.otilm.api.model.connector.compliance.ComplianceRulesResponseDto;
import com.otilm.api.model.connector.compliance.v2.ComplianceGroupResponseDto;
import com.otilm.api.model.connector.compliance.v2.ComplianceRuleResponseDto;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.compliance.v2.ComplianceGroupListDto;
import com.otilm.api.model.core.compliance.v2.ComplianceProfileDto;
import com.otilm.api.model.core.compliance.v2.ComplianceProfileListDto;
import com.otilm.api.model.core.compliance.v2.ComplianceRuleListDto;
import com.otilm.api.model.core.connector.ConnectorDto;
import com.otilm.api.model.core.connector.FunctionGroupCode;
import com.otilm.api.model.core.other.ResourceObjectDto;
import com.otilm.api.model.core.scheduler.PaginationRequestDto;
import com.otilm.api.model.core.workflows.ConditionItemRequestDto;
import com.otilm.core.attribute.engine.AttributeEngine;
import com.otilm.core.client.ConnectorApiFactory;
import com.otilm.core.dao.entity.CertificateRequestEntity;
import com.otilm.core.dao.entity.ComplianceInternalRule;
import com.otilm.core.dao.entity.ComplianceProfile;
import com.otilm.core.dao.entity.ComplianceProfileAssociation;
import com.otilm.core.dao.entity.ComplianceProfile_;
import com.otilm.core.dao.entity.Connector;
import com.otilm.core.dao.entity.CryptographicKeyItem;
import com.otilm.core.dao.entity.X509CertificateRequestEntity;
import com.otilm.core.dao.entity.workflows.ConditionItem;
import com.otilm.core.dao.repository.CertificateRepository;
import com.otilm.core.dao.repository.CertificateRequestRepository;
import com.otilm.core.dao.repository.ComplianceInternalRuleRepository;
import com.otilm.core.dao.repository.ComplianceProfileAssociationRepository;
import com.otilm.core.dao.repository.ComplianceProfileRepository;
import com.otilm.core.dao.repository.ComplianceProfileRuleRepository;
import com.otilm.core.dao.repository.ConnectorRepository;
import com.otilm.core.dao.repository.CryptographicKeyItemRepository;
import com.otilm.core.dao.repository.workflows.ConditionItemRepository;
import com.otilm.core.model.auth.ResourceAction;
import com.otilm.core.security.authz.ExternalAuthorization;
import com.otilm.core.security.authz.SecuredUUID;
import com.otilm.core.security.authz.SecurityFilter;
import com.otilm.core.service.CommentInternalService;
import com.otilm.core.service.ResourceInternalService;
import com.otilm.core.service.handler.ComplianceProfileRuleHandler;
import com.otilm.core.service.v2.ComplianceProfileExternalService;
import com.otilm.core.service.v2.ComplianceProfileInternalService;
import com.otilm.core.service.writer.ComplianceProfileAssociationWriter;
import com.otilm.core.util.NullUtil;
import jakarta.persistence.EntityManager;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

@Service(Resource.Codes.COMPLIANCE_PROFILE)
@Transactional
public class ComplianceProfileServiceImpl
        implements
            ComplianceProfileExternalService,
            ComplianceProfileInternalService {

    private static final Logger logger = LoggerFactory.getLogger(ComplianceProfileServiceImpl.class);

    private ConnectorApiFactory connectorApiFactory;

    private ComplianceProfileRepository complianceProfileRepository;
    private ComplianceProfileRuleRepository complianceProfileRuleRepository;
    private ComplianceProfileAssociationRepository complianceProfileAssociationRepository;

    private ResourceInternalService resourceService;
    private ConnectorRepository connectorRepository;
    private ComplianceInternalRuleRepository internalRuleRepository;
    private ConditionItemRepository conditionItemRepository;

    private AttributeEngine attributeEngine;
    private ComplianceProfileRuleHandler ruleHandler;

    private CommentInternalService commentService;

    private CryptographicKeyItemRepository cryptographicKeyItemRepository;
    private CertificateRequestRepository certificateRequestRepository;
    private CertificateRepository certificateRepository;
    private ComplianceProfileAssociationWriter complianceProfileAssociationWriter;
    private EntityManager entityManager;

    @Autowired
    public void setCommentService(CommentInternalService commentService) {
        this.commentService = commentService;
    }

    @Autowired
    public void setConnectorApiFactory(ConnectorApiFactory connectorApiFactory) {
        this.connectorApiFactory = connectorApiFactory;
    }

    @Autowired
    public void setComplianceProfileRepository(ComplianceProfileRepository complianceProfileRepository) {
        this.complianceProfileRepository = complianceProfileRepository;
    }

    @Autowired
    public void setComplianceProfileAssociationRepository(
            ComplianceProfileAssociationRepository complianceProfileAssociationRepository) {
        this.complianceProfileAssociationRepository = complianceProfileAssociationRepository;
    }

    @Autowired
    public void setComplianceProfileRuleRepository(ComplianceProfileRuleRepository complianceProfileRuleRepository) {
        this.complianceProfileRuleRepository = complianceProfileRuleRepository;
    }

    @Autowired
    public void setResourceService(ResourceInternalService resourceService) {
        this.resourceService = resourceService;
    }

    @Autowired
    public void setConnectorRepository(ConnectorRepository connectorRepository) {
        this.connectorRepository = connectorRepository;
    }

    @Autowired
    public void setInternalRuleRepository(ComplianceInternalRuleRepository internalRuleRepository) {
        this.internalRuleRepository = internalRuleRepository;
    }

    @Autowired
    public void setConditionItemRepository(ConditionItemRepository conditionItemRepository) {
        this.conditionItemRepository = conditionItemRepository;
    }

    @Autowired
    public void setAttributeEngine(AttributeEngine attributeEngine) {
        this.attributeEngine = attributeEngine;
    }

    @Autowired
    public void setRuleHandler(ComplianceProfileRuleHandler ruleHandler) {
        this.ruleHandler = ruleHandler;
    }

    @Autowired
    public void setCryptographicKeyItemRepository(CryptographicKeyItemRepository cryptographicKeyItemRepository) {
        this.cryptographicKeyItemRepository = cryptographicKeyItemRepository;
    }

    @Autowired
    public void setCertificateRequestRepository(CertificateRequestRepository certificateRequestRepository) {
        this.certificateRequestRepository = certificateRequestRepository;
    }

    @Autowired
    public void setCertificateRepository(CertificateRepository certificateRepository) {
        this.certificateRepository = certificateRepository;
    }

    @Autowired
    public void setComplianceProfileAssociationWriter(
            ComplianceProfileAssociationWriter complianceProfileAssociationWriter) {
        this.complianceProfileAssociationWriter = complianceProfileAssociationWriter;
    }

    @Autowired
    public void setEntityManager(EntityManager entityManager) {
        this.entityManager = entityManager;
    }

    @Override
    @ExternalAuthorization(resource = Resource.COMPLIANCE_PROFILE, action = ResourceAction.LIST)
    public List<ComplianceProfileListDto> listComplianceProfiles(SecurityFilter filter) {
        return complianceProfileRepository
                .findUsingSecurityFilter(filter)
                .stream()
                .map(ComplianceProfile::mapToListDto)
                .toList();
    }

    @Override
    @ExternalAuthorization(resource = Resource.COMPLIANCE_PROFILE, action = ResourceAction.DETAIL)
    public ComplianceProfileDto getComplianceProfile(SecuredUUID uuid) throws NotFoundException, ConnectorException {
        return ruleHandler.mapComplianceProfileDto(uuid.getValue());
    }

    @Override
    @ExternalAuthorization(resource = Resource.COMPLIANCE_PROFILE, action = ResourceAction.CREATE)
    public ComplianceProfileDto createComplianceProfile(ComplianceProfileRequestDto request)
            throws AlreadyExistException, ConnectorException, NotFoundException, AttributeException {
        if (complianceProfileRepository.existsByName(request.getName())) {
            throw new AlreadyExistException(ComplianceProfile.class, request.getName());
        }
        attributeEngine.validateCustomAttributesContent(Resource.COMPLIANCE_PROFILE, request.getCustomAttributes());

        ComplianceProfile complianceProfile = new ComplianceProfile();
        complianceProfile.setName(request.getName());
        complianceProfile.setDescription(request.getDescription());
        complianceProfile = complianceProfileRepository.save(complianceProfile);

        ComplianceProfileDto complianceProfileDto = ruleHandler
                .updateComplianceProfileRules(complianceProfile, request);
        complianceProfileDto
                .setCustomAttributes(attributeEngine
                        .updateObjectCustomAttributesContent(Resource.COMPLIANCE_PROFILE, complianceProfile.getUuid(),
                                request.getCustomAttributes()));

        return complianceProfileDto;
    }

    @Override
    @ExternalAuthorization(resource = Resource.COMPLIANCE_PROFILE, action = ResourceAction.UPDATE)
    public ComplianceProfileDto updateComplianceProfile(SecuredUUID uuid, ComplianceProfileUpdateRequestDto request)
            throws NotFoundException, ConnectorException, AttributeException {
        ComplianceProfile complianceProfile = complianceProfileRepository
                .findWithAssociationsByUuid(uuid.getValue())
                .orElseThrow(() -> new NotFoundException(ComplianceProfile.class, uuid));
        attributeEngine.validateCustomAttributesContent(Resource.COMPLIANCE_PROFILE, request.getCustomAttributes());
        if (!Objects.equals(complianceProfile.getDescription(), request.getDescription())) {
            complianceProfile.setDescription(request.getDescription());
            complianceProfile = complianceProfileRepository.save(complianceProfile);
        }

        ComplianceProfileDto complianceProfileDto = ruleHandler
                .updateComplianceProfileRules(complianceProfile, request);
        complianceProfileDto
                .setCustomAttributes(attributeEngine
                        .updateObjectCustomAttributesContent(Resource.COMPLIANCE_PROFILE, complianceProfile.getUuid(),
                                request.getCustomAttributes()));

        return complianceProfileDto;
    }

    @Override
    @ExternalAuthorization(resource = Resource.COMPLIANCE_PROFILE, action = ResourceAction.DELETE)
    public void deleteComplianceProfile(SecuredUUID uuid) throws NotFoundException {
        ComplianceProfile complianceProfile = complianceProfileRepository
                .findWithAssociationsByUuid(uuid.getValue())
                .orElseThrow(() -> new NotFoundException(ComplianceProfile.class, uuid));
        deleteComplianceProfile(complianceProfile, false);
    }

    @Override
    @ExternalAuthorization(resource = Resource.COMPLIANCE_PROFILE, action = ResourceAction.DELETE)
    public List<BulkActionMessageDto> bulkDeleteComplianceProfiles(List<SecuredUUID> uuids) {
        List<BulkActionMessageDto> messages = new ArrayList<>();
        for (SecuredUUID uuid : uuids) {
            logger.debug("Deleting compliance profile with UUID: {}", uuid);
            ComplianceProfile complianceProfile = null;
            try {
                complianceProfile = complianceProfileRepository
                        .findWithAssociationsByUuid(uuid.getValue())
                        .orElseThrow(() -> new NotFoundException(ComplianceProfile.class, uuid));
                deleteComplianceProfile(complianceProfile, false);
            } catch (Exception e) {
                logger.warn("Unable to delete the Compliance Profile with UUID {}: {}", uuid, e.getMessage());
                messages
                        .add(BulkActionMessageDto
                                .failure(uuid.toString(), complianceProfile != null ? complianceProfile.getName() : "",
                                        e, "Delete failed"));
            }
        }

        return messages;
    }

    @Override
    @ExternalAuthorization(resource = Resource.COMPLIANCE_PROFILE, action = ResourceAction.DELETE)
    public List<BulkActionMessageDto> forceDeleteComplianceProfiles(List<SecuredUUID> uuids) {
        List<BulkActionMessageDto> messages = new ArrayList<>();
        for (SecuredUUID uuid : uuids) {
            logger.debug("Force deleting compliance profile with UUID: {}", uuid);
            ComplianceProfile complianceProfile = null;
            try {
                complianceProfile = complianceProfileRepository
                        .findWithAssociationsByUuid(uuid.getValue())
                        .orElseThrow(() -> new NotFoundException(ComplianceProfile.class, uuid));
                deleteComplianceProfile(complianceProfile, true);
            } catch (Exception e) {
                logger.warn("Unable to force delete the Compliance Profile with UUID {}: {}", uuid, e.getMessage());
                messages
                        .add(BulkActionMessageDto
                                .failure(uuid.toString(), complianceProfile != null ? complianceProfile.getName() : "",
                                        e, "Delete failed"));
            }
        }

        return messages;
    }

    @Override
    @ExternalAuthorization(resource = Resource.COMPLIANCE_PROFILE, action = ResourceAction.LIST)
    public List<ComplianceRuleListDto> getComplianceRules(UUID connectorUuid, String kind, Resource resource,
            String type, String format) throws NotFoundException, ConnectorException {
        if (resource != null && !resource.complianceSubject()) {
            throw new ValidationException(
                    "Cannot list compliance rules for resource %s. Resource does not support compliance check"
                            .formatted(resource.getLabel()));
        }

        // load internal rules if no connector uuid is specified
        List<ComplianceRuleListDto> complianceRules = new ArrayList<>();
        if (connectorUuid == null) {
            List<ComplianceInternalRule> internalRules = resource != null
                    ? internalRuleRepository.findByResource(resource)
                    : internalRuleRepository.findAll();
            for (ComplianceInternalRule internalRule : internalRules) {
                complianceRules.add(internalRule.mapToComplianceRuleListDto());
            }
            return complianceRules;
        }

        Connector connector = connectorRepository
                .findByUuid(connectorUuid)
                .orElseThrow(() -> new NotFoundException(Connector.class, connectorUuid));
        ConnectorDto connectorDto = connector.mapToDto();
        FunctionGroupCode complianceFunctionGroup = ComplianceProfileRuleHandler
                .validateComplianceProvider(connectorDto, kind);
        if (complianceFunctionGroup == FunctionGroupCode.COMPLIANCE_PROVIDER_V2) {
            List<ComplianceRuleResponseDto> providerRules = resource == null
                    ? connectorApiFactory
                            .getComplianceApiClientV2(connectorDto)
                            .getComplianceRules(connectorDto, kind, null, null, null)
                    : connectorApiFactory
                            .getComplianceApiClientV2(connectorDto)
                            .getComplianceRules(connectorDto, kind, resource, type, format);
            for (ComplianceRuleResponseDto providerRule : providerRules) {
                ComplianceRuleListDto dto = new ComplianceRuleListDto();
                dto.setUuid(providerRule.getUuid());
                dto.setName(providerRule.getName());
                dto.setDescription(providerRule.getDescription());
                dto.setConnectorUuid(connectorUuid);
                dto.setKind(kind);
                dto.setGroupUuid(providerRule.getGroupUuid());
                dto.setResource(providerRule.getResource());
                dto.setType(providerRule.getType());
                dto.setFormat(providerRule.getFormat());
                dto.setAttributes(providerRule.getAttributes());
                complianceRules.add(dto);
            }
        } else {
            if (resource != null && resource != Resource.CERTIFICATE) {
                return List.of();
            }
            List<ComplianceRulesResponseDto> providerRules = connectorApiFactory
                    .getComplianceApiClient(connectorDto)
                    .getComplianceRules(connectorDto, kind, type == null ? null : List.of(type));
            for (ComplianceRulesResponseDto providerRule : providerRules) {
                ComplianceRuleListDto dto = new ComplianceRuleListDto();
                dto.setUuid(UUID.fromString(providerRule.getUuid()));
                dto.setName(providerRule.getName());
                dto.setDescription(providerRule.getDescription());
                dto.setConnectorUuid(connectorUuid);
                dto.setKind(kind);
                dto.setGroupUuid(NullUtil.parseUuidOrNull(providerRule.getGroupUuid()));
                dto.setResource(Resource.CERTIFICATE);
                dto.setAttributes(providerRule.getAttributes());
                complianceRules.add(dto);
            }
        }

        return complianceRules;
    }

    @Override
    @ExternalAuthorization(resource = Resource.COMPLIANCE_PROFILE, action = ResourceAction.LIST)
    public List<ComplianceGroupListDto> getComplianceGroups(UUID connectorUuid, String kind, Resource resource)
            throws NotFoundException, ConnectorException {
        List<ComplianceGroupListDto> complianceGroups = new ArrayList<>();

        Connector connector = connectorRepository
                .findByUuid(connectorUuid)
                .orElseThrow(() -> new NotFoundException(Connector.class, connectorUuid));
        ConnectorDto connectorDto = connector.mapToDto();
        FunctionGroupCode complianceFunctionGroup = ComplianceProfileRuleHandler
                .validateComplianceProvider(connectorDto, kind);
        if (complianceFunctionGroup == FunctionGroupCode.COMPLIANCE_PROVIDER_V2) {
            List<ComplianceGroupResponseDto> providerGroups = connectorApiFactory
                    .getComplianceApiClientV2(connectorDto)
                    .getComplianceGroups(connectorDto, kind, resource);
            for (ComplianceGroupResponseDto providerGroup : providerGroups) {
                ComplianceGroupListDto dto = new ComplianceGroupListDto();
                dto.setUuid(providerGroup.getUuid());
                dto.setName(providerGroup.getName());
                dto.setDescription(providerGroup.getDescription());
                dto.setConnectorUuid(connectorUuid);
                dto.setKind(kind);
                dto.setResource(providerGroup.getResource());
                complianceGroups.add(dto);
            }
        } else {
            List<ComplianceGroupsResponseDto> providerGroups = connectorApiFactory
                    .getComplianceApiClient(connectorDto)
                    .getComplianceGroups(connectorDto, kind);
            for (ComplianceGroupsResponseDto providerGroup : providerGroups) {
                ComplianceGroupListDto dto = new ComplianceGroupListDto();
                dto.setUuid(UUID.fromString(providerGroup.getUuid()));
                dto.setName(providerGroup.getName());
                dto.setDescription(providerGroup.getDescription());
                dto.setConnectorUuid(connectorUuid);
                dto.setKind(kind);
                dto.setResource(Resource.CERTIFICATE);
                complianceGroups.add(dto);
            }
        }

        return complianceGroups;
    }

    @Override
    @ExternalAuthorization(resource = Resource.COMPLIANCE_PROFILE, action = ResourceAction.LIST)
    public List<ComplianceRuleListDto> getComplianceGroupRules(UUID groupUuid, UUID connectorUuid, String kind)
            throws NotFoundException, ConnectorException {
        Connector connector = connectorRepository
                .findByUuid(connectorUuid)
                .orElseThrow(() -> new NotFoundException(Connector.class, connectorUuid));
        ConnectorDto connectorDto = connector.mapToDto();
        FunctionGroupCode complianceFunctionGroup = ComplianceProfileRuleHandler
                .validateComplianceProvider(connectorDto, kind);
        if (complianceFunctionGroup == FunctionGroupCode.COMPLIANCE_PROVIDER_V2) {
            return connectorApiFactory
                    .getComplianceApiClientV2(connectorDto)
                    .getComplianceGroupRules(connectorDto, kind, groupUuid)
                    .stream()
                    .map(providerRule -> {
                        ComplianceRuleListDto dto = new ComplianceRuleListDto();
                        dto.setUuid(providerRule.getUuid());
                        dto.setName(providerRule.getName());
                        dto.setDescription(providerRule.getDescription());
                        dto.setConnectorUuid(connectorUuid);
                        dto.setKind(kind);
                        dto.setGroupUuid(providerRule.getGroupUuid());
                        dto.setResource(providerRule.getResource());
                        dto.setType(providerRule.getType());
                        dto.setFormat(providerRule.getFormat());
                        dto.setAttributes(providerRule.getAttributes());
                        return dto;
                    })
                    .toList();
        }

        return connectorApiFactory
                .getComplianceApiClient(connectorDto)
                .getComplianceGroupRules(connectorDto, kind, groupUuid.toString())
                .stream()
                .map(providerRule -> {
                    ComplianceRuleListDto dto = new ComplianceRuleListDto();
                    dto.setUuid(UUID.fromString(providerRule.getUuid()));
                    dto.setName(providerRule.getName());
                    dto.setDescription(providerRule.getDescription());
                    dto.setConnectorUuid(connectorUuid);
                    dto.setKind(kind);
                    dto.setGroupUuid(NullUtil.parseUuidOrNull(providerRule.getGroupUuid()));
                    dto.setResource(Resource.CERTIFICATE);
                    dto.setAttributes(providerRule.getAttributes());
                    return dto;
                })
                .toList();
    }

    @Override
    @ExternalAuthorization(resource = Resource.COMPLIANCE_PROFILE, action = ResourceAction.UPDATE)
    public ComplianceRuleListDto createComplianceInternalRule(ComplianceInternalRuleRequestDto request)
            throws AlreadyExistException {
        if (internalRuleRepository.existsByName(request.getName())) {
            throw new AlreadyExistException("Compliance internal rule with same name already exists.");
        }

        ComplianceInternalRule internalRule = new ComplianceInternalRule();
        internalRule.setName(request.getName());
        internalRule.setDescription(request.getDescription());
        internalRule.setResource(request.getResource());
        internalRuleRepository.save(internalRule);
        internalRule.setConditionItems(createConditionItems(request.getConditionItems(), internalRule));

        return internalRule.mapToComplianceRuleListDto();
    }

    @Override
    @ExternalAuthorization(resource = Resource.COMPLIANCE_PROFILE, action = ResourceAction.UPDATE)
    public ComplianceRuleListDto updateComplianceInternalRule(UUID internalRuleUuid,
            ComplianceInternalRuleRequestDto request) throws NotFoundException {
        ComplianceInternalRule internalRule = internalRuleRepository
                .findByUuid(internalRuleUuid)
                .orElseThrow(() -> new NotFoundException(ComplianceInternalRule.class, internalRuleUuid));
        conditionItemRepository.deleteAll(internalRule.getConditionItems());

        internalRule.setName(request.getName());
        internalRule.setDescription(request.getDescription());
        internalRule.setResource(request.getResource());
        internalRule.setConditionItems(createConditionItems(request.getConditionItems(), internalRule));
        internalRuleRepository.save(internalRule);

        return internalRule.mapToComplianceRuleListDto();
    }

    @Override
    @ExternalAuthorization(resource = Resource.COMPLIANCE_PROFILE, action = ResourceAction.UPDATE)
    public void deleteComplianceInternalRule(UUID internalRuleUuid) throws NotFoundException {
        ComplianceInternalRule internalRule = internalRuleRepository
                .findByUuid(internalRuleUuid)
                .orElseThrow(() -> new NotFoundException(ComplianceInternalRule.class, internalRuleUuid));

        Long associatedProfilesCount = complianceProfileRepository
                .countByComplianceRulesInternalRuleUuid(internalRuleUuid);
        if (associatedProfilesCount > 0) {
            List<String> profileNames = complianceProfileRepository
                    .findNamesByComplianceRulesInternalRuleUuid(internalRuleUuid);
            throw new ValidationException(
                    "Cannot delete the compliance internal rule as it is associated to compliance profiles: %s"
                            .formatted(String.join(", ", profileNames)));
        }
        internalRuleRepository.delete(internalRule);
    }

    @Override
    @ExternalAuthorization(resource = Resource.COMPLIANCE_PROFILE, action = ResourceAction.UPDATE)
    public void patchComplianceProfileRules(SecuredUUID uuid, ComplianceProfileRulesPatchRequestDto request)
            throws NotFoundException, ConnectorException {
        if (!complianceProfileRepository.existsById(uuid.getValue())) {
            throw new NotFoundException(ComplianceProfile.class, uuid.getValue());
        }

        if (request.getConnectorUuid() == null) {
            // internal rule
            if (request.isRemoval() && !complianceProfileRuleRepository
                    .existsByComplianceProfileUuidAndInternalRuleUuid(uuid.getValue(), request.getRuleUuid())) {
                throw new NotFoundException("Compliance profile does not have assigned internal rule with UUID %s"
                        .formatted(request.getRuleUuid()));
            }

            complianceProfileRuleRepository
                    .deleteByComplianceProfileUuidAndInternalRuleUuid(uuid.getValue(), request.getRuleUuid());
            if (!request.isRemoval()) {
                ruleHandler.createComplianceProfileInternalRuleAssoc(uuid.getValue(), request.getRuleUuid());
            }
        } else {
            // provider rule
            if (request.isRemoval() && !complianceProfileRuleRepository
                    .existsByComplianceProfileUuidAndConnectorUuidAndKindAndComplianceRuleUuid(uuid.getValue(),
                            request.getConnectorUuid(), request.getKind(), request.getRuleUuid())) {
                throw new NotFoundException(
                        "Compliance profile does not have assigned rule with UUID %s from connector %s and kind %s"
                                .formatted(request.getRuleUuid(), request.getConnectorUuid(), request.getKind()));
            }

            complianceProfileRuleRepository
                    .deleteByComplianceProfileUuidAndConnectorUuidAndKindAndComplianceRuleUuid(uuid.getValue(),
                            request.getConnectorUuid(), request.getKind(), request.getRuleUuid());
            if (!request.isRemoval()) {
                ComplianceRuleResponseDto providerRule = ruleHandler
                        .getProviderRule(request.getConnectorUuid(), request.getKind(), request.getRuleUuid());
                ruleHandler
                        .createComplianceProfileProviderRuleAssoc(uuid.getValue(), request.getConnectorUuid(),
                                request.getKind(), providerRule, request.getAttributes());
            }
        }
    }

    @Override
    @ExternalAuthorization(resource = Resource.COMPLIANCE_PROFILE, action = ResourceAction.UPDATE)
    public void patchComplianceProfileGroups(SecuredUUID uuid, ComplianceProfileGroupsPatchRequestDto request)
            throws ConnectorException, NotFoundException {
        if (!complianceProfileRepository.existsById(uuid.getValue())) {
            throw new NotFoundException(ComplianceProfile.class, uuid.getValue());
        }
        if (request.isRemoval() && !complianceProfileRuleRepository
                .existsByComplianceProfileUuidAndConnectorUuidAndKindAndComplianceGroupUuid(uuid.getValue(),
                        request.getConnectorUuid(), request.getKind(), request.getGroupUuid())) {
            throw new NotFoundException(
                    "Compliance profile does not have assigned group with UUID %s from connector %s and kind %s"
                            .formatted(request.getGroupUuid(), request.getConnectorUuid(), request.getKind()));
        }

        complianceProfileRuleRepository
                .deleteByComplianceProfileUuidAndConnectorUuidAndKindAndComplianceGroupUuid(uuid.getValue(),
                        request.getConnectorUuid(), request.getKind(), request.getGroupUuid());
        if (!request.isRemoval()) {
            ComplianceGroupResponseDto providerGroup = ruleHandler
                    .getProviderGroup(request.getConnectorUuid(), request.getKind(), request.getGroupUuid());
            ruleHandler
                    .createComplianceProfileProviderGroupAssoc(uuid.getValue(), request.getConnectorUuid(),
                            request.getKind(), providerGroup);
        }
    }

    @Override
    @ExternalAuthorization(resource = Resource.COMPLIANCE_PROFILE, action = ResourceAction.DETAIL)
    public List<ResourceObjectDto> getAssociations(SecuredUUID uuid) throws NotFoundException {
        ComplianceProfile complianceProfile = complianceProfileRepository
                .findByUuid(uuid)
                .orElseThrow(() -> new NotFoundException(ComplianceProfile.class, uuid));

        return getExistingAssociatedObjects(complianceProfile);
    }

    @Override
    @ExternalAuthorization(resource = Resource.COMPLIANCE_PROFILE, action = ResourceAction.LIST)
    public List<ComplianceProfileListDto> getAssociatedComplianceProfiles(Resource resource,
            UUID associationObjectUuid) {
        List<ComplianceProfileAssociation> associations = complianceProfileAssociationRepository
                .findDistinctByResourceAndObjectUuid(resource, associationObjectUuid);

        return associations.stream().map(a -> a.getComplianceProfile().mapToListDto()).toList();
    }

    @Override
    @ExternalAuthorization(resource = Resource.COMPLIANCE_PROFILE, action = ResourceAction.UPDATE)
    // The writer owns the transaction, so its checked exceptions reach the caller.
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    public void associateComplianceProfile(SecuredUUID uuid, Resource resource, UUID associationObjectUuid)
            throws NotFoundException, AlreadyExistException {
        if (!complianceProfileRepository.existsById(uuid.getValue())) {
            throw new NotFoundException(ComplianceProfile.class, uuid.getValue());
        }
        if (!isAssociable(resource)) {
            throw new ValidationException(
                    "Compliance profiles cannot be associated with %s".formatted(resource.getLabel()));
        }

        complianceProfileAssociationWriter.create(uuid.getValue(), resource, associationObjectUuid);
    }

    /**
     * The resources whose associations compliance checks read: an association with any other would never be used.
     */
    private static boolean isAssociable(Resource resource) {
        return resource.hasComplianceProfiles() || resource.complianceSubject()
                || resource == Resource.CRYPTOGRAPHIC_KEY_ITEM;
    }

    @Override
    @ExternalAuthorization(resource = Resource.COMPLIANCE_PROFILE, action = ResourceAction.UPDATE)
    public void disassociateComplianceProfile(SecuredUUID uuid, Resource resource, UUID associationObjectUuid)
            throws NotFoundException {
        if (!complianceProfileRepository.existsById(uuid.getValue())) {
            throw new NotFoundException(ComplianceProfile.class, uuid.getValue());
        }
        if (!complianceProfileAssociationRepository
                .existsByComplianceProfileUuidAndResourceAndObjectUuid(uuid.getValue(), resource,
                        associationObjectUuid)) {
            throw new NotFoundException("Compliance profile is not associated to %s with UUID %s"
                    .formatted(resource.getLabel(), associationObjectUuid));
        }

        complianceProfileAssociationWriter.delete(uuid.getValue(), resource, associationObjectUuid);
    }

    @Override
    public NameAndUuidDto getResourceObjectInternal(UUID objectUuid) throws NotFoundException {
        return complianceProfileRepository.findResourceObject(objectUuid, ComplianceProfile_.name);
    }

    @Override
    @ExternalAuthorization(resource = Resource.COMPLIANCE_PROFILE, action = ResourceAction.DETAIL)
    public NameAndUuidDto getResourceObjectExternal(SecuredUUID objectUuid) throws NotFoundException {
        return complianceProfileRepository.findResourceObject(objectUuid.getValue(), ComplianceProfile_.name);
    }

    @Override
    @ExternalAuthorization(resource = Resource.COMPLIANCE_PROFILE, action = ResourceAction.LIST)
    public List<NameAndUuidDto> listResourceObjects(SecurityFilter filter, List<SearchFilterRequestDto> filters,
            PaginationRequestDto pagination) {
        return complianceProfileRepository.listResourceObjects(filter, ComplianceProfile_.name);
    }

    @Override
    @ExternalAuthorization(resource = Resource.COMPLIANCE_PROFILE, action = ResourceAction.UPDATE)
    public void evaluatePermissionChain(SecuredUUID uuid) throws NotFoundException {
        complianceProfileRepository
                .findByUuid(uuid)
                .orElseThrow(() -> new NotFoundException(ComplianceProfile.class, uuid));
    }

    /**
     * An association can outlive its object (see {@link ComplianceProfileAssociationWriter}); such an association is
     * left out instead of failing the whole list.
     */
    private List<ResourceObjectDto> getExistingAssociatedObjects(ComplianceProfile complianceProfile) {
        List<ResourceObjectDto> associatedObjects = new ArrayList<>();
        for (ComplianceProfileAssociation association : complianceProfile.getAssociations()) {
            try {
                associatedObjects.add(getAssociatedObject(association.getResource(), association.getObjectUuid()));
            } catch (NotFoundException e) {
                logger
                        .warn("Compliance profile {} is associated with {} {}, which no longer exists",
                                complianceProfile.getUuid(), association.getResource().getLabel(),
                                association.getObjectUuid());
            }
        }
        return associatedObjects;
    }

    private ResourceObjectDto getAssociatedObject(Resource resource, UUID objectUuid) throws NotFoundException {
        return switch (resource) {
            case CRYPTOGRAPHIC_KEY_ITEM -> getAssociatedKeyItem(objectUuid);
            case CERTIFICATE_REQUEST -> getAssociatedCertificateRequest(objectUuid);
            default -> resourceService.getResourceObject(resource, objectUuid);
        };
    }

    /**
     * A key item has no lookup of its own, so it is read with DETAIL on its key, as its compliance result is.
     */
    private ResourceObjectDto getAssociatedKeyItem(UUID keyItemUuid) throws NotFoundException {
        CryptographicKeyItem keyItem = cryptographicKeyItemRepository
                .findByUuid(keyItemUuid)
                .orElseThrow(() -> new NotFoundException(CryptographicKeyItem.class, keyItemUuid));
        resourceService.getResourceObject(Resource.CRYPTOGRAPHIC_KEY, keyItem.getKeyUuid());
        return new ResourceObjectDto(Resource.CRYPTOGRAPHIC_KEY_ITEM, keyItemUuid, keyItem.getName());
    }

    /**
     * A certificate request has no lookup of its own, so it is read with DETAIL on the certificate it was submitted
     * for. A request no certificate refers to is treated as gone.
     */
    private ResourceObjectDto getAssociatedCertificateRequest(UUID certificateRequestUuid) throws NotFoundException {
        CertificateRequestEntity certificateRequest = certificateRequestRepository
                .findByUuid(certificateRequestUuid)
                .orElseThrow(() -> new NotFoundException(CertificateRequestEntity.class, certificateRequestUuid));
        UUID certificateUuid = certificateRepository
                .findUuidsByCertificateRequestUuid(certificateRequestUuid)
                .stream()
                .findFirst()
                .orElseThrow(() -> new NotFoundException(CertificateRequestEntity.class, certificateRequestUuid));
        resourceService.getResourceObject(Resource.CERTIFICATE, certificateUuid);
        X509CertificateRequestEntity x509Request = X509CertificateRequestEntity.fromOrNull(certificateRequest);
        String name = certificateRequest.getCommonName();
        if (name == null && x509Request != null) {
            name = x509Request.getSubjectDn();
        }
        return new ResourceObjectDto(Resource.CERTIFICATE_REQUEST, certificateRequestUuid, name);
    }

    private void deleteComplianceProfile(ComplianceProfile complianceProfile, boolean isForce) {
        if (!isForce) {
            List<ResourceObjectDto> associations = getExistingAssociatedObjects(complianceProfile);
            if (!associations.isEmpty()) {
                String associatedObjects = String
                        .join(", ",
                                associations
                                        .stream()
                                        .map(a -> "%s '%s'".formatted(a.getResource().getLabel(), a.getName()))
                                        .toList());
                throw new ValidationException(
                        "Unable to delete compliance profile due to associated resource objects: " + associatedObjects);
            }
        }

        complianceProfileAssociationWriter.deleteAllOfProfile(complianceProfile.getUuid());
        // The bulk delete leaves the loaded associations managed, still referring to the profile removed below
        complianceProfile.getAssociations().forEach(entityManager::detach);
        attributeEngine.deleteObjectAttributeContent(Resource.COMPLIANCE_PROFILE, complianceProfile.getUuid());

        commentService.removeObjectComments(Resource.COMPLIANCE_PROFILE, complianceProfile.getUuid());
        complianceProfileRepository.delete(complianceProfile);
    }

    private Set<ConditionItem> createConditionItems(List<ConditionItemRequestDto> conditionItemRequestDtos,
            ComplianceInternalRule internalRule) {
        Set<ConditionItem> conditionItems = new HashSet<>();
        for (ConditionItemRequestDto conditionItemRequestDto : conditionItemRequestDtos) {
            if (conditionItemRequestDto.getFieldSource() == null || conditionItemRequestDto.getFieldIdentifier() == null
                    || conditionItemRequestDto.getOperator() == null) {
                throw new ValidationException("Missing field source, field identifier or operator in a condition.");
            }

            ConditionItem conditionItem = new ConditionItem();
            conditionItem.setComplianceInternalRule(internalRule);
            conditionItem.setFieldSource(conditionItemRequestDto.getFieldSource());
            conditionItem.setFieldIdentifier(conditionItemRequestDto.getFieldIdentifier());
            conditionItem.setOperator(conditionItemRequestDto.getOperator());
            conditionItem.setValue(conditionItemRequestDto.getValue());
            conditionItemRepository.save(conditionItem);

            conditionItems.add(conditionItem);
        }
        return conditionItems;
    }
}
