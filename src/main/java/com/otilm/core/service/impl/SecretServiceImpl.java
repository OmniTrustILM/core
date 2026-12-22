package com.otilm.core.service.impl;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.otilm.api.exception.AlreadyExistException;
import com.otilm.api.exception.AttributeException;
import com.otilm.api.exception.ConnectorException;
import com.otilm.api.exception.ConnectorProblemException;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.exception.SecretOperationException;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.client.approval.ApprovalStatusEnum;
import com.otilm.api.model.client.attribute.RequestAttribute;
import com.otilm.api.model.client.certificate.SearchFilterRequestDto;
import com.otilm.api.model.client.certificate.SearchRequestDto;
import com.otilm.api.model.client.dashboard.StatisticsDto;
import com.otilm.api.model.common.NameAndUuidDto;
import com.otilm.api.model.common.PaginationResponseDto;
import com.otilm.api.model.common.attribute.common.AttributeType;
import com.otilm.api.model.common.attribute.common.BaseAttribute;
import com.otilm.api.model.common.attribute.v3.content.data.ResourceObjectContentData;
import com.otilm.api.model.common.attribute.v3.content.data.ResourceSecretContentData;
import com.otilm.api.model.common.error.ErrorCode;
import com.otilm.api.model.connector.secrets.CreateSecretRequestDto;
import com.otilm.api.model.connector.secrets.SecretContentResponseDto;
import com.otilm.api.model.connector.secrets.SecretOperationRequest;
import com.otilm.api.model.connector.secrets.SecretResponseDto;
import com.otilm.api.model.connector.secrets.SecretType;
import com.otilm.api.model.connector.secrets.UpdateSecretRequestDto;
import com.otilm.api.model.connector.secrets.content.SecretContent;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.compliance.ComplianceStatus;
import com.otilm.api.model.core.connector.v2.ConnectorDetailDto;
import com.otilm.api.model.core.logging.Sensitive;
import com.otilm.api.model.core.scheduler.PaginationRequestDto;
import com.otilm.api.model.core.search.FilterFieldSource;
import com.otilm.api.model.core.search.SearchFieldDataByGroupDto;
import com.otilm.api.model.core.search.SearchFieldDataDto;
import com.otilm.api.model.core.secret.SecretDetailDto;
import com.otilm.api.model.core.secret.SecretDto;
import com.otilm.api.model.core.secret.SecretRequestDto;
import com.otilm.api.model.core.secret.SecretState;
import com.otilm.api.model.core.secret.SecretUpdateObjectsDto;
import com.otilm.api.model.core.secret.SecretUpdateRequestDto;
import com.otilm.api.model.core.secret.SecretVersionDto;
import com.otilm.core.aop.OutsideTransaction;
import com.otilm.core.attribute.engine.AttributeColumnProjector;
import com.otilm.core.attribute.engine.AttributeEngine;
import com.otilm.core.attribute.engine.AttributeEngine.CustomAttributeContentFilter;
import com.otilm.core.attribute.engine.ConnectorRequestAttributesBuilder;
import com.otilm.core.attribute.engine.ListingSortResolver;
import com.otilm.core.attribute.engine.OutboundSecretContainment;
import com.otilm.core.attribute.engine.records.ObjectAttributeContentInfo;
import com.otilm.core.client.ConnectorApiFactory;
import com.otilm.core.comparator.SearchFieldDataComparator;
import com.otilm.core.dao.entity.Audited_;
import com.otilm.core.dao.entity.Group;
import com.otilm.core.dao.entity.Group_;
import com.otilm.core.dao.entity.Secret;
import com.otilm.core.dao.entity.Secret2SyncVaultProfile;
import com.otilm.core.dao.entity.Secret2SyncVaultProfileId;
import com.otilm.core.dao.entity.SecretVersion;
import com.otilm.core.dao.entity.Secret_;
import com.otilm.core.dao.entity.VaultInstance;
import com.otilm.core.dao.entity.VaultProfile;
import com.otilm.core.dao.entity.VaultProfile_;
import com.otilm.core.dao.repository.ApprovalRepository;
import com.otilm.core.dao.repository.Secret2SyncVaultProfileRepository;
import com.otilm.core.dao.repository.SecretRepository;
import com.otilm.core.dao.repository.SecretVersionRepository;
import com.otilm.core.dao.repository.SortSpecification;
import com.otilm.core.dao.repository.VaultInstanceRepository;
import com.otilm.core.dao.repository.VaultProfileRepository;
import com.otilm.core.enums.FilterField;
import com.otilm.core.events.SecretContentUpdatedEvent;
import com.otilm.core.messaging.jms.producers.ActionProducer;
import com.otilm.core.messaging.model.ActionMessage;
import com.otilm.core.messaging.model.SecretActionData;
import com.otilm.core.model.auth.ResourceAction;
import com.otilm.core.reference.ObjectRef;
import com.otilm.core.reference.ObjectReferenceGuard;
import com.otilm.core.security.authz.AuthorizationEnforcer;
import com.otilm.core.security.authz.ExternalAuthorization;
import com.otilm.core.security.authz.ExternalAuthorizationProgrammatic;
import com.otilm.core.security.authz.ListingParent;
import com.otilm.core.security.authz.SecuredParentUUID;
import com.otilm.core.security.authz.SecuredUUID;
import com.otilm.core.security.authz.SecurityFilter;
import com.otilm.core.serialization.ObjectMapperFactory;
import com.otilm.core.service.AttributeResourceService;
import com.otilm.core.service.CommentInternalService;
import com.otilm.core.service.PreparedSecret;
import com.otilm.core.service.ResourceInternalService;
import com.otilm.core.service.ResourceObjectAssociationService;
import com.otilm.core.service.SecretExternalService;
import com.otilm.core.service.SecretInternalService;
import com.otilm.core.service.VaultInstanceInternalService;
import com.otilm.core.service.store.NewSecret;
import com.otilm.core.service.v2.ConnectorExternalService;
import com.otilm.core.service.writer.ComplianceProfileAssociationWriter;
import com.otilm.core.util.AuthHelper;
import com.otilm.core.util.FilterPredicatesBuilder;
import com.otilm.core.util.RequestValidatorHelper;
import com.otilm.core.util.SearchHelper;
import com.otilm.core.util.SecretEncodingVersion;
import com.otilm.core.util.SecretsUtil;
import jakarta.persistence.criteria.CriteriaBuilder;
import jakarta.persistence.criteria.CriteriaQuery;
import jakarta.persistence.criteria.Predicate;
import jakarta.persistence.criteria.Root;
import jakarta.transaction.Transactional;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.function.Supplier;
import java.util.stream.Collectors;
import org.apache.commons.lang3.function.TriFunction;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.security.concurrent.DelegatingSecurityContextExecutorService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;

@Service(value = Resource.Codes.SECRET)
@Transactional
public class SecretServiceImpl implements SecretExternalService, SecretInternalService, AttributeResourceService {
    private static final Logger logger = LoggerFactory.getLogger(SecretServiceImpl.class);

    private static final ObjectMapper MAPPER = ObjectMapperFactory.storage();
    /** During a rolling upgrade a Core of a later version may queue the action, with members added since. */
    private static final ObjectMapper ACTION_DATA_MAPPER = ObjectMapperFactory.lenientStorage();

    private AttributeEngine attributeEngine;
    private ConnectorRequestAttributesBuilder connectorRequestAttributesBuilder;
    private AuthorizationEnforcer authorizationEnforcer;
    private ResourceInternalService resourceService;

    private VaultProfileRepository vaultProfileRepository;
    private VaultInstanceRepository vaultInstanceRepository;
    private SecretRepository secretRepository;
    private ApprovalRepository approvalRepository;
    private ObjectReferenceGuard referenceGuard;
    private SecretVersionRepository secretVersionRepository;
    private Secret2SyncVaultProfileRepository secret2SyncVaultProfileRepository;

    private ResourceObjectAssociationService objectAssociationService;
    private ConnectorExternalService connectorService;
    private VaultInstanceInternalService vaultInstanceService;

    private ConnectorApiFactory connectorApiFactory;

    private ActionProducer actionProducer;

    private ApplicationEventPublisher applicationEventPublisher;

    private AttributeColumnProjector attributeColumnProjector;

    private ListingSortResolver listingSortResolver;

    private OutboundSecretContainment outboundContainment;

    @Autowired
    public void setOutboundContainment(OutboundSecretContainment outboundContainment) {
        this.outboundContainment = outboundContainment;
    }

    @Autowired
    public void setActionProducer(ActionProducer actionProducer) {
        this.actionProducer = actionProducer;
    }

    @Autowired
    public void setReferenceGuard(ObjectReferenceGuard referenceGuard) {
        this.referenceGuard = referenceGuard;
    }

    @Autowired
    public void setAttributeColumnProjector(AttributeColumnProjector attributeColumnProjector) {
        this.attributeColumnProjector = attributeColumnProjector;
    }

    @Autowired
    public void setListingSortResolver(ListingSortResolver listingSortResolver) {
        this.listingSortResolver = listingSortResolver;
    }

    private CommentInternalService commentService;
    private ComplianceProfileAssociationWriter complianceProfileAssociationWriter;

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
    public void setApplicationEventPublisher(ApplicationEventPublisher applicationEventPublisher) {
        this.applicationEventPublisher = applicationEventPublisher;
    }

    @Autowired
    public void setVaultInstanceService(VaultInstanceInternalService vaultInstanceService) {
        this.vaultInstanceService = vaultInstanceService;
    }

    @Autowired
    public void setSecret2SyncVaultProfileRepository(
            Secret2SyncVaultProfileRepository secret2SyncVaultProfileRepository) {
        this.secret2SyncVaultProfileRepository = secret2SyncVaultProfileRepository;
    }

    @Autowired
    public void setConnectorRequestAttributesBuilder(
            ConnectorRequestAttributesBuilder connectorRequestAttributesBuilder) {
        this.connectorRequestAttributesBuilder = connectorRequestAttributesBuilder;
    }

    @Autowired
    public void setConnectorApiFactory(ConnectorApiFactory connectorApiFactory) {
        this.connectorApiFactory = connectorApiFactory;
    }

    @Autowired
    public void setConnectorService(ConnectorExternalService connectorService) {
        this.connectorService = connectorService;
    }

    @Autowired
    public void setSecretVersionRepository(SecretVersionRepository secretVersionRepository) {
        this.secretVersionRepository = secretVersionRepository;
    }

    @Autowired
    public void setAuthorizationEnforcer(AuthorizationEnforcer authorizationEnforcer) {
        this.authorizationEnforcer = authorizationEnforcer;
    }

    @Autowired
    public void setResourceService(ResourceInternalService resourceService) {
        this.resourceService = resourceService;
    }

    @Autowired
    public void setObjectAssociationService(ResourceObjectAssociationService objectAssociationService) {
        this.objectAssociationService = objectAssociationService;
    }

    @Autowired
    public void setSecretRepository(SecretRepository secretRepository) {
        this.secretRepository = secretRepository;
    }

    @Autowired
    public void setApprovalRepository(ApprovalRepository approvalRepository) {
        this.approvalRepository = approvalRepository;
    }

    @Autowired
    public void setVaultProfileRepository(VaultProfileRepository vaultProfileRepository) {
        this.vaultProfileRepository = vaultProfileRepository;
    }

    @Autowired
    public void setAttributeEngine(AttributeEngine attributeEngine) {
        this.attributeEngine = attributeEngine;
    }

    @Autowired
    public void setVaultInstanceRepository(VaultInstanceRepository vaultInstanceRepository) {
        this.vaultInstanceRepository = vaultInstanceRepository;
    }

    @Override
    @ExternalAuthorizationProgrammatic(resource = Resource.SECRET, action = ResourceAction.LIST)
    public List<SearchFieldDataByGroupDto> getSearchableFieldInformation() {
        authorizationEnforcer.enforceListing(Resource.SECRET);
        List<SearchFieldDataByGroupDto> searchFieldDataByGroupDtos = attributeEngine
                .getResourceSearchableFields(Resource.SECRET, false);
        List<SearchFieldDataDto> fieldDataDtos = new ArrayList<>(List
                .of(SearchHelper.prepareSearch(FilterField.SECRET_NAME),
                        SearchHelper
                                .prepareSearch(FilterField.SECRET_TYPE,
                                        Arrays
                                                .stream(com.otilm.api.model.connector.secrets.SecretType.values())
                                                .map(com.otilm.api.model.connector.secrets.SecretType::getCode)
                                                .toList()),
                        SearchHelper
                                .prepareSearch(FilterField.SECRET_STATE,
                                        Arrays.stream(SecretState.values()).map(SecretState::getCode).toList()),
                        SearchHelper.prepareSearch(FilterField.SECRET_ENABLED),
                        SearchHelper
                                .prepareSearch(FilterField.SECRET_COMPLIANCE_STATUS,
                                        Arrays
                                                .stream(ComplianceStatus.values())
                                                .map(ComplianceStatus::getCode)
                                                .toList()),
                        resourceService.prepareFieldResourceSearch(FilterField.SECRET_GROUP_NAME),
                        resourceService.prepareFieldResourceSearch(FilterField.SECRET_OWNER),
                        resourceService.prepareFieldResourceSearch(FilterField.SECRET_SOURCE_VAULT_PROFILE),
                        resourceService.prepareFieldResourceSearch(FilterField.SECRET_SYNC_VAULT_PROFILE)));

        fieldDataDtos.sort(new SearchFieldDataComparator());
        searchFieldDataByGroupDtos.add(new SearchFieldDataByGroupDto(fieldDataDtos, FilterFieldSource.PROPERTY));
        return searchFieldDataByGroupDtos;
    }

    @Override
    @ExternalAuthorization(resource = Resource.SECRET, action = ResourceAction.LIST,
            parentResource = Resource.VAULT_PROFILE, parentAction = ResourceAction.MEMBERS)
    public PaginationResponseDto<SecretDto> listSecrets(SearchRequestDto searchRequest, SecurityFilter securityFilter) {
        RequestValidatorHelper.revalidateSearchRequestDto(searchRequest);
        final Supplier<CustomAttributeContentFilter> contentFilter = attributeEngine.customAttributeContentFilterOnce();
        TriFunction<Root<Secret>, CriteriaBuilder, CriteriaQuery<?>, Predicate> additionalWhereClause = (root, cb,
                cq) -> FilterPredicatesBuilder
                        .getFiltersPredicate(cb, cq, root, searchRequest.getFilters(), contentFilter);
        Pageable p = PageRequest.of(searchRequest.getPageNumber() - 1, searchRequest.getItemsPerPage());
        List<Secret> secrets = getSecrets(securityFilter, p, additionalWhereClause,
                listingSortResolver.resolve(Resource.SECRET, searchRequest.getSort(), contentFilter));
        List<SecretDto> secretDtos = secrets.stream().map(Secret::mapToDto).toList();

        attributeColumnProjector
                .project(Resource.SECRET, searchRequest.getColumns(), secretDtos,
                        secret -> AttributeColumnProjector.parseUuid(secret.getUuid()), contentFilter);

        PaginationResponseDto<SecretDto> response = new PaginationResponseDto<>();
        response.setItems(secretDtos);
        response.setPageNumber(searchRequest.getPageNumber());
        response.setItemsPerPage(searchRequest.getItemsPerPage());
        response.setTotalItems(secretRepository.countUsingSecurityFilter(securityFilter, additionalWhereClause));
        response.setTotalPages((int) Math.ceil((double) response.getTotalItems() / searchRequest.getItemsPerPage()));
        return response;
    }

    private List<Secret> getSecrets(SecurityFilter securityFilter, Pageable p,
            TriFunction<Root<Secret>, CriteriaBuilder, CriteriaQuery<?>, Predicate> additionalWhereClause,
            SortSpecification sort) {
        securityFilter.setParentRefProperty(Secret_.SOURCE_VAULT_PROFILE_UUID);
        return secretRepository
                .findUsingSecurityFilter(securityFilter, List.of(), additionalWhereClause, p,
                        (root, cb) -> cb.desc(root.get(Audited_.CREATED)), sort)
                .stream()
                .toList();
    }

    @Override
    @ExternalAuthorization(resource = Resource.SECRET, action = ResourceAction.CREATE, parentResource = Resource.VAULT,
            parentAction = ResourceAction.DETAIL)
    public SecretDetailDto createSecret(SecretRequestDto secretRequest, SecuredParentUUID vaultInstanceUuid,
            UUID sourceVaultProfileUuid) throws NotFoundException, AttributeException, AlreadyExistException {
        requireAvailableName(secretRequest.getName());
        VaultProfile vaultProfile = getVaultProfileOf(vaultInstanceUuid, sourceVaultProfileUuid);

        VaultInstance vaultInstance = vaultInstanceRepository
                .findByUuid(vaultInstanceUuid)
                .orElseThrow(() -> new NotFoundException(VaultInstance.class, vaultInstanceUuid.toString()));

        attributeEngine.validateCustomAttributesContent(Resource.SECRET, secretRequest.getCustomAttributes());

        Secret secret = new Secret();
        secret.setName(secretRequest.getName());
        secret.setDescription(secretRequest.getDescription());
        secret.setSourceVaultProfile(vaultProfile);
        secret.setState(SecretState.INACTIVE);
        secret.setType(secretRequest.getSecret().getType());
        SecretVersion secretVersion = new SecretVersion();
        secretVersion.setVersion(1);
        secretVersion.setFingerprint(fingerprintOf(secretRequest.getSecret()));
        secretVersionRepository.save(secretVersion);

        secret.setLatestVersion(secretVersion);
        secret.getVersions().add(secretVersion);
        secretRepository.save(secret);

        secretVersion.setSecret(secret);
        secretVersionRepository.save(secretVersion);

        objectAssociationService.setOwnerFromProfile(Resource.SECRET, secret.getUuid());

        SecretDetailDto secretDetailDto = secret.mapToDetailDto();
        secretDetailDto
                .setCustomAttributes(attributeEngine
                        .updateObjectCustomAttributesContent(Resource.SECRET, secret.getUuid(),
                                secretRequest.getCustomAttributes()));
        secretDetailDto
                .setAttributes(attributeEngine
                        .updateObjectDataAttributesContent(ObjectAttributeContentInfo
                                .builder(Resource.SECRET, secret.getUuid())
                                .connector(vaultInstance.getConnectorUuid())
                                .build(), secretRequest.getAttributes()));

        SecretActionData actionData = SecretActionData
                .builder()
                .encryptedContent(encrypt(secretRequest.getSecret()))
                .name(secretRequest.getName())
                .attributes(secretRequest.getAttributes())
                .build();
        produceActionMessage(actionData, vaultProfile, secret, ResourceAction.CREATE);
        return secretDetailDto;
    }

    private void requireAvailableName(String name) throws AlreadyExistException {
        if (secretRepository.existsByName(name)) {
            throw new AlreadyExistException("Secret with name '" + name + "' already exists");
        }
    }

    private VaultProfile getVaultProfileOf(SecuredParentUUID vaultInstanceUuid, UUID vaultProfileUuid)
            throws NotFoundException {
        VaultProfile vaultProfile = vaultProfileRepository
                .findByUuid(SecuredUUID.fromUUID(vaultProfileUuid))
                .orElseThrow(() -> new NotFoundException(VaultProfile.class, vaultProfileUuid.toString()));
        if (!vaultProfile.getVaultInstanceUuid().equals(vaultInstanceUuid.getValue())) {
            throw new ValidationException("Vault Profile with UUID %s is not a member of Vault Instance with UUID %s"
                    .formatted(vaultProfile.getUuid(), vaultInstanceUuid));
        }
        return vaultProfile;
    }

    private static String fingerprintOf(SecretContent content) {
        try {
            return SecretsUtil.calculateSecretContentFingerprint(content);
        } catch (NoSuchAlgorithmException | JsonProcessingException e) {
            throw new ValidationException("Unable to calculate secret fingerprint: " + e.getMessage());
        }
    }

    private static String encrypt(SecretContent content) {
        try {
            return SecretsUtil
                    .encryptAndEncodeSecretString(MAPPER.writeValueAsString(content), SecretEncodingVersion.V1);
        } catch (JsonProcessingException e) {
            throw new ValidationException("Unable to encrypt secret: " + e.getMessage());
        }
    }

    @Override
    @ExternalAuthorization(resource = Resource.SECRET, action = ResourceAction.CREATE, parentResource = Resource.VAULT,
            parentAction = ResourceAction.DETAIL)
    @OutsideTransaction
    public PreparedSecret prepareOwnedSecret(String name, @Sensitive SecretContent content,
            SecuredParentUUID vaultInstanceUuid, UUID sourceVaultProfileUuid)
            throws NotFoundException, AlreadyExistException {
        requireAvailableName(name);
        VaultProfile vaultProfile = getVaultProfileOf(vaultInstanceUuid, sourceVaultProfileUuid);
        refuseWhenSecretsRequireCustomAttributes();

        NameAndUuidDto requester = AuthHelper.getUserIdentification();
        NewSecret newSecret = new NewSecret(name, content.getType(), fingerprintOf(content), vaultProfile.getUuid(),
                UUID.fromString(requester.getUuid()), requester.getName());
        return new PreparedSecret(newSecret, encrypt(content));
    }

    private void refuseWhenSecretsRequireCustomAttributes() {
        List<RequestAttribute> noAttributes = List.of();
        attributeEngine.validateCustomAttributesContent(Resource.SECRET, noAttributes);
    }

    @Override
    @OutsideTransaction
    public void publishOwnedSecretCreationBestEffort(UUID secretUuid, @Sensitive PreparedSecret preparedSecret) {
        NewSecret secret = preparedSecret.secret();
        SecretActionData actionData = SecretActionData
                .builder()
                .encryptedContent(preparedSecret.encryptedContent())
                .name(secret.name())
                .attributes(List.of())
                .build();
        UUID requesterUuid = secret.ownerUuid();
        ActionMessage createAction = buildActionMessage(actionData, secret.sourceVaultProfileUuid(), secretUuid,
                ResourceAction.CREATE, requesterUuid);
        try {
            actionProducer.produceMessage(createAction);
        } catch (RuntimeException e) {
            logger
                    .error("Secret {} is saved, but delivery of its CREATE action could not be confirmed, so its content may be missing from the vault",
                            secretUuid, e);
        }
    }

    private void checkCreateSecretPermissions(UUID vaultInstanceUuid) {
        authorizationEnforcer.enforce(Resource.VAULT, ResourceAction.DETAIL, SecuredUUID.fromUUID(vaultInstanceUuid));
        authorizationEnforcer.enforce(Resource.SECRET, ResourceAction.CREATE);
    }

    private void createSecretAction(UUID secretUuid, SecretRequestDto secretRequest, boolean isApproved)
            throws NotFoundException, AttributeException, SecretOperationException {
        Secret secret = getSecretEntity(secretUuid);
        VaultProfile vaultProfile = secret.getSourceVaultProfile();
        if (!isApproved) {
            checkCreateSecretPermissions(vaultProfile.getVaultInstanceUuid());
        }
        UUID connectorUuid = vaultProfile.getVaultInstance().getConnectorUuid();
        SecretResponseDto secretResponseDto;
        try {
            secretResponseDto = createSecretInVault(connectorUuid, vaultProfile.getVaultInstanceUuid(),
                    secretRequest.getSecret().getType(), vaultProfile.getUuid(), secretRequest);
        } catch (Exception e) {
            secret.setState(SecretState.FAILED);
            throw new SecretOperationException("Failed to create secret in vault: " + e.getMessage());
        }
        SecretVersion secretVersion = secret.getLatestVersion();
        secretVersion.setVaultProfileUuid(vaultProfile.getUuid());
        secretVersion.setVaultVersion(secretResponseDto.getVersion());
        secretVersionRepository.save(secretVersion);
        secret.setState(SecretState.ACTIVE);
        attributeEngine
                .updateMetadataAttributes(secretResponseDto.getMetadata(),
                        ObjectAttributeContentInfo
                                .builder(Resource.SECRET, secret.getUuid())
                                .connector(connectorUuid)
                                .source(Resource.VAULT_PROFILE, vaultProfile.getUuid())
                                .sourceName(vaultProfile.getName())
                                .build());
        secretRepository.save(secret);
    }

    @Override
    @ExternalAuthorization(resource = Resource.SECRET, action = ResourceAction.UPDATE)
    public SecretDetailDto updateSecret(UUID uuid, SecretUpdateRequestDto secretRequest)
            throws NotFoundException, AttributeException {
        Secret secret = getSecretEntity(uuid);

        attributeEngine.validateCustomAttributesContent(Resource.SECRET, secretRequest.getCustomAttributes());
        VaultProfile currentSourceVaultProfile = secret.getSourceVaultProfile();
        secret.setDescription(secretRequest.getDescription());

        SecretDetailDto secretDetailDto = secret.mapToDetailDto();
        secretDetailDto
                .setCustomAttributes(attributeEngine
                        .updateObjectCustomAttributesContent(Resource.SECRET, secret.getUuid(),
                                secretRequest.getCustomAttributes()));
        secretDetailDto
                .setAttributes(attributeEngine
                        .getObjectDataAttributesContent(ObjectAttributeContentInfo
                                .builder(Resource.SECRET, secret.getUuid())
                                .connector(currentSourceVaultProfile.getVaultInstance().getConnectorUuid())
                                .build()));
        secretDetailDto
                .setMetadata(attributeEngine
                        .getMappedMetadataContent(
                                ObjectAttributeContentInfo.builder(Resource.SECRET, secret.getUuid()).build()));

        if (secretRequest.getSecret() != null) {
            if (invalidSecretState(secret)) {
                throw new ValidationException("Secret %s is in state %s and cannot be updated"
                        .formatted(secret.getName(), secret.getState().getLabel()));
            }
            SecretVersion latestVersion = secret.getLatestVersion();
            String newFingerprint = fingerprintOf(secretRequest.getSecret());
            boolean contentChanged = !newFingerprint.equals(latestVersion.getFingerprint());
            if (contentChanged) {
                SecretActionData actionData = SecretActionData
                        .builder()
                        .attributes(secretRequest.getAttributes())
                        .encryptedContent(encrypt(secretRequest.getSecret()))
                        .originalState(secret.getState())
                        .build();
                produceActionMessage(actionData, currentSourceVaultProfile, secret, ResourceAction.UPDATE);
            }
        }

        return secretDetailDto;
    }

    private void produceActionMessage(SecretActionData secretActionData, VaultProfile currentSourceVaultProfile,
            Secret secret, ResourceAction resourceAction) {
        UUID requesterUuid = UUID.fromString(AuthHelper.getUserIdentification().getUuid());
        final ActionMessage actionMessage = buildActionMessage(secretActionData, currentSourceVaultProfile.getUuid(),
                secret.getUuid(), resourceAction, requesterUuid);
        // actionsListener consumes this on another thread in its own transaction; publishing before the creating
        // transaction commits leaves that transaction unable to load the secret, so defer the send until after commit.
        TransactionSynchronizationManager.registerSynchronization(new TransactionSynchronization() {
            @Override
            public void afterCommit() {
                actionProducer.produceMessage(actionMessage);
            }
        });
    }

    private static ActionMessage buildActionMessage(SecretActionData actionData, UUID sourceVaultProfileUuid,
            UUID secretUuid, ResourceAction resourceAction, UUID requesterUuid) {
        ActionMessage actionMessage = new ActionMessage();
        actionMessage.setApprovalProfileResource(Resource.VAULT_PROFILE);
        actionMessage.setApprovalProfileResourceUuid(sourceVaultProfileUuid);
        actionMessage.setData(actionData);
        actionMessage.setUserUuid(requesterUuid);
        actionMessage.setResource(Resource.SECRET);
        actionMessage.setResourceAction(resourceAction);
        actionMessage.setResourceUuid(secretUuid);
        return actionMessage;
    }

    private void checkUpdateSecretPermissions() {
        authorizationEnforcer.enforce(Resource.SECRET, ResourceAction.UPDATE);
    }

    private void updateSecretAction(UUID secretUuid, SecretUpdateRequestDto secretRequest, boolean isApproved,
            SecretState originalState) throws NotFoundException, AttributeException, SecretOperationException {
        Secret secret = getSecretEntity(secretUuid);
        VaultProfile currentSourceVaultProfile = secret.getSourceVaultProfile();
        if (!isApproved) {
            checkUpdateSecretPermissions();
        }
        secret.setState(originalState);
        SecretVersion newVersion = new SecretVersion();
        newVersion.setSecret(secret);
        newVersion.setVersion(secret.getLatestVersion().getVersion() + 1);
        newVersion.setFingerprint(fingerprintOf(secretRequest.getSecret()));
        newVersion.setVaultProfile(currentSourceVaultProfile);
        SecretResponseDto sourceVaultProfileResponse;
        try {
            sourceVaultProfileResponse = updateSecretInVault(secret, secret.getSourceVaultProfile(), secretRequest,
                    secretRequest.getAttributes());
        } catch (Exception e) {
            throw new SecretOperationException(String
                    .format("Failed to update secret %s for vault profile %s: %s", secret.getName(),
                            secret.getSourceVaultProfile().getName(), e.getMessage()));
        }
        attributeEngine
                .updateMetadataAttributes(sourceVaultProfileResponse.getMetadata(),
                        ObjectAttributeContentInfo
                                .builder(Resource.SECRET, secret.getUuid())
                                .connector(currentSourceVaultProfile.getVaultInstance().getConnectorUuid())
                                .source(Resource.VAULT_PROFILE, currentSourceVaultProfile.getUuid())
                                .sourceName(currentSourceVaultProfile.getName())
                                .build());
        for (Secret2SyncVaultProfile profile : secret.getSyncVaultProfiles()) {
            VaultProfile syncVaultProfile = profile.getVaultProfile();
            SecretResponseDto syncResponse;
            try {
                syncResponse = updateSecretInVault(secret, syncVaultProfile, secretRequest,
                        profile.getSecretAttributes());
            } catch (ConnectorException e) {
                throw new SecretOperationException(String
                        .format("Failed to update secret %s for vault profile %s: %s", secret.getName(),
                                profile.getVaultProfile().getName(), e.getMessage()));
            }
            attributeEngine
                    .updateMetadataAttributes(syncResponse.getMetadata(),
                            ObjectAttributeContentInfo
                                    .builder(Resource.SECRET, secret.getUuid())
                                    .connector(syncVaultProfile.getVaultInstance().getConnectorUuid())
                                    .source(Resource.VAULT_PROFILE, syncVaultProfile.getUuid())
                                    .sourceName(syncVaultProfile.getName())
                                    .build());
        }
        secretVersionRepository.save(newVersion);
        secret.setLatestVersion(newVersion);
        secret.getLatestVersion().setVaultVersion(sourceVaultProfileResponse.getVersion());
        secret.getVersions().add(newVersion);
        attributeEngine
                .updateObjectDataAttributesContent(ObjectAttributeContentInfo
                        .builder(Resource.SECRET, secret.getUuid())
                        .connector(currentSourceVaultProfile.getVaultInstance().getConnectorUuid())
                        .build(), secretRequest.getAttributes());
        applicationEventPublisher.publishEvent(new SecretContentUpdatedEvent(secret.getUuid()));
    }

    @Override
    @ExternalAuthorization(resource = Resource.SECRET, action = ResourceAction.DELETE)
    public void deleteSecret(UUID uuid, boolean deleteInVaults) throws NotFoundException {
        requestSecretDeletion(uuid, deleteInVaults, null);
    }

    @Override
    @ExternalAuthorization(resource = Resource.SECRET, action = ResourceAction.DELETE)
    public void deleteOwnedSecret(UUID uuid, ObjectRef owner) throws NotFoundException {
        requestSecretDeletion(uuid, true, owner);
    }

    @Override
    @ExternalAuthorization(resource = Resource.SECRET, action = ResourceAction.DELETE)
    public void checkOwnedSecretDeletion(UUID uuid, ObjectRef owner) throws NotFoundException {
        checkSecretDeletion(uuid, owner);
    }

    private void requestSecretDeletion(UUID uuid, boolean deleteInVaults, ObjectRef releasedBy)
            throws NotFoundException {
        Secret secret = checkSecretDeletion(uuid, releasedBy);
        SecretActionData actionData = SecretActionData
                .builder()
                .deleteInVault(deleteInVaults)
                .originalState(secret.getState())
                .releasedBy(releasedBy)
                .build();
        produceActionMessage(actionData, secret.getSourceVaultProfile(), secret, ResourceAction.DELETE);
    }

    private Secret checkSecretDeletion(UUID uuid, ObjectRef releasedBy) throws NotFoundException {
        Secret secret = secretRepository
                .findByUuid(SecuredUUID.fromUUID(uuid))
                .orElseThrow(() -> new NotFoundException(Secret.class, uuid));
        authorizationEnforcer
                .enforce(Resource.VAULT_PROFILE, ResourceAction.MEMBERS,
                        SecuredUUID.fromUUID(secret.getSourceVaultProfile().getUuid()));
        // The pending approval holds the state to put back; a delete recorded now would put back PENDING_APPROVAL and
        // skip the vault.
        if (awaitsApproval(secret)) {
            throw new ValidationException(
                    "Secret %s cannot be deleted while an approval for it is pending".formatted(secret.getName()));
        }
        referenceGuard.refuseWhileReferenced(new ObjectRef(Resource.SECRET, uuid), secret.getName(), releasedBy);
        return secret;
    }

    /** An approved action that fails leaves the secret in this state with no approval open, and delete clears it. */
    private boolean awaitsApproval(Secret secret) {
        return secret.getState() == SecretState.PENDING_APPROVAL && approvalRepository
                .existsByResourceAndObjectUuidAndStatus(Resource.SECRET, secret.getUuid(), ApprovalStatusEnum.PENDING);
    }

    private void checkDeleteSecretPermissions() {
        authorizationEnforcer.enforce(Resource.SECRET, ResourceAction.DELETE);
    }

    private void deleteSecretAction(UUID secretUuid, boolean isApproved, SecretState originalState,
            boolean deleteInVaults, ObjectRef releasedBy) throws NotFoundException, SecretOperationException {
        Secret secret = getSecretEntity(secretUuid);
        if (!isApproved) {
            checkDeleteSecretPermissions();
        }
        secret.setState(originalState);
        // Repeated here, not only where the delete was requested: the two are separated by the queue and possibly
        // by an approval, and something can start using the secret in between.
        try {
            referenceGuard
                    .refuseWhileReferenced(new ObjectRef(Resource.SECRET, secretUuid), secret.getName(), releasedBy);
        } catch (ValidationException e) {
            throw new SecretOperationException(e.getMessage());
        }
        // Delete secret from vaults
        if (!invalidSecretState(secret) && deleteInVaults) {
            List<VaultProfile> vaultProfiles = new ArrayList<>(
                    secret.getSyncVaultProfiles().stream().map(Secret2SyncVaultProfile::getVaultProfile).toList());
            vaultProfiles.add(secret.getSourceVaultProfile());
            for (VaultProfile vaultProfile : vaultProfiles) {
                try {
                    deleteSecretFromVault(vaultProfile, secret,
                            attributeEngine
                                    .getRequestObjectDataAttributesContent(ObjectAttributeContentInfo
                                            .builder(Resource.SECRET, secret.getUuid())
                                            .connector(vaultProfile.getVaultInstance().getConnectorUuid())
                                            .build()));
                } catch (Exception e) {
                    throw new SecretOperationException("Failed to delete secret %s from vault profile %s: %s"
                            .formatted(secret.getName(), vaultProfile.getVaultInstance().getName(), e.getMessage()));
                }
            }
        }
        Set<SecretVersion> secretVersions = new HashSet<>(secret.getVersions());
        secret.setOwner(null);
        secret.getGroups().clear();
        objectAssociationService.removeObjectAssociations(Resource.SECRET, secret.getUuid());
        commentService.removeObjectComments(Resource.SECRET, secret.getUuid());
        complianceProfileAssociationWriter.deleteAllForObject(Resource.SECRET, secret.getUuid());
        secretRepository.delete(secret);
        secretVersionRepository.deleteAll(secretVersions);
    }

    private void deleteSecretFromVault(VaultProfile profile, Secret secret, List<RequestAttribute> secretAttributes)
            throws NotFoundException, ConnectorException, AttributeException {
        UUID connectorUuid = profile.getVaultInstance().getConnectorUuid();

        var secretRequestDto = new com.otilm.api.model.connector.secrets.SecretRequestDto();
        ConnectorDetailDto connectorDetailDto = loadSecretRequestDto(connectorUuid, profile, secret, secretAttributes,
                secretRequestDto);
        try {
            connectorApiFactory
                    .getSecretApiClient(connectorDetailDto)
                    .deleteSecret(connectorDetailDto, secretRequestDto);
        } catch (ConnectorProblemException e) {
            if (e.getProblemDetail().getErrorCode() == ErrorCode.RESOURCE_NOT_FOUND) {
                // If the secret is not found in the vault, we can consider it as already deleted and continue with the
                // process
                logger
                        .warn("Secret {} has already been removed in the vault {}", secret.getName(),
                                profile.getVaultInstance().getName());
            } else {
                throw e;
            }
        }
    }

    @Override
    @ExternalAuthorization(resource = Resource.SECRET, action = ResourceAction.ENABLE)
    public void enableSecret(UUID uuid) throws NotFoundException {
        Secret secret = getSecretEntity(uuid);
        if (invalidSecretState(secret)) {
            throw new ValidationException("Secret %s is in state %s and cannot be enabled"
                    .formatted(secret.getName(), secret.getState().getLabel()));
        }
        secret.setEnabled(true);
        secretRepository.save(secret);
    }

    private static boolean invalidSecretState(Secret secret) {
        return secret.getState() == SecretState.FAILED || secret.getState() == SecretState.PENDING_APPROVAL
                || secret.getState() == SecretState.REJECTED;
    }

    @Override
    @ExternalAuthorization(resource = Resource.SECRET, action = ResourceAction.ENABLE)
    public void disableSecret(UUID uuid) throws NotFoundException {
        Secret secret = getSecretEntity(uuid);
        secret.setEnabled(false);
        secretRepository.save(secret);
    }

    @Override
    @ExternalAuthorization(resource = Resource.SECRET, action = ResourceAction.UPDATE)
    public void addVaultProfileToSecret(UUID uuid, UUID vaultProfileUuid, List<RequestAttribute> createSecretAttributes)
            throws NotFoundException, ConnectorException, AttributeException {
        Secret secret = getSecretEntity(uuid);
        if (secret.getSourceVaultProfile().getUuid().equals(vaultProfileUuid)) {
            throw new ValidationException(
                    "Vault Profile with UUID %s is the source vault profile for secret with UUID %s"
                            .formatted(vaultProfileUuid, uuid));
        }
        if (secret
                .getSyncVaultProfiles()
                .stream()
                .anyMatch(profile -> profile.getVaultProfile().getUuid().equals(vaultProfileUuid))) {
            throw new ValidationException(
                    "Vault Profile with UUID %s is already a sync vault profile for secret with UUID %s"
                            .formatted(vaultProfileUuid, uuid));
        }
        if (invalidSecretState(secret)) {
            throw new ValidationException("Secret %s is in state %s and sync profile cannot be added"
                    .formatted(secret.getName(), secret.getState().getLabel()));
        }

        VaultProfile addedVaultProfile = vaultProfileRepository
                .findByUuid(SecuredUUID.fromUUID(vaultProfileUuid))
                .orElseThrow(() -> new NotFoundException(VaultProfile.class, vaultProfileUuid));
        authorizationEnforcer
                .enforce(Resource.VAULT_PROFILE, ResourceAction.MEMBERS,
                        SecuredUUID.fromUUID(addedVaultProfile.getUuid()));
        SecretRequestDto createSecretRequestDto = new SecretRequestDto();
        createSecretRequestDto.setName(secret.getName());
        createSecretRequestDto.setAttributes(createSecretAttributes);
        SecretContent secretContent = getSecretContent(uuid);
        createSecretRequestDto.setSecret(secretContent);
        SecretResponseDto secretResponseDto = null;
        try {
            secretResponseDto = createSecretInVault(addedVaultProfile.getVaultInstance().getConnectorUuid(),
                    addedVaultProfile.getVaultInstanceUuid(), secret.getType(), addedVaultProfile.getUuid(),
                    createSecretRequestDto);
        } catch (ConnectorProblemException e) {
            if (e.getProblemDetail().getErrorCode() == ErrorCode.RESOURCE_ALREADY_EXISTS) {
                logger
                        .warn("Secret {} already exists in the vault {}", secret.getName(),
                                addedVaultProfile.getVaultInstance().getName());
            } else {
                throw e;
            }
        }
        if (secretResponseDto != null) {
            attributeEngine
                    .updateMetadataAttributes(secretResponseDto.getMetadata(),
                            ObjectAttributeContentInfo
                                    .builder(Resource.SECRET, secret.getUuid())
                                    .connector(addedVaultProfile.getVaultInstance().getConnectorUuid())
                                    .source(Resource.VAULT_PROFILE, addedVaultProfile.getUuid())
                                    .sourceName(addedVaultProfile.getName())
                                    .build());
        }

        Secret2SyncVaultProfileId secret2SyncVaultProfileId = new Secret2SyncVaultProfileId(secret.getUuid(),
                addedVaultProfile.getUuid());
        Secret2SyncVaultProfile secret2SyncVaultProfile = new Secret2SyncVaultProfile();
        secret2SyncVaultProfile.setId(secret2SyncVaultProfileId);
        secret2SyncVaultProfile.setSecretAttributes(createSecretAttributes);
        secret2SyncVaultProfile.setVaultProfile(addedVaultProfile);
        secret2SyncVaultProfile.setSecret(secret);
        secret2SyncVaultProfileRepository.save(secret2SyncVaultProfile);
    }

    @Override
    @ExternalAuthorization(resource = Resource.SECRET, action = ResourceAction.UPDATE)
    public void removeVaultProfileFromSecret(UUID uuid, UUID vaultProfileUuid, boolean deleteInVault)
            throws NotFoundException, ConnectorException, AttributeException {
        Secret secret = getSecretEntity(uuid);
        if (secret
                .getSyncVaultProfiles()
                .stream()
                .noneMatch(profile -> profile.getVaultProfile().getUuid().equals(vaultProfileUuid))) {
            throw new ValidationException(
                    "Vault Profile with UUID %s is not a sync vault profile for secret with UUID %s"
                            .formatted(vaultProfileUuid, uuid));
        }
        VaultProfile removedVaultProfile = secret
                .getSyncVaultProfiles()
                .stream()
                .filter(profile -> profile.getVaultProfile().getUuid().equals(vaultProfileUuid))
                .findFirst()
                .orElseThrow(() -> new NotFoundException(VaultProfile.class, vaultProfileUuid))
                .getVaultProfile();
        Secret2SyncVaultProfile secret2SyncVaultProfile = secret2SyncVaultProfileRepository
                .getReferenceById(new Secret2SyncVaultProfileId(secret.getUuid(), removedVaultProfile.getUuid()));
        // Remove the secret from the vault
        if (deleteInVault) {
            deleteSecretFromVault(removedVaultProfile, secret, secret2SyncVaultProfile.getSecretAttributes());
        }

        secret.getSyncVaultProfiles().remove(secret2SyncVaultProfile);
        secretRepository.save(secret);
    }

    @Override
    @ExternalAuthorization(resource = Resource.SECRET, action = ResourceAction.DETAIL)
    public SecretDetailDto getSecretDetails(UUID uuid) throws NotFoundException {
        Secret secret = getSecretEntity(uuid);
        SecretDetailDto secretDetailDto = secret.mapToDetailDto();
        secretDetailDto
                .setCustomAttributes(
                        attributeEngine.getObjectCustomAttributesContent(Resource.SECRET, secret.getUuid()));
        secretDetailDto
                .setAttributes(attributeEngine
                        .getObjectDataAttributesContent(ObjectAttributeContentInfo
                                .builder(Resource.SECRET, secret.getUuid())
                                .connector(secret.getSourceVaultProfile().getVaultInstance().getConnectorUuid())
                                .build()));
        secretDetailDto
                .setMetadata(attributeEngine
                        .getMappedMetadataContent(
                                ObjectAttributeContentInfo.builder(Resource.SECRET, secret.getUuid()).build()));
        return secretDetailDto;
    }

    private Secret getSecretEntity(UUID uuid) throws NotFoundException {
        Secret secret = secretRepository
                .findWithAssociationsByUuid(uuid)
                .orElseThrow(() -> new NotFoundException(Secret.class, uuid));
        authorizationEnforcer
                .enforce(Resource.VAULT_PROFILE, ResourceAction.MEMBERS,
                        SecuredUUID.fromUUID(secret.getSourceVaultProfile().getUuid()));
        return secret;
    }

    @Override
    @ExternalAuthorization(resource = Resource.SECRET, action = ResourceAction.DETAIL)
    public List<SecretVersionDto> getSecretVersions(UUID uuid) throws NotFoundException {
        Secret secret = getSecretEntity(uuid);
        return secret.getVersions().stream().map(SecretVersion::mapToDto).toList();
    }

    @Override
    public Map<UUID, String> getLatestFingerprintsByUuid(List<UUID> secretUuids) {
        if (secretUuids == null || secretUuids.isEmpty()) {
            return Map.of();
        }
        Map<UUID, String> result = new HashMap<>();
        for (Secret secret : secretRepository.findWithLatestVersionByUuidIn(secretUuids)) {
            SecretVersion latest = secret.getLatestVersion();
            if (latest != null && latest.getFingerprint() != null) {
                result.put(secret.getUuid(), latest.getFingerprint());
            }
        }
        return result;
    }

    @Override
    @ExternalAuthorization(resource = Resource.SECRET, action = ResourceAction.GET_SECRET_CONTENT)
    public SecretContent getSecretContent(UUID uuid) throws NotFoundException, ConnectorException, AttributeException {
        return getSecretContent(uuid, false);
    }

    /**
     * @param withoutTheVaultsWords whether a refusal from the vault loses its words: the request carries the vault
     * profile's own credentials, which whoever resolves a reference to the secret may not read
     */
    private SecretContent getSecretContent(UUID uuid, boolean withoutTheVaultsWords)
            throws NotFoundException, ConnectorException, AttributeException {
        Secret secret = getSecretEntity(uuid);
        if (invalidSecretState(secret)) {
            throw new ValidationException("Secret %s is in state %s and cannot be retrieved"
                    .formatted(secret.getName(), secret.getState().getLabel()));
        }
        if (!secret.getSourceVaultProfile().isEnabled()) {
            throw new ValidationException(
                    "Source vault profile %s is not enabled".formatted(secret.getSourceVaultProfile().getName()));
        }
        if (!secret.isEnabled()) {
            throw new ValidationException("Secret %s is not enabled".formatted(secret.getName()));
        }
        SecretVersion latestVersion = secret.getLatestVersion();

        UUID connectorUuid = secret.getSourceVaultProfile().getVaultInstance().getConnectorUuid();

        var secretRequestDto = new com.otilm.api.model.connector.secrets.SecretRequestDto();
        var secretAttributes = attributeEngine
                .getRequestObjectDataAttributesContent(ObjectAttributeContentInfo
                        .builder(Resource.SECRET, secret.getUuid())
                        .connector(connectorUuid)
                        .build());
        requireVaultConnector(connectorUuid);
        SecretContentResponseDto secretContent;
        try {
            ConnectorDetailDto connectorDetailDto = loadSecretRequestDto(connectorUuid, secret.getSourceVaultProfile(),
                    secret, secretAttributes, secretRequestDto);
            secretContent = fetchSecretContent(connectorDetailDto, secretRequestDto, latestVersion, secret,
                    withoutTheVaultsWords);
        } catch (ConnectorException e) {
            throw withoutTheVaultsWords ? outboundContainment.withoutWords(e, requestFor(secret)) : e;
        }
        String secretContentFingerprint = fingerprintOf(secretContent.getContent());
        if (!secret.getLatestVersion().getFingerprint().equals(secretContentFingerprint)) {
            SecretVersion newVersion = new SecretVersion();
            newVersion.setSecret(secret);
            newVersion.setVersion(latestVersion.getVersion() + 1);
            newVersion.setFingerprint(secretContentFingerprint);
            newVersion.setVaultProfile(latestVersion.getVaultProfile());
            newVersion.setVaultVersion(secretContent.getVersion());
            secretVersionRepository.save(newVersion);
            secret.setLatestVersion(newVersion);
            secret.getVersions().add(newVersion);
            secretRepository.save(secret);
        }
        return secretContent.getContent();
    }

    @Override
    @ExternalAuthorization(resource = Resource.SECRET, action = ResourceAction.UPDATE)
    public void updateSecretObjects(UUID uuid, SecretUpdateObjectsDto request) throws NotFoundException {
        Secret secret = getSecretEntity(uuid);
        if (request.getGroupUuids() != null) {
            // check if there is change in groups compared to the current state
            Set<UUID> currentGroups = secret.getGroups().stream().map(Group::getUuid).collect(Collectors.toSet());
            if (currentGroups.equals(request.getGroupUuids())) {
                return;
            }
            objectAssociationService.setGroups(Resource.SECRET, secret.getUuid(), request.getGroupUuids());
        }
        if (request.getOwnerUuid() != null) {
            if (secret.getOwner() != null && request.getOwnerUuid().equals(secret.getOwner().getUuid().toString())) {
                return;
            }
            if (request.getOwnerUuid().isEmpty()) {
                secret.setOwner(null);
                secretRepository.save(secret);
            }
            objectAssociationService
                    .setOwner(Resource.SECRET, secret.getUuid(),
                            request.getOwnerUuid().isEmpty() ? null : UUID.fromString(request.getOwnerUuid()));
        }
        if (request.getSourceVaultProfileUuid() != null) {
            updateSourceVaultProfileAction(request, secret);
        }
    }

    private void updateSourceVaultProfileAction(SecretUpdateObjectsDto request, Secret secret) {
        if (invalidSecretState(secret)) {
            throw new ValidationException("Secret %s is in state %s and source vault profile cannot be updated"
                    .formatted(secret.getName(), secret.getState().getLabel()));
        }
        UUID currentSourceVaultProfileUuid = secret.getSourceVaultProfile().getUuid();
        authorizationEnforcer
                .enforce(Resource.VAULT_PROFILE, ResourceAction.MEMBERS,
                        SecuredUUID.fromUUID(currentSourceVaultProfileUuid));
        VaultProfile currentSourceVaultProfile = secret.getSourceVaultProfile();

        boolean sourceVaultProfileChanged = !request.getSourceVaultProfileUuid().equals(currentSourceVaultProfileUuid);
        SecretActionData secretActionData = SecretActionData
                .builder()
                .updatedSourceVaultProfileUuid(request.getSourceVaultProfileUuid())
                .attributes(request.getSecretAttributes())
                .originalState(secret.getState())
                .build();
        if (sourceVaultProfileChanged) {
            produceActionMessage(secretActionData, currentSourceVaultProfile, secret,
                    ResourceAction.UPDATE_SOURCE_VAULT_PROFILE);
        }
    }

    private void updateSourceVaultProfile(SecretUpdateObjectsDto request, UUID secretUuid, boolean isApproved,
            SecretState originalState)
            throws NotFoundException, ConnectorException, AttributeException, SecretOperationException {
        Secret secret = getSecretEntity(secretUuid);
        if (!isApproved) {
            checkUpdateSecretPermissions();
        }
        secret.setState(originalState);
        VaultProfile currentSourceVaultProfile = secret.getSourceVaultProfile();
        VaultProfile updatedSourceVaultProfile = vaultProfileRepository
                .findByUuid(SecuredUUID.fromUUID(request.getSourceVaultProfileUuid()))
                .orElseThrow(() -> new NotFoundException(VaultProfile.class, request.getSourceVaultProfileUuid()));
        authorizationEnforcer
                .enforce(Resource.VAULT_PROFILE, ResourceAction.MEMBERS,
                        SecuredUUID.fromUUID(request.getSourceVaultProfileUuid()));

        SecretVersion newVersion = new SecretVersion();
        newVersion.setSecret(secret);
        newVersion.setVaultProfile(updatedSourceVaultProfile);
        SecretRequestDto secretRequest = new SecretRequestDto();
        secretRequest.setName(secret.getName());
        secretRequest.setAttributes(request.getSecretAttributes());
        try {
            secretRequest.setSecret(getSecretContent(secret.getUuid()));
        } catch (Exception e) {
            secret.setState(originalState);
            throw new SecretOperationException(
                    "Could not retrieve secret content to create secret in vault: " + e.getMessage());
        }
        newVersion.setVersion(secret.getLatestVersion().getVersion() + 1);
        SecretResponseDto secretResponseDto = null;
        try {
            secretResponseDto = createSecretInVault(updatedSourceVaultProfile.getVaultInstance().getConnectorUuid(),
                    updatedSourceVaultProfile.getVaultInstanceUuid(), secret.getType(),
                    updatedSourceVaultProfile.getUuid(), secretRequest);
        } catch (ConnectorProblemException e) {
            if (e.getProblemDetail().getErrorCode() == ErrorCode.RESOURCE_ALREADY_EXISTS) {
                logger
                        .warn("Secret {} already exists in the vault {}", secret.getName(),
                                updatedSourceVaultProfile.getVaultInstance().getName());
                newVersion.setVaultVersion(secret.getLatestVersion().getVaultVersion());
            } else {
                secret.setState(originalState);
                throw new SecretOperationException("Failed to create secret in vault: " + e.getMessage());
            }
        }
        if (secretResponseDto != null) {
            attributeEngine
                    .updateMetadataAttributes(secretResponseDto.getMetadata(),
                            ObjectAttributeContentInfo
                                    .builder(Resource.SECRET, secret.getUuid())
                                    .connector(updatedSourceVaultProfile.getVaultInstance().getConnectorUuid())
                                    .source(Resource.VAULT_PROFILE, updatedSourceVaultProfile.getUuid())
                                    .sourceName(updatedSourceVaultProfile.getName())
                                    .build());
            newVersion.setVaultVersion(secretResponseDto.getVersion());
        }
        List<RequestAttribute> previousSourceVaultProfileAttributes = attributeEngine
                .getRequestObjectDataAttributesContent(ObjectAttributeContentInfo
                        .builder(Resource.SECRET, secret.getUuid())
                        .connector(currentSourceVaultProfile.getVaultInstance().getConnectorUuid())
                        .build());
        attributeEngine
                .deleteObjectAttributesContent(AttributeType.DATA,
                        ObjectAttributeContentInfo
                                .builder(Resource.SECRET, secret.getUuid())
                                .connector(currentSourceVaultProfile.getVaultInstance().getConnectorUuid())
                                .build());
        attributeEngine
                .updateObjectDataAttributesContent(ObjectAttributeContentInfo
                        .builder(Resource.SECRET, secret.getUuid())
                        .connector(updatedSourceVaultProfile.getVaultInstance().getConnectorUuid())
                        .build(), request.getSecretAttributes());
        newVersion.setFingerprint(secret.getLatestVersion().getFingerprint());
        secretVersionRepository.save(newVersion);
        secret.setLatestVersion(newVersion);
        secret.getVersions().add(newVersion);
        secretRepository.save(secret);

        // Move original source vault profile to sync vault profiles
        Secret2SyncVaultProfile secret2SyncVaultProfile = new Secret2SyncVaultProfile();
        secret2SyncVaultProfile.setSecretAttributes(previousSourceVaultProfileAttributes);
        secret2SyncVaultProfile
                .setId(new Secret2SyncVaultProfileId(secret.getUuid(), currentSourceVaultProfile.getUuid()));
        secret2SyncVaultProfile.setVaultProfile(currentSourceVaultProfile);
        secret2SyncVaultProfile.setSecret(secret);
        secret2SyncVaultProfileRepository.save(secret2SyncVaultProfile);

        // If new source vault profile was in sync vault profiles, remove association
        if (secret
                .getSyncVaultProfiles()
                .stream()
                .anyMatch(profile -> profile.getVaultProfile().getUuid().equals(updatedSourceVaultProfile.getUuid()))) {
            secret2SyncVaultProfileRepository
                    .deleteById(new Secret2SyncVaultProfileId(secret.getUuid(), updatedSourceVaultProfile.getUuid()));
            secret
                    .getSyncVaultProfiles()
                    .removeIf(
                            profile -> profile.getVaultProfile().getUuid().equals(updatedSourceVaultProfile.getUuid()));
        }
        secret.setSourceVaultProfile(updatedSourceVaultProfile);
    }

    private void handleSecretRejected(UUID resourceUuid, ResourceAction action, SecretState originalState)
            throws NotFoundException {
        Secret secret = secretRepository
                .findByUuid(SecuredUUID.fromUUID(resourceUuid))
                .orElseThrow(() -> new NotFoundException(Secret.class, resourceUuid));
        if (action == ResourceAction.CREATE) {
            secret.setState(SecretState.REJECTED);
        } else {
            secret.setState(originalState);
        }
        secretRepository.save(secret);
    }

    @Override
    public void approvalCreatedAction(UUID resourceUuid) throws NotFoundException {
        Secret secret = secretRepository
                .findByUuid(SecuredUUID.fromUUID(resourceUuid))
                .orElseThrow(() -> new NotFoundException(Secret.class, resourceUuid));
        secret.setState(SecretState.PENDING_APPROVAL);
        secretRepository.save(secret);
    }

    @Override
    public void processSecretAction(ActionMessage actionMessage, boolean hasApproval, boolean isApproved)
            throws ConnectorException, NotFoundException, AttributeException, JsonProcessingException,
            SecretOperationException {
        SecretActionData secretActionData = ACTION_DATA_MAPPER
                .convertValue(actionMessage.getData(), SecretActionData.class);

        // handle rejected actions
        if (hasApproval && !isApproved) {
            handleSecretRejected(actionMessage.getResourceUuid(), actionMessage.getResourceAction(),
                    secretActionData.originalState());
            return;
        }

        switch (actionMessage.getResourceAction()) {
            case CREATE -> {
                SecretRequestDto secretRequestDto = new SecretRequestDto();
                secretRequestDto.setName(secretActionData.name());
                secretRequestDto
                        .setSecret(MAPPER
                                .readValue(SecretsUtil
                                        .decodeAndDecryptSecretString(secretActionData.encryptedContent(),
                                                SecretEncodingVersion.V1),
                                        SecretContent.class));
                secretRequestDto.setAttributes(secretActionData.attributes());
                createSecretAction(actionMessage.getResourceUuid(), secretRequestDto, isApproved);
            }
            case UPDATE -> {
                SecretUpdateRequestDto secretUpdateRequestDto = new SecretUpdateRequestDto();
                secretUpdateRequestDto
                        .setSecret(MAPPER
                                .readValue(SecretsUtil
                                        .decodeAndDecryptSecretString(secretActionData.encryptedContent(),
                                                SecretEncodingVersion.V1),
                                        SecretContent.class));
                secretUpdateRequestDto.setAttributes(secretActionData.attributes());
                updateSecretAction(actionMessage.getResourceUuid(), secretUpdateRequestDto, isApproved,
                        secretActionData.originalState());
            }
            case DELETE -> deleteSecretAction(actionMessage.getResourceUuid(), isApproved,
                    secretActionData.originalState(), secretActionData.deleteInVault(), secretActionData.releasedBy());
            case UPDATE_SOURCE_VAULT_PROFILE -> {
                SecretUpdateObjectsDto secretUpdateObjectsDto = new SecretUpdateObjectsDto();
                secretUpdateObjectsDto.setSourceVaultProfileUuid(secretActionData.updatedSourceVaultProfileUuid());
                secretUpdateObjectsDto.setSecretAttributes(secretActionData.attributes());
                updateSourceVaultProfile(secretUpdateObjectsDto, actionMessage.getResourceUuid(), isApproved,
                        secretActionData.originalState());
            }
            default -> logger
                    .error("Action listener does not support action {} for resource {}",
                            actionMessage.getResourceAction().getCode(), actionMessage.getResource().getLabel());
        }
    }

    /**
     * The vault's answer to the content request. A validation refusal loses its words only here, where it can only be
     * the vault's: the preparation before it raises Core's own, which keep theirs.
     */
    private SecretContentResponseDto fetchSecretContent(ConnectorDetailDto connector,
            com.otilm.api.model.connector.secrets.SecretRequestDto request, SecretVersion version, Secret secret,
            boolean withoutTheVaultsWords) throws ConnectorException {
        try {
            return connectorApiFactory
                    .getSecretApiClient(connector)
                    .getSecretContent(connector, request, version.getVaultVersion());
        } catch (ValidationException e) {
            throw withoutTheVaultsWords ? outboundContainment.validationRefusalWithoutWords(requestFor(secret)) : e;
        }
    }

    private static void requireVaultConnector(UUID connectorUuid) {
        if (connectorUuid == null) {
            throw new ValidationException(
                    "Cannot load attributes for secret operation, when vault instance is not associated with connector");
        }
    }

    private static String requestFor(Secret secret) {
        return "request for secret '%s'".formatted(secret.getName());
    }

    @Override
    @ExternalAuthorization(resource = Resource.SECRET, action = ResourceAction.GET_SECRET_CONTENT)
    public ResourceObjectContentData getResourceObjectContent(UUID uuid)
            throws NotFoundException, ConnectorException, AttributeException {
        ResourceSecretContentData resourceSecretContentData = new ResourceSecretContentData();
        SecretContent contentDto = getSecretContent(uuid, true);
        resourceSecretContentData.setContent(contentDto);
        return resourceSecretContentData;
    }

    @Override
    @ExternalAuthorization(resource = Resource.SECRET, action = ResourceAction.GET_SECRET_CONTENT)
    public ResourceObjectContentData getAuthorizedObjectAttributes(SecuredUUID objectUuid)
            throws NotFoundException, ConnectorException, AttributeException {
        // Dereference a stored SECRET reference (for example an authority's OAuth-client secret) so a stateless
        // connector receives usable inline content instead of a bare reference. Object-scoped GET_SECRET_CONTENT on
        // this SecuredUUID, plus the vault-profile-membership gate inside getSecretContent, authorize the ambient
        // caller per object; the reference expander resolves secrets only through this guarded method.
        return getResourceObjectContent(objectUuid.getValue());
    }

    @Override
    @ExternalAuthorization(resource = Resource.SECRET, action = ResourceAction.DETAIL)
    public NameAndUuidDto getResourceObjectExternal(SecuredUUID objectUuid) throws NotFoundException {
        Secret secret = getSecretEntity(objectUuid.getValue());
        return new NameAndUuidDto(secret.getUuid(), secret.getName());
    }

    @Override
    public Optional<ListingParent> listingParent() {
        return Optional
                .of(new ListingParent(Resource.VAULT_PROFILE, ResourceAction.MEMBERS,
                        Secret_.SOURCE_VAULT_PROFILE_UUID));
    }

    @Override
    public NameAndUuidDto getResourceObjectInternal(UUID objectUuid) throws NotFoundException {
        return secretRepository.findResourceObject(objectUuid, Secret_.name);
    }

    @Override
    @ExternalAuthorization(resource = Resource.SECRET, action = ResourceAction.LIST,
            parentResource = Resource.VAULT_PROFILE, parentAction = ResourceAction.MEMBERS)
    public List<NameAndUuidDto> listResourceObjects(SecurityFilter filter, List<SearchFilterRequestDto> filters,
            PaginationRequestDto pagination) {
        filter.setParentRefProperty(Secret_.SOURCE_VAULT_PROFILE_UUID);
        final Supplier<CustomAttributeContentFilter> contentFilter = attributeEngine.customAttributeContentFilterOnce();
        return secretRepository
                .listResourceObjects(filter, Secret_.name, (root, cb, cq) -> FilterPredicatesBuilder
                        .getFiltersPredicate(cb, cq, root, filters, contentFilter), pagination);
    }

    @Override
    public void evaluatePermissionChain(SecuredUUID uuid) throws NotFoundException {
        getSecretEntity(uuid.getValue());
    }

    private SecretResponseDto createSecretInVault(UUID connectorUuid, UUID vaultUuid, SecretType type,
            UUID vaultProfileUuid, SecretRequestDto secretRequest)
            throws ConnectorException, NotFoundException, AttributeException {
        CreateSecretRequestDto createSecretRequestDto = new CreateSecretRequestDto();
        createSecretRequestDto.setName(secretRequest.getName());
        createSecretRequestDto.setSecret(secretRequest.getSecret());

        ConnectorDetailDto connectorDetailDto = loadSecretOperationRequest(connectorUuid, vaultUuid, vaultProfileUuid,
                type, secretRequest.getAttributes(), createSecretRequestDto);

        return connectorApiFactory
                .getSecretApiClient(connectorDetailDto)
                .createSecret(connectorDetailDto, createSecretRequestDto);
    }

    private SecretResponseDto updateSecretInVault(Secret secret, VaultProfile vaultProfile,
            SecretUpdateRequestDto secretRequest, List<RequestAttribute> secretAttributes)
            throws NotFoundException, ConnectorException, AttributeException {
        UUID connectorUuid = vaultProfile.getVaultInstance().getConnectorUuid();

        // Ensure that the incoming secret content type (if specified) matches the persisted secret type
        if (secretRequest.getSecret().getType() != secret.getType()) {
            throw new ValidationException("Secret type cannot be changed during update.");
        }

        UpdateSecretRequestDto updateSecretRequestDto = new UpdateSecretRequestDto();
        updateSecretRequestDto.setName(secret.getName());
        updateSecretRequestDto.setSecret(secretRequest.getSecret());
        updateSecretRequestDto
                .setMetadata(attributeEngine
                        .getMetadataAttributesDefinitionContent(ObjectAttributeContentInfo
                                .builder(Resource.SECRET, secret.getUuid())
                                .connector(connectorUuid)
                                .build()));

        ConnectorDetailDto connectorDetailDto = loadSecretOperationRequest(connectorUuid,
                vaultProfile.getVaultInstanceUuid(), vaultProfile.getUuid(), secret.getType(), secretAttributes,
                updateSecretRequestDto);

        return connectorApiFactory
                .getSecretApiClient(connectorDetailDto)
                .updateSecret(connectorDetailDto, updateSecretRequestDto);
    }

    private ConnectorDetailDto loadSecretRequestDto(UUID connectorUuid, VaultProfile vaultProfile, Secret secret,
            List<RequestAttribute> secretAttributes,
            com.otilm.api.model.connector.secrets.SecretRequestDto secretRequestDto)
            throws ConnectorException, NotFoundException, AttributeException {
        secretRequestDto.setName(secret.getName());
        secretRequestDto.setType(secret.getType());
        secretRequestDto
                .setMetadata(attributeEngine
                        .getMetadataAttributesDefinitionContent(ObjectAttributeContentInfo
                                .builder(Resource.SECRET, secret.getUuid())
                                .connector(connectorUuid)
                                .build()));

        return loadSecretOperationRequest(connectorUuid, vaultProfile.getVaultInstanceUuid(), vaultProfile.getUuid(),
                secret.getType(), secretAttributes, secretRequestDto);
    }

    @Override
    @ExternalAuthorization(resource = Resource.SECRET, action = ResourceAction.LIST,
            parentResource = Resource.VAULT_PROFILE, parentAction = ResourceAction.MEMBERS)
    public Long statisticsSecretCount(SecurityFilter filter) {
        filter.setParentRefProperty(Secret_.SOURCE_VAULT_PROFILE_UUID);
        return secretRepository.countUsingSecurityFilter(filter, null);
    }

    @Override
    @ExternalAuthorization(resource = Resource.SECRET, action = ResourceAction.LIST,
            parentResource = Resource.VAULT_PROFILE, parentAction = ResourceAction.MEMBERS)
    public StatisticsDto addSecretStatistics(SecurityFilter filter, StatisticsDto dto) {
        filter.setParentRefProperty(Secret_.SOURCE_VAULT_PROFILE_UUID);
        long start = System.nanoTime();
        try (ExecutorService executor = new DelegatingSecurityContextExecutorService(
                Executors.newVirtualThreadPerTaskExecutor())) {
            List<Future<Void>> futures = executor.invokeAll(List.of(() -> {
                dto
                        .setSecretStatByType(secretRepository
                                .countGroupedUsingSecurityFilter(filter, null, Secret_.type, null, null));
                return null;
            }, () -> {
                dto
                        .setSecretStatByState(secretRepository
                                .countGroupedUsingSecurityFilter(filter, null, Secret_.state, null, null));
                return null;
            }, () -> {
                dto
                        .setSecretStatByComplianceStatus(secretRepository
                                .countGroupedUsingSecurityFilter(filter, null, Secret_.complianceStatus, null, null));
                return null;
            }, () -> {
                dto
                        .setSecretStatByVaultProfile(secretRepository
                                .countGroupedUsingSecurityFilter(filter, Secret_.sourceVaultProfile, VaultProfile_.name,
                                        null, null));
                return null;
            }, () -> {
                dto
                        .setSecretStatByGroup(secretRepository
                                .countGroupedUsingSecurityFilter(filter, Secret_.groups, Group_.name, null, null));
                return null;
            }));
            processFutures(futures);
        } catch (InterruptedException e) {
            logger.error("An error occurred during calculation of secret statistics: {}", e.getMessage());
            Thread.currentThread().interrupt();
        }
        logger.debug("Secret statistics calculated in {} ms", (System.nanoTime() - start) / 1_000_000L);
        return dto;
    }

    private static void processFutures(List<Future<Void>> futures) throws InterruptedException {
        for (Future<Void> future : futures) {
            try {
                future.get();
            } catch (ExecutionException ex) {
                logger.error("An error occurred during calculation of secret statistics", ex.getCause());
            }
        }
    }

    private ConnectorDetailDto loadSecretOperationRequest(UUID connectorUuid, UUID vaultInstanceUuid,
            UUID vaultProfileUuid, SecretType type, List<RequestAttribute> secretAttributes,
            SecretOperationRequest secretOperationRequest)
            throws ConnectorException, NotFoundException, AttributeException {
        requireVaultConnector(connectorUuid);

        ConnectorDetailDto connectorDetailDto = connectorService.getConnector(SecuredUUID.fromUUID(connectorUuid));

        vaultInstanceService
                .loadAttributesForSecretOperation(connectorDetailDto, vaultInstanceUuid, vaultProfileUuid,
                        secretOperationRequest);

        List<BaseAttribute> secretAttributesDefinitions = connectorApiFactory
                .getSecretApiClient(connectorDetailDto)
                .getSecretAttributes(connectorDetailDto, type);
        attributeEngine.updateAttributeDefinitionsWithCallback(connectorUuid, secretAttributesDefinitions);
        List<RequestAttribute> requestSecretAttributes = connectorRequestAttributesBuilder
                .prepareRequestAttributesForConnectorRequest(connectorUuid, secretAttributesDefinitions,
                        secretAttributes);
        secretOperationRequest.setSecretAttributes(requestSecretAttributes);

        return connectorDetailDto;
    }
}
