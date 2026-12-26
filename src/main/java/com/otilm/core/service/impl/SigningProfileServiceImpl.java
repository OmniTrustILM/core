package com.otilm.core.service.impl;

import com.otilm.api.clients.ApiClientConnectorInfo;
import com.otilm.api.exception.AlreadyExistException;
import com.otilm.api.exception.AttributeException;
import com.otilm.api.exception.ConnectorException;
import com.otilm.api.exception.ConnectorProblemException;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.exception.ValidationError;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.client.attribute.RequestAttribute;
import com.otilm.api.model.client.attribute.ResponseAttribute;
import com.otilm.api.model.client.certificate.SearchFilterRequestDto;
import com.otilm.api.model.client.certificate.SearchRequestDto;
import com.otilm.api.model.client.connector.v2.FeatureFlag;
import com.otilm.api.model.client.signing.profile.SigningProfileDto;
import com.otilm.api.model.client.signing.profile.SigningProfileListDto;
import com.otilm.api.model.client.signing.profile.SigningProfileRequestDto;
import com.otilm.api.model.client.signing.profile.SimplifiedSigningProfileDto;
import com.otilm.api.model.client.signing.profile.record.SigningRecordPersistenceMode;
import com.otilm.api.model.client.signing.profile.record.SigningRecordPolicyRequestDto;
import com.otilm.api.model.client.signing.profile.scheme.DelegatedSigningRequestDto;
import com.otilm.api.model.client.signing.profile.scheme.ManagedSigningRequestSchemeInterface;
import com.otilm.api.model.client.signing.profile.scheme.ManagedSigningType;
import com.otilm.api.model.client.signing.profile.scheme.OneTimeKeyManagedSigningRequestDto;
import com.otilm.api.model.client.signing.profile.scheme.SigningScheme;
import com.otilm.api.model.client.signing.profile.scheme.SigningSchemeRequestDto;
import com.otilm.api.model.client.signing.profile.scheme.StaticKeyManagedSigningRequestDto;
import com.otilm.api.model.client.signing.profile.workflow.ContentSigningWorkflowRequestDto;
import com.otilm.api.model.client.signing.profile.workflow.RawSigningWorkflowRequestDto;
import com.otilm.api.model.client.signing.profile.workflow.SigningWorkflowType;
import com.otilm.api.model.client.signing.profile.workflow.TimestampingWorkflowRequestDto;
import com.otilm.api.model.client.signing.profile.workflow.WorkflowRequestDto;
import com.otilm.api.model.client.signing.protocols.tsp.TspActivationDetailDto;
import com.otilm.api.model.common.BulkActionMessageDto;
import com.otilm.api.model.common.NameAndUuidDto;
import com.otilm.api.model.common.PaginationResponseDto;
import com.otilm.api.model.common.attribute.common.AttributeType;
import com.otilm.api.model.common.attribute.common.BaseAttribute;
import com.otilm.api.model.common.enums.cryptography.DigestAlgorithm;
import com.otilm.api.model.common.enums.cryptography.KeyType;
import com.otilm.api.model.common.enums.cryptography.SignatureAlgorithm;
import com.otilm.api.model.common.error.ErrorCode;
import com.otilm.api.model.common.signature.DocumentTransferMode;
import com.otilm.api.model.common.signature.SignatureLevel;
import com.otilm.api.model.connector.signatures.formatting.v2.SignatureFormattingAttributesDto;
import com.otilm.api.model.connector.signatures.formatting.v2.declaration.SignatureFamilyDeclarationDto;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.certificate.CertificateDto;
import com.otilm.api.model.core.scheduler.PaginationRequestDto;
import com.otilm.api.model.core.search.FilterFieldSource;
import com.otilm.api.model.core.search.SearchFieldDataByGroupDto;
import com.otilm.api.model.core.search.SearchFieldDataDto;
import com.otilm.api.model.core.signing.SigningProtocol;
import com.otilm.api.model.core.signing.signingrecord.SigningRecordListDto;
import com.otilm.core.aop.OutsideTransaction;
import com.otilm.core.attribute.engine.AttributeEngine;
import com.otilm.core.attribute.engine.AttributeEngine.CustomAttributeContentFilter;
import com.otilm.core.attribute.engine.AttributeOperation;
import com.otilm.core.attribute.engine.records.ObjectAttributeContentInfo;
import com.otilm.core.cluster.ClusterOperationSynchronizer;
import com.otilm.core.comparator.SearchFieldDataComparator;
import com.otilm.core.config.cache.CacheConfig;
import com.otilm.core.config.cache.CacheEvictor;
import com.otilm.core.dao.entity.Audited_;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.entity.Connector;
import com.otilm.core.dao.entity.RaProfile;
import com.otilm.core.dao.entity.TokenProfile;
import com.otilm.core.dao.entity.signing.SigningProfile;
import com.otilm.core.dao.entity.signing.SigningProfileVersion;
import com.otilm.core.dao.entity.signing.SigningProfile_;
import com.otilm.core.dao.entity.signing.TimeQualityConfiguration;
import com.otilm.core.dao.entity.signing.TspProfile;
import com.otilm.core.dao.repository.CryptographicKeyItemRepository;
import com.otilm.core.dao.repository.signing.SigningProfileRepository;
import com.otilm.core.dao.repository.signing.SigningProfileVersionRepository;
import com.otilm.core.dao.repository.signing.TimeQualityConfigurationRepository;
import com.otilm.core.enums.FilterField;
import com.otilm.core.exception.ValidationErrorWithProblemCause;
import com.otilm.core.mapper.signing.SigningProfileMapper;
import com.otilm.core.model.auth.ResourceAction;
import com.otilm.core.model.crypto.AttributesWithOwner;
import com.otilm.core.model.crypto.CryptographicKeyItemOperationModel;
import com.otilm.core.model.signing.CertificatePurposeRequirements;
import com.otilm.core.model.signing.SigningKeyItems;
import com.otilm.core.model.signing.SigningProfileModel;
import com.otilm.core.model.signing.TspProfileModel;
import com.otilm.core.model.signing.resolved.ResolvedManagedScheme;
import com.otilm.core.model.signing.resolved.ResolvedStaticKeyManagedSigning;
import com.otilm.core.model.signing.scheme.ManagedSigning;
import com.otilm.core.model.signing.scheme.SigningSchemeModel;
import com.otilm.core.model.signing.scheme.StaticKeyManagedSigning;
import com.otilm.core.model.signing.workflow.SigningWorkflow;
import com.otilm.core.security.authz.AnyPrincipalEndpoint;
import com.otilm.core.security.authz.ExternalAuthorization;
import com.otilm.core.security.authz.SecuredUUID;
import com.otilm.core.security.authz.SecurityFilter;
import com.otilm.core.service.CertificateInternalService;
import com.otilm.core.service.CommentInternalService;
import com.otilm.core.service.ConnectorInternalService;
import com.otilm.core.service.CryptographicOperationInternalService;
import com.otilm.core.service.RaProfileInternalService;
import com.otilm.core.service.SigningProfileExternalService;
import com.otilm.core.service.SigningProfileInternalService;
import com.otilm.core.service.SigningRecordExternalService;
import com.otilm.core.service.SigningRecordInternalService;
import com.otilm.core.service.TokenProfileInternalService;
import com.otilm.core.service.TspProfileInternalService;
import com.otilm.core.service.handler.DataDigestSigningCapability;
import com.otilm.core.service.model.SecuredList;
import com.otilm.core.service.writer.SigningProfileWriter;
import com.otilm.core.signing.contentsigning.declaration.ContentSigningDeclarations;
import com.otilm.core.signing.contentsigning.formatting.ContentSigningFormattingAttributes;
import com.otilm.core.signing.contentsigning.formatting.ContentSigningFormattingDefinitions;
import com.otilm.core.signing.contentsigning.formatting.SigningRequestAttributesCheck;
import com.otilm.core.signing.contentsigning.profile.ConnectorProfileValidation;
import com.otilm.core.signing.contentsigning.profile.ContentSigningWorkflowValidator;
import com.otilm.core.signing.contentsigning.profile.TimestampSourceEligibility;
import com.otilm.core.signing.contentsigning.profile.TimestampSourceRequests;
import com.otilm.core.signing.engine.error.SigningEngineException;
import com.otilm.core.signing.engine.resolver.ManagedSchemeResolver;
import com.otilm.core.signing.engine.signer.SignerFactory;
import com.otilm.core.signing.formatting.FormattingAttributeDefinitions;
import com.otilm.core.signing.formatting.FormattingAttributesCheck;
import com.otilm.core.signing.formatting.SignatureFormattingInterfaces;
import com.otilm.core.signing.rawsigning.RawSigningCertificateFilter;
import com.otilm.core.signing.rawsigning.RawSigningProfileRules;
import com.otilm.core.util.AuthHelper;
import com.otilm.core.util.CertificateEligibilityUtil;
import com.otilm.core.util.FilterPredicatesBuilder;
import com.otilm.core.util.RequestValidatorHelper;
import com.otilm.core.util.SearchHelper;
import jakarta.annotation.Nullable;
import jakarta.persistence.criteria.CriteriaBuilder;
import jakarta.persistence.criteria.CriteriaQuery;
import jakarta.persistence.criteria.Predicate;
import jakarta.persistence.criteria.Root;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.function.Supplier;
import java.util.stream.Collectors;
import lombok.extern.slf4j.Slf4j;
import org.apache.commons.lang3.function.TriFunction;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.cache.annotation.Cacheable;
import org.springframework.context.annotation.Lazy;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.interceptor.TransactionAspectSupport;

@Service(Resource.Codes.SIGNING_PROFILE)
@Slf4j
public class SigningProfileServiceImpl implements SigningProfileExternalService, SigningProfileInternalService {

    /** Names the cause of an undeclared allowed entry, because that entry matches no declared attribute. */
    private static final String ALLOWED_SIGNING_REQUEST_ATTRIBUTES_FIELD = "workflow.allowedSigningRequestAttributes";

    /**
     * Defines which signing protocols an operator may enable per workflow type. Only protocols a client can actually
     * reach belong here.
     */
    private static final Map<SigningWorkflowType, Set<SigningProtocol>> SUPPORTED_PROTOCOLS = Map
            .ofEntries(Map.entry(SigningWorkflowType.TIMESTAMPING, EnumSet.of(SigningProtocol.TSP)),
                    Map.entry(SigningWorkflowType.DOCUMENT_SIGNING, EnumSet.of(SigningProtocol.ILM_NATIVE)),
                    Map.entry(SigningWorkflowType.CODE_SIGNING, EnumSet.of(SigningProtocol.ILM_NATIVE)),
                    Map.entry(SigningWorkflowType.CUSTOM_SIGNING, EnumSet.of(SigningProtocol.ILM_NATIVE)),
                    Map.entry(SigningWorkflowType.RAW_SIGNING, EnumSet.of(SigningProtocol.ILM_NATIVE)));

    private SigningProfileServiceImpl self;
    private AuthHelper authHelper;
    private CryptographicOperationInternalService cryptographicOperationService;
    private ManagedSchemeResolver managedSchemeResolver;
    private SignerFactory signerFactory;
    private DataDigestSigningCapability dataDigestSigningCapability;
    private RawSigningCertificateFilter rawSigningCertificateFilter;
    private CertificateInternalService certificateService;
    private ConnectorInternalService connectorService;
    private TokenProfileInternalService tokenProfileService;
    private RaProfileInternalService raProfileService;
    private SigningRecordExternalService signingRecordService;
    private SigningRecordInternalService signingRecordInternalService;

    private CryptographicKeyItemRepository cryptographicKeyItemRepository;
    private SigningProfileRepository signingProfileRepository;
    private SigningProfileVersionRepository signingProfileVersionRepository;
    private SigningProfileWriter signingProfileWriter;
    private TimeQualityConfigurationRepository timeQualityConfigurationRepository;
    private TspProfileInternalService tspProfileService;
    private AttributeEngine attributeEngine;
    private FormattingAttributeDefinitions formattingAttributeDefinitions;
    private CacheEvictor cacheEvictor;
    private ClusterOperationSynchronizer clusterSynchronizer;
    private ContentSigningWorkflowValidator contentSigningWorkflowValidator;
    private ContentSigningFormattingAttributes contentSigningFormattingAttributes;
    private ContentSigningDeclarations contentSigningDeclarations;
    private ConnectorProfileValidation connectorProfileValidation;

    // ──────────────────────────────────────────────────────────────────────────
    // List / search
    // ──────────────────────────────────────────────────────────────────────────

    @Override
    @ExternalAuthorization(resource = Resource.SIGNING_PROFILE, action = ResourceAction.LIST)
    @Transactional(readOnly = true)
    public List<SearchFieldDataByGroupDto> getSearchableFieldInformation() {
        List<SearchFieldDataByGroupDto> searchFieldDataByGroupDtos = attributeEngine
                .getResourceSearchableFields(Resource.SIGNING_PROFILE, false);
        List<SearchFieldDataDto> fields = new ArrayList<>(List
                .of(SearchHelper.prepareSearch(FilterField.SIGNING_PROFILE_NAME),
                        SearchHelper.prepareSearch(FilterField.SIGNING_PROFILE_ENABLED),
                        SearchHelper.prepareSearch(FilterField.SIGNING_PROFILE_SIGNING_SCHEME),
                        SearchHelper.prepareSearch(FilterField.SIGNING_PROFILE_WORKFLOW_TYPE),
                        SearchHelper
                                .prepareSearch(FilterField.SIGNING_PROFILE_TSP_PROFILE,
                                        tspProfileService.findAllNames()),
                        SearchHelper
                                .prepareSearch(FilterField.SIGNING_PROFILE_TIME_QUALITY_CONFIGURATION,
                                        timeQualityConfigurationRepository.findAllNames())));
        fields.sort(new SearchFieldDataComparator());
        searchFieldDataByGroupDtos.add(new SearchFieldDataByGroupDto(fields, FilterFieldSource.PROPERTY));
        return searchFieldDataByGroupDtos;
    }

    @Override
    @AnyPrincipalEndpoint
    public List<SigningProtocol> listSupportedProtocols(SigningWorkflowType workflowType) {
        return List.copyOf(SUPPORTED_PROTOCOLS.getOrDefault(workflowType, EnumSet.noneOf(SigningProtocol.class)));
    }

    @Override
    @ExternalAuthorization(resource = Resource.SIGNING_PROFILE, action = ResourceAction.LIST)
    @Transactional(readOnly = true)
    public PaginationResponseDto<SigningProfileListDto> listSigningProfiles(SearchRequestDto request,
            SecurityFilter filter) {
        RequestValidatorHelper.revalidateSearchRequestDto(request, Resource.SIGNING_PROFILE);
        Pageable p = PageRequest.of(request.getPageNumber() - 1, request.getItemsPerPage());
        final Supplier<CustomAttributeContentFilter> contentFilter = attributeEngine.customAttributeContentFilterOnce();
        TriFunction<Root<SigningProfile>, CriteriaBuilder, CriteriaQuery<?>, Predicate> predicate = (root, cb,
                cq) -> FilterPredicatesBuilder.getFiltersPredicate(cb, cq, root, request.getFilters(), contentFilter);
        List<SigningProfileListDto> profiles = signingProfileRepository
                .findUsingSecurityFilter(filter, List.of(), predicate, p,
                        (root, cb) -> cb.desc(root.get(Audited_.CREATED)))
                .stream()
                .map(SigningProfileMapper::toListDto)
                .toList();
        PaginationResponseDto<SigningProfileListDto> response = new PaginationResponseDto<>();
        response.setItems(profiles);
        response.setPageNumber(request.getPageNumber());
        response.setItemsPerPage(request.getItemsPerPage());
        response.setTotalItems(signingProfileRepository.countUsingSecurityFilter(filter, predicate));
        response.setTotalPages((int) Math.ceil((double) response.getTotalItems() / request.getItemsPerPage()));
        return response;
    }

    @Override
    @ExternalAuthorization(resource = Resource.TIME_QUALITY_CONFIGURATION, action = ResourceAction.DETAIL,
            parentResource = Resource.SIGNING_PROFILE, parentAction = ResourceAction.LIST)
    @Transactional(readOnly = true)
    public List<SimplifiedSigningProfileDto> listSigningProfilesAssociatedTimeQualityConfiguration(
            SecuredUUID timeQualityConfigurationUuid, SecurityFilter filter) {
        return listSigningProfileEntitiesAssociatedTimeQualityConfiguration(timeQualityConfigurationUuid, filter)
                .getAllowed()
                .stream()
                .map(SigningProfileMapper::toSimpleDto)
                .toList();
    }

    @Override
    @ExternalAuthorization(resource = Resource.TIME_QUALITY_CONFIGURATION, action = ResourceAction.DETAIL,
            parentResource = Resource.SIGNING_PROFILE, parentAction = ResourceAction.LIST)
    @Transactional(readOnly = true)
    public SecuredList<SigningProfile> listSigningProfileEntitiesAssociatedTimeQualityConfiguration(
            SecuredUUID timeQualityConfigurationUuid, SecurityFilter filter) {
        List<SigningProfile> signingProfiles = signingProfileRepository
                .findAllByTimeQualityConfigurationUuid(timeQualityConfigurationUuid.getValue());
        return SecuredList.fromFilter(filter, signingProfiles);
    }

    @Override
    @ExternalAuthorization(resource = Resource.TSP_PROFILE, action = ResourceAction.DETAIL,
            parentResource = Resource.SIGNING_PROFILE, parentAction = ResourceAction.LIST)
    @Transactional(readOnly = true)
    public SecuredList<SigningProfile> listSigningProfilesAssociatedWithTsp(SecuredUUID tspProfileUuid,
            SecurityFilter filter) {
        List<SigningProfile> signingProfiles = signingProfileRepository
                .findAllByTspProfileUuid(tspProfileUuid.getValue());
        return SecuredList.fromFilter(filter, signingProfiles);
    }

    @Override
    @ExternalAuthorization(resource = Resource.CERTIFICATE, action = ResourceAction.LIST)
    public List<CertificateDto> listSigningCertificates(SigningWorkflowType signingWorkflowType,
            boolean qualifiedTimestamp, boolean requireNonRepudiation, Set<String> requiredExtendedKeyUsageOids) {
        List<CertificateDto> eligibleCertificates = certificateService
                .listDigitalSigningCertificates(SecurityFilter.create(), signingWorkflowType, qualifiedTimestamp,
                        CertificatePurposeRequirements.of(requireNonRepudiation, requiredExtendedKeyUsageOids));
        return signingWorkflowType == SigningWorkflowType.RAW_SIGNING
                ? rawSigningCertificateFilter.retainDataDigestSigningKeys(eligibleCertificates)
                : eligibleCertificates;
    }

    @Override
    @ExternalAuthorization(resource = Resource.CERTIFICATE, action = ResourceAction.DETAIL)
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    public List<BaseAttribute> listSignatureAttributesForCertificate(SecuredUUID certificateUuid)
            throws NotFoundException, ConnectorException {
        UUID keyUuid = signingKeyUuid(certificateUuid);
        if (keyUuid == null) {
            return List.of();
        }
        return cryptographicOperationService.listSignAttributeSchema(keyUuid).definitions();
    }

    @Override
    @ExternalAuthorization(resource = Resource.SIGNING_PROFILE, action = ResourceAction.ANY)
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    public List<BaseAttribute> listSignatureFormattingConnectorAttributes(UUID connectorUuid,
            SecuredUUID signingProfileUuid) throws NotFoundException, ConnectorException, AttributeException {
        return fetchTimestampingFormattingDefinitions(connectorUuid);
    }

    @Override
    @ExternalAuthorization(resource = Resource.SIGNING_PROFILE, action = ResourceAction.ANY)
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    public SignatureFormattingAttributesDto listSignatureFormattingConnectorContentSigningAttributes(UUID connectorUuid,
            String family, SignatureLevel level, SecuredUUID signingProfileUuid)
            throws NotFoundException, ConnectorException, AttributeException {
        contentSigningWorkflowValidator
                .requireConnectorServes(connectorService.getConnectorEntity(SecuredUUID.fromUUID(connectorUuid)),
                        family, level);
        ContentSigningFormattingDefinitions definitions = fetchContentSigningDefinitions(connectorUuid, family, level);
        return new SignatureFormattingAttributesDto(definitions.signingProfileAttributes(),
                List.copyOf(definitions.signingRequestAttributes()));
    }

    @Override
    @ExternalAuthorization(resource = Resource.SIGNING_PROFILE, action = ResourceAction.ANY)
    @Transactional(readOnly = true)
    public List<SignatureFamilyDeclarationDto> listSignatureFormattingConnectorDeclarations(UUID connectorUuid,
            SecuredUUID signingProfileUuid) throws NotFoundException {
        Connector connector = connectorService.getConnectorEntity(SecuredUUID.fromUUID(connectorUuid));
        return contentSigningDeclarations.families(connector.getUuid());
    }

    @Override
    @ExternalAuthorization(resource = Resource.SIGNING_PROFILE, action = ResourceAction.LIST)
    @Transactional(readOnly = true)
    public List<String> findAllNames() {
        return signingProfileRepository.findAllNames();
    }

    // ──────────────────────────────────────────────────────────────────────────
    // Get (with optional version)
    // ──────────────────────────────────────────────────────────────────────────

    @Override
    @ExternalAuthorization(resource = Resource.SIGNING_PROFILE, action = ResourceAction.DETAIL)
    @Transactional(readOnly = true)
    public SigningProfile getSigningProfileEntity(SecuredUUID uuid) throws NotFoundException {
        return findByUuid(uuid);
    }

    @Override
    @ExternalAuthorization(resource = Resource.SIGNING_PROFILE, action = ResourceAction.DETAIL)
    public SigningProfileModel<? extends SigningWorkflow, ? extends SigningSchemeModel> getSigningProfileModel(
            String name) throws NotFoundException {
        return self.loadSigningProfileModel(name);
    }

    /** Cache loader. No authorization annotation by design. */
    @Override
    @Cacheable(value = CacheConfig.SIGNING_PROFILE_CACHE, key = "#name", sync = true)
    @Transactional(readOnly = true, noRollbackFor = NotFoundException.class)
    public SigningProfileModel<?, ?> loadSigningProfileModel(String name) throws NotFoundException {
        SigningProfile profile = signingProfileRepository
                .findByName(name)
                .orElseThrow(() -> new NotFoundException(SigningProfile.class, name));
        SigningProfileVersion currentVersion = profile
                .getVersions()
                .stream()
                .filter(v -> v.getVersion() == profile.getLatestVersion())
                .findFirst()
                .orElseThrow(() -> new IllegalStateException(
                        "Signing Profile '" + name + "' has no row for latestVersion " + profile.getLatestVersion()));

        List<RequestAttribute> signingOperationAttributes = signingOperationAttributesOf(profile.getUuid(),
                currentVersion);
        List<RequestAttribute> signatureFormattingConnectorAttributes = attributeEngine
                .getRequestObjectDataAttributesContent(ObjectAttributeContentInfo
                        .builder(Resource.SIGNING_PROFILE, profile.getUuid())
                        .connector(currentVersion.getSignatureFormattingConnectorUuid())
                        .operation(AttributeOperation.WORKFLOW_FORMATTING)
                        .version(currentVersion.getVersion())
                        .build());

        return switch (currentVersion.getWorkflowType()) {
            case TIMESTAMPING -> SigningProfileMapper
                    .toManagedTimestampingModel(profile, currentVersion, signingOperationAttributes,
                            signatureFormattingConnectorAttributes);
            case DOCUMENT_SIGNING, CODE_SIGNING,
                    CUSTOM_SIGNING ->
                SigningProfileMapper
                        .toManagedContentSigningModel(profile, currentVersion, signingOperationAttributes,
                                signatureFormattingConnectorAttributes);
            case RAW_SIGNING ->
                SigningProfileMapper.toManagedRawSigningModel(profile, currentVersion, signingOperationAttributes);
        };
    }

    @Override
    @Transactional(readOnly = true, noRollbackFor = NotFoundException.class)
    public ManagedSigning managedSchemeOf(UUID profileUuid, int version) throws NotFoundException {
        SigningProfileVersion signingProfileVersion = signingProfileVersionRepository
                .findBySigningProfileUuidAndVersion(profileUuid, version)
                .orElseThrow(() -> versionNotFound(version));
        List<RequestAttribute> signingOperationAttributes = signingOperationAttributesOf(profileUuid,
                signingProfileVersion);
        return SigningProfileMapper.buildManagedSchemeModel(signingProfileVersion, signingOperationAttributes);
    }

    private List<RequestAttribute> signingOperationAttributesOf(UUID profileUuid, SigningProfileVersion version) {
        return attributeEngine
                .getRequestObjectDataAttributesContent(ObjectAttributeContentInfo
                        .builder(Resource.SIGNING_PROFILE, profileUuid)
                        .connector(signingAttributeOwner(version))
                        .operation(AttributeOperation.SIGN)
                        .version(version.getVersion())
                        .build());
    }

    @Override
    public Optional<TspProfileModel> resolveTspProfileForSigningProfileAuthentication(String signingProfileName)
            throws NotFoundException {
        String linkedTspProfileName = self.loadLinkedTspProfileName(signingProfileName);
        if (linkedTspProfileName == null) {
            return Optional.empty();
        }
        return Optional.of(tspProfileService.resolveTspProfileForAuthentication(linkedTspProfileName));
    }

    // Self-invoked helper to apply @Transactional.
    @Transactional(readOnly = true)
    String loadLinkedTspProfileName(String signingProfileName) throws NotFoundException {
        SigningProfile profile = signingProfileRepository
                .findByName(signingProfileName)
                .orElseThrow(() -> new NotFoundException(SigningProfile.class, signingProfileName));
        if (profile.getTspProfileUuid() == null) {
            return null;
        }
        TspProfile tspProfile = profile.getTspProfile();
        if (tspProfile == null) {
            throw new NotFoundException(TspProfile.class, profile.getTspProfileUuid());
        }
        return tspProfile.getName();
    }

    /**
     * Evicts a signing profile by name. Callers inside a {@code @Transactional} method
     * (persistUpdate/delete/enable/disable/activateTsp/deactivateTsp) reach the deferred branch, so the cache entry
     * survives until the mutating transaction commits. Callers whose transaction has already committed (the
     * {@code NOT_SUPPORTED} create path) evict immediately.
     */
    private void evictSigningProfileCache(String name) {
        cacheEvictor.evict(CacheConfig.SIGNING_PROFILE_CACHE, name);
    }

    @Override
    @ExternalAuthorization(resource = Resource.SIGNING_PROFILE, action = ResourceAction.DETAIL)
    @Transactional(readOnly = true)
    public SigningProfileDto getSigningProfile(SecuredUUID uuid, Integer version) throws NotFoundException {
        SigningProfile profile = findByUuid(uuid);
        if (version != null) {
            SigningProfileVersion spv = signingProfileVersionRepository
                    .findBySigningProfileUuidAndVersion(profile.getUuid(), version)
                    .orElseThrow(() -> versionNotFound(version));
            return buildDtoFromVersion(profile, spv);
        } else {
            return buildDtoFromProfile(profile);
        }
    }

    // ──────────────────────────────────────────────────────────────────────────
    // Create
    // ──────────────────────────────────────────────────────────────────────────

    @Override
    @ExternalAuthorization(resource = Resource.SIGNING_PROFILE, action = ResourceAction.CREATE)
    @OutsideTransaction
    public SigningProfileDto createSigningProfile(SigningProfileRequestDto request)
            throws AlreadyExistException, AttributeException, ConnectorException, NotFoundException {
        if (signingProfileRepository.findByName(request.getName()).isPresent()) {
            throw new AlreadyExistException("Signing Profile with name '" + request.getName() + "' already exists.");
        }
        validateSigningSchemeCoherence(request.getSigningScheme());
        attributeEngine.validateCustomAttributesContent(Resource.SIGNING_PROFILE, request.getCustomAttributes());
        validateContentSigningWorkflow(request, null);
        validateSigningKeyWorkflowBinding(request);
        validateRawSigningWorkflow(request);
        revalidateSigningCertificate(request.getSigningScheme());
        List<BaseAttribute> formattingDefinitions = fetchFormattingAttributeDefinitions(request.getWorkflow(),
                request.getSigningScheme().getSigningScheme());
        AttributesWithOwner signingSchema = fetchValidatedSigningOperationSchema(request.getSigningScheme());
        Set<DocumentTransferMode> transferModes = validateWithFormattingConnector(request, formattingDefinitions);
        SigningProfileDto created = self.persistCreate(request, formattingDefinitions, signingSchema, transferModes);
        evictSigningProfileCache(created.getName());
        return created;
    }

    @Transactional(rollbackFor = Exception.class)
    SigningProfileDto persistCreate(SigningProfileRequestDto request, List<BaseAttribute> formattingDefinitions,
            AttributesWithOwner signingSchema, Set<DocumentTransferMode> transferModes)
            throws AttributeException, NotFoundException {
        Objects.requireNonNull(request, "request must not be null");
        Objects.requireNonNull(formattingDefinitions, "formattingDefinitions must not be null");
        Objects.requireNonNull(signingSchema, "signingSchema must not be null");
        SigningProfile profile = new SigningProfile();
        profile.setName(request.getName());
        profile.setDescription(request.getDescription());
        profile.setLatestVersion(1);

        SigningProfileVersion v1 = new SigningProfileVersion();
        v1.setVersion(1);
        applyWorkflow(profile, v1, request.getWorkflow(), request.getSigningScheme().getSigningScheme(), transferModes);
        applyScheme(profile, v1, request.getSigningScheme());
        applyRecordPolicyToVersion(v1, request.getRecordPolicy());
        profile = signingProfileRepository.save(profile);
        v1.setSigningProfile(profile);
        signingProfileVersionRepository.save(v1);

        List<ResponseAttribute> customAttributes = attributeEngine
                .updateObjectCustomAttributesContent(Resource.SIGNING_PROFILE, profile.getUuid(),
                        request.getCustomAttributes());
        List<ResponseAttribute> signingOperationAttributes = persistSigningOperationAttributes(profile, v1,
                request.getSigningScheme(), signingSchema);
        List<ResponseAttribute> signatureFormattingConnectorAttributes = persistSignatureFormattingConnectorAttributes(
                profile, v1, request.getWorkflow(), formattingDefinitions);
        return SigningProfileMapper
                .toDto(profile, v1, customAttributes, signingOperationAttributes,
                        signatureFormattingConnectorAttributes, timestampSourceProfileName(v1));
    }

    // ──────────────────────────────────────────────────────────────────────────
    // Update (lenient version bump with advisory locking)
    // ──────────────────────────────────────────────────────────────────────────

    @Override
    @ExternalAuthorization(resource = Resource.SIGNING_PROFILE, action = ResourceAction.UPDATE)
    @OutsideTransaction
    public SigningProfileDto updateSigningProfile(SecuredUUID uuid, SigningProfileRequestDto request)
            throws AlreadyExistException, AttributeException, ConnectorException, NotFoundException {
        validateSigningSchemeCoherence(request.getSigningScheme());
        attributeEngine.validateCustomAttributesContent(Resource.SIGNING_PROFILE, request.getCustomAttributes());
        validateContentSigningWorkflow(request, uuid.getValue());
        validateSigningKeyWorkflowBinding(request);
        validateRawSigningWorkflow(request);
        revalidateSigningCertificate(request.getSigningScheme());
        List<BaseAttribute> formattingDefinitions = fetchFormattingAttributeDefinitions(request.getWorkflow(),
                request.getSigningScheme().getSigningScheme());
        AttributesWithOwner signingSchema = fetchValidatedSigningOperationSchema(request.getSigningScheme());
        Set<DocumentTransferMode> transferModes = validateWithFormattingConnector(request, formattingDefinitions);
        SignatureAlgorithm timestampSignatureAlgorithm = timestampSignatureAlgorithmOf(request);
        return self
                .persistUpdate(uuid, request, formattingDefinitions, signingSchema, transferModes,
                        timestampSignatureAlgorithm);
    }

    /**
     * @param timestampSignatureAlgorithm the algorithm a timestamping update would sign tokens with; {@code null} for
     * another workflow or an algorithm that cannot be resolved
     */
    @Transactional(rollbackFor = Exception.class)
    SigningProfileDto persistUpdate(SecuredUUID uuid, SigningProfileRequestDto request,
            List<BaseAttribute> formattingDefinitions, AttributesWithOwner signingSchema,
            Set<DocumentTransferMode> transferModes, @Nullable SignatureAlgorithm timestampSignatureAlgorithm)
            throws AlreadyExistException, AttributeException, NotFoundException {
        Objects.requireNonNull(uuid, "uuid must not be null");
        Objects.requireNonNull(request, "request must not be null");
        Objects.requireNonNull(formattingDefinitions, "formattingDefinitions must not be null");
        Objects.requireNonNull(signingSchema, "signingSchema must not be null");
        // Serialize the bump decision per profile to prevent concurrent updates from racing.
        lockProfile(uuid);

        SigningProfile profile = findByUuid(uuid);
        // Capture the previous name under the advisory lock so concurrent renames evict the committed source name.
        String oldName = profile.getName();

        Optional<SigningProfile> existingWithSameName = signingProfileRepository.findByName(request.getName());
        if (existingWithSameName.isPresent() && !existingWithSameName.get().getUuid().equals(profile.getUuid())) {
            throw new AlreadyExistException("Signing Profile with name '" + request.getName() + "' already exists.");
        }

        profile.setName(request.getName());
        profile.setDescription(request.getDescription());

        int latestVersion = profile.getLatestVersion();
        SigningProfileVersion currentVersion = signingProfileVersionRepository
                .findBySigningProfileUuidAndVersion(profile.getUuid(), latestVersion)
                .orElseThrow(() -> versionNotFound(latestVersion));
        boolean bump = updateKeepsVersion(profile.getUuid(), currentVersion, request);

        SigningProfileVersion version;
        if (bump) {
            profile.setLatestVersion(profile.getLatestVersion() + 1);
            version = new SigningProfileVersion();
            copyRecordPolicy(currentVersion, version);
        } else {
            version = currentVersion;
        }
        version.setSigningProfile(profile);
        version.setVersion(profile.getLatestVersion());

        applyWorkflow(profile, version, request.getWorkflow(), request.getSigningScheme().getSigningScheme(),
                transferModes);
        applyScheme(profile, version, request.getSigningScheme());
        dropProtocolsTheConfigurationCannotCarry(profile);
        applyRecordPolicyToVersion(version, request.getRecordPolicy());
        refuseLeavingTimestampSourceUnusable(uuid.getValue(), oldName, version);
        refuseLeavingTimestampsUnembeddable(uuid.getValue(), oldName, version, timestampSignatureAlgorithm);
        profile = signingProfileRepository.save(profile);
        signingProfileVersionRepository.save(version);

        List<ResponseAttribute> customAttributes = attributeEngine
                .updateObjectCustomAttributesContent(Resource.SIGNING_PROFILE, profile.getUuid(),
                        request.getCustomAttributes());
        List<ResponseAttribute> signingOperationAttributes = persistSigningOperationAttributes(profile, version,
                request.getSigningScheme(), signingSchema);
        List<ResponseAttribute> signatureFormattingConnectorAttributes = persistSignatureFormattingConnectorAttributes(
                profile, version, request.getWorkflow(), formattingDefinitions);
        tspProfileService.evictAllCachedModels();
        evictSigningProfileCache(oldName);
        evictSigningProfileCache(profile.getName());
        return SigningProfileMapper
                .toDto(profile, version, customAttributes, signingOperationAttributes,
                        signatureFormattingConnectorAttributes, timestampSourceProfileName(version));
    }

    // ──────────────────────────────────────────────────────────────────────────
    // Delete
    // ──────────────────────────────────────────────────────────────────────────

    @Override
    @ExternalAuthorization(resource = Resource.SIGNING_PROFILE, action = ResourceAction.DELETE)
    @Transactional
    public void deleteSigningProfile(SecuredUUID uuid) throws NotFoundException, ValidationException {
        SigningProfile profile = findByUuid(uuid);
        deleteSigningProfile(profile);
    }

    @Override
    @ExternalAuthorization(resource = Resource.SIGNING_PROFILE, action = ResourceAction.DELETE)
    public List<BulkActionMessageDto> bulkDeleteSigningProfiles(List<SecuredUUID> uuids) {
        List<BulkActionMessageDto> messages = new ArrayList<>();
        for (SecuredUUID uuid : uuids) {
            SigningProfile profile = null;
            try {
                profile = findByUuid(uuid);
                self.deleteInOwnTransaction(profile);
            } catch (Exception e) {
                log.error("Failed to delete Signing Profile {}", uuid, e);
                messages
                        .add(BulkActionMessageDto
                                .failure(uuid.toString(), profile != null ? profile.getName() : "", e,
                                        "Delete failed"));
            }
        }
        return messages;
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    void deleteInOwnTransaction(SigningProfile profile) throws ValidationException {
        deleteSigningProfile(profile);
    }

    /**
     * Superseded version rows are retained for audit and cannot be edited. The hold is released only by deleting the
     * referencing profile.
     */
    private List<String> timestampSourceBlockers(UUID timestampSourceProfileUuid) {
        List<SigningProfile> latestVersionReferrers = signingProfileVersionRepository
                .findSigningProfilesUsingTimestampSourceProfileInLatestVersion(timestampSourceProfileUuid);
        Set<UUID> latestVersionReferrerUuids = latestVersionReferrers
                .stream()
                .map(SigningProfile::getUuid)
                .collect(Collectors.toSet());
        List<SigningProfile> supersededOnlyReferrers = signingProfileVersionRepository
                .findSigningProfilesUsingTimestampSourceProfile(timestampSourceProfileUuid)
                .stream()
                .filter(referrer -> !latestVersionReferrerUuids.contains(referrer.getUuid()))
                .toList();

        List<String> blockers = new ArrayList<>();
        if (!latestVersionReferrers.isEmpty()) {
            blockers.add(namedAsTimestampSourceBy(latestVersionReferrers));
        }
        if (!supersededOnlyReferrers.isEmpty()) {
            blockers
                    .add("it is named as the timestamp source only in superseded version(s) of these Signing Profile(s): %s. A superseded version cannot be edited, so the hold is released only by deleting the referencing profile. This first requires deleting its signing records"
                            .formatted(listableNames(supersededOnlyReferrers)));
        }
        return blockers;
    }

    private String namedAsTimestampSourceBy(List<SigningProfile> referencingProfiles) {
        return "it is named as the timestamp source by these Signing Profile(s): %s. Repoint them, or set their level to SIGNED and drop their timestamp source"
                .formatted(listableNames(referencingProfiles));
    }

    /** A refusal names only the profiles its caller may list and counts the rest, so it reveals no other name. */
    private String listableNames(List<SigningProfile> profiles) {
        return namesOf(listable(profiles));
    }

    private SecuredList<SigningProfile> listable(List<SigningProfile> profiles) {
        SecurityFilter listFilter = SecurityFilter.create();
        listFilter.setResourceFilter(authHelper.loadObjectPermissions(Resource.SIGNING_PROFILE, ResourceAction.LIST));
        return SecuredList.fromFilter(listFilter, profiles);
    }

    private static NotFoundException versionNotFound(int version) {
        return new NotFoundException("Signing Profile version " + version + " not found");
    }

    private static String namesOf(SecuredList<SigningProfile> securedProfiles) {
        List<String> names = new ArrayList<>(
                securedProfiles.getAllowed().stream().map(SigningProfile::getName).toList());
        int hiddenCount = securedProfiles.getForbidden().size();
        if (hiddenCount > 0) {
            names.add("%d you lack permission to list".formatted(hiddenCount));
        }
        return String.join(", ", names);
    }

    private void deleteSigningProfile(SigningProfile signingProfile) throws ValidationException {
        SecuredList<TspProfile> tspProfiles = tspProfileService
                .listTspProfilesUsingSigningProfileAsDefault(SecuredUUID.fromUUID(signingProfile.getUuid()),
                        SecurityFilter.create());
        if (!tspProfiles.isEmpty()) {
            throw new ValidationException(ValidationError
                    .create(String
                            .format("Cannot delete Signing Profile: used as default signing profile by TSP Profiles (%d): %s",
                                    tspProfiles.size(),
                                    tspProfiles
                                            .getAllowed()
                                            .stream()
                                            .map(TspProfile::getName)
                                            .collect(Collectors.joining(", ")))));
        }

        List<String> timestampSourceBlockers = timestampSourceBlockers(signingProfile.getUuid());
        if (!timestampSourceBlockers.isEmpty()) {
            throw new ValidationException(ValidationError
                    .create(String
                            .format("Cannot delete Signing Profile '%s': %s", signingProfile.getName(),
                                    String.join("; ", timestampSourceBlockers))));
        }

        if (signingRecordInternalService.doesSigningRecordExistForProfileInternal(signingProfile.getUuid())) {
            throw new ValidationException(ValidationError
                    .create(String
                            .format("Cannot delete Signing Profile '%s': it has signing records. Delete the signing records first.",
                                    signingProfile.getName())));
        }

        signingProfileWriter.deleteAllVersionsBySigningProfileUuid(signingProfile.getUuid());
        commentService.removeObjectComments(Resource.SIGNING_PROFILE, signingProfile.getUuid());
        signingProfileRepository.delete(signingProfile);
        attributeEngine.deleteObjectAttributeContent(Resource.SIGNING_PROFILE, signingProfile.getUuid());
        tspProfileService.evictAllCachedModels();
        evictSigningProfileCache(signingProfile.getName());
    }

    // ──────────────────────────────────────────────────────────────────────────
    // Enable / disable
    // ──────────────────────────────────────────────────────────────────────────

    @Override
    @ExternalAuthorization(resource = Resource.SIGNING_PROFILE, action = ResourceAction.ENABLE)
    @Transactional
    public void enableSigningProfile(SecuredUUID uuid) throws NotFoundException {
        lockProfile(uuid);
        enableSigningProfile(findByUuid(uuid));
    }

    @Override
    @ExternalAuthorization(resource = Resource.SIGNING_PROFILE, action = ResourceAction.ENABLE)
    public List<BulkActionMessageDto> bulkEnableSigningProfiles(List<SecuredUUID> uuids) {
        List<BulkActionMessageDto> messages = new ArrayList<>();
        for (SecuredUUID uuid : uuids) {
            String name = "";
            try {
                name = signingProfileRepository.findNameByUuid(uuid.getValue()).orElse("");
                self.enableInOwnTransaction(uuid);
            } catch (Exception e) {
                log.error("Failed to enable Signing Profile {}", uuid, e);
                messages.add(BulkActionMessageDto.failure(uuid.toString(), name, e, "Enable failed"));
            }
        }
        return messages;
    }

    /**
     * Reads the profile only under the lock. The caller must not read the entity: under open-in-view it would stay
     * managed in the request's EntityManager, which this transaction reuses, and the read here would return that copy.
     */
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    void enableInOwnTransaction(SecuredUUID uuid) throws NotFoundException {
        lockProfile(uuid);
        enableSigningProfile(findByUuid(uuid));
    }

    private void enableSigningProfile(SigningProfile p) {
        p.setEnabled(true);
        signingProfileRepository.save(p);
        tspProfileService.evictAllCachedModels();
        evictSigningProfileCache(p.getName());
    }

    @Override
    @ExternalAuthorization(resource = Resource.SIGNING_PROFILE, action = ResourceAction.ENABLE)
    @Transactional
    public void disableSigningProfile(SecuredUUID uuid) throws NotFoundException {
        lockProfile(uuid);
        disableSigningProfile(findByUuid(uuid));
    }

    @Override
    @ExternalAuthorization(resource = Resource.SIGNING_PROFILE, action = ResourceAction.ENABLE)
    public List<BulkActionMessageDto> bulkDisableSigningProfiles(List<SecuredUUID> uuids) {
        List<BulkActionMessageDto> messages = new ArrayList<>();
        for (SecuredUUID uuid : uuids) {
            String name = "";
            try {
                name = signingProfileRepository.findNameByUuid(uuid.getValue()).orElse("");
                self.disableInOwnTransaction(uuid);
            } catch (Exception e) {
                log.error("Failed to disable Signing Profile {}", uuid, e);
                messages.add(BulkActionMessageDto.failure(uuid.toString(), name, e, "Disable failed"));
            }
        }
        return messages;
    }

    /**
     * Reads the profile only under the lock. The caller must not read the entity: under open-in-view it would stay
     * managed in the request's EntityManager, which this transaction reuses, and the read here would return that copy.
     */
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    void disableInOwnTransaction(SecuredUUID uuid) throws NotFoundException {
        lockProfile(uuid);
        disableSigningProfile(findByUuid(uuid));
    }

    private void disableSigningProfile(SigningProfile p) {
        refuseDisablingTimestampSourceInUse(p);
        p.setEnabled(false);
        signingProfileRepository.save(p);
        tspProfileService.evictAllCachedModels();
        evictSigningProfileCache(p.getName());
    }

    // ──────────────────────────────────────────────────────────────────────────
    // Protocol activation — TSP
    // ──────────────────────────────────────────────────────────────────────────

    @Override
    @ExternalAuthorization(resource = Resource.SIGNING_PROFILE, action = ResourceAction.DETAIL)
    @Transactional(readOnly = true)
    public TspActivationDetailDto getTspActivationDetails(SecuredUUID uuid, String baseUrl) throws NotFoundException {
        SigningProfile signingProfile = findByUuid(uuid);
        return SigningProfileMapper.toTspActivationDto(signingProfile, baseUrl);
    }

    @Override
    @ExternalAuthorization(resource = Resource.SIGNING_PROFILE, action = ResourceAction.UPDATE)
    @Transactional
    public TspActivationDetailDto activateTsp(SecuredUUID signingProfileUuid, SecuredUUID tspProfileUuid,
            String baseUrl) throws NotFoundException {
        lockProfile(signingProfileUuid);
        SigningProfile signingProfile = findByUuid(signingProfileUuid);
        validateSupportedProtocol(signingProfile.getWorkflowType(), SigningProtocol.TSP);
        TspProfile tspProfile = tspProfileService.getTspProfileEntity(tspProfileUuid);
        signingProfile.setTspProfile(tspProfile);
        signingProfileRepository.save(signingProfile);
        tspProfileService.evictAllCachedModels();
        evictSigningProfileCache(signingProfile.getName());
        return SigningProfileMapper.toTspActivationDto(signingProfile, baseUrl);
    }

    @Override
    @ExternalAuthorization(resource = Resource.SIGNING_PROFILE, action = ResourceAction.UPDATE)
    @Transactional
    public void deactivateTsp(SecuredUUID uuid) throws NotFoundException {
        lockProfile(uuid);
        SigningProfile profile = findByUuid(uuid);
        profile.setTspProfile(null);
        signingProfileRepository.save(profile);
        tspProfileService.evictAllCachedModels();
        evictSigningProfileCache(profile.getName());
    }

    @Override
    @ExternalAuthorization(resource = Resource.SIGNING_PROFILE, action = ResourceAction.UPDATE)
    @Transactional
    public void activateIlmNative(SecuredUUID uuid) throws NotFoundException {
        lockProfile(uuid);
        SigningProfile profile = findByUuid(uuid);
        validateSupportedProtocol(profile.getWorkflowType(), SigningProtocol.ILM_NATIVE);
        if (!admitsIlmNative(profile)) {
            throw new ValidationException(
                    "Signing profile '%s' uses delegated signing; ILM_NATIVE needs a key ILM signs with."
                            .formatted(profile.getName()));
        }
        refuseSharedRawSigningKey(profile);
        profile.setIlmNativeEnabled(true);
        signingProfileRepository.save(profile);
        evictSigningProfileCache(profile.getName());
    }

    @Override
    @ExternalAuthorization(resource = Resource.SIGNING_PROFILE, action = ResourceAction.UPDATE)
    @Transactional
    public void deactivateIlmNative(SecuredUUID uuid) throws NotFoundException {
        lockProfile(uuid);
        SigningProfile profile = findByUuid(uuid);
        profile.setIlmNativeEnabled(false);
        signingProfileRepository.save(profile);
        evictSigningProfileCache(profile.getName());
    }

    // ──────────────────────────────────────────────────────────────────────────
    // Signing records scoped to profile
    // ──────────────────────────────────────────────────────────────────────────

    @Override
    @ExternalAuthorization(resource = Resource.SIGNING_PROFILE, action = ResourceAction.DETAIL)
    @Transactional(readOnly = true)
    public PaginationResponseDto<SigningRecordListDto> listSigningRecordsForSigningProfile(SecuredUUID uuid,
            SearchRequestDto request, SecurityFilter filter) throws NotFoundException {
        SigningProfile profile = findByUuid(uuid);
        return signingRecordService.listSigningRecordsForProfile(profile.getUuid(), request, filter);
    }

    // ──────────────────────────────────────────────────────────────────────────
    // Private helpers
    // ──────────────────────────────────────────────────────────────────────────

    private SigningProfile findByUuid(SecuredUUID uuid) throws NotFoundException {
        return signingProfileRepository
                .findByUuid(uuid)
                .orElseThrow(() -> new NotFoundException("Signing Profile not found: " + uuid));
    }

    /**
     * Serializes the writers of one profile that decide on what another may be changing: an update bumps the version it
     * read, and the ILM_NATIVE switch is checked against the workflow and scheme an update sets.
     */
    private void lockProfile(SecuredUUID uuid) {
        clusterSynchronizer.lock("signing-profile:" + uuid.getValue());
    }

    /**
     * Content-signing profiles read the latest version of their timestamp source signing profile on every request. An
     * update that leaves the source signing profile unusable fails their next signing request.
     */
    private void refuseLeavingTimestampSourceUnusable(UUID sourceUuid, String sourceName,
            SigningProfileVersion version) {
        TimestampSourceEligibility.violation(version).ifPresent(reason -> {
            List<SigningProfile> referencingProfiles = signingProfileVersionRepository
                    .findSigningProfilesUsingTimestampSourceProfileInLatestVersion(sourceUuid);
            if (referencingProfiles.isEmpty()) {
                return;
            }
            throw new ValidationException(
                    "Cannot update Signing Profile '%s': %s, so the Signing Profile(s) naming it as their timestamp source could no longer use it: %s"
                            .formatted(sourceName, reason, listableNames(referencingProfiles)));
        });
    }

    /**
     * A content-signing profile's formatter embeds its source's timestamps on every signing request. An update that
     * leaves the formatter unable to embed them fails that profile's next request.
     */
    private void refuseLeavingTimestampsUnembeddable(UUID sourceUuid, String sourceName, SigningProfileVersion version,
            @Nullable SignatureAlgorithm timestampSignatureAlgorithm) {
        if (version.getWorkflowType() != SigningWorkflowType.TIMESTAMPING) {
            return;
        }
        Map<String, List<SigningProfile>> unableByReason = contentSigningWorkflowValidator
                .profilesUnableToEmbed(sourceUuid, timestampSignatureAlgorithm,
                        SigningProfileMapper.timestampingDigestAlgorithms(version));
        if (unableByReason.isEmpty()) {
            return;
        }
        List<String> refusals = new ArrayList<>();
        int unlistableCount = 0;
        for (Map.Entry<String, List<SigningProfile>> unable : unableByReason.entrySet()) {
            SecuredList<SigningProfile> group = listable(unable.getValue());
            unlistableCount += group.getForbidden().size();
            if (!group.getAllowed().isEmpty()) {
                refusals
                        .add("%s, so these Signing Profile(s) could not embed its timestamps: %s"
                                .formatted(unable.getKey(), String
                                        .join(", ",
                                                group.getAllowed().stream().map(SigningProfile::getName).toList())));
            }
        }
        if (unlistableCount > 0) {
            refusals
                    .add("%d Signing Profile(s) you lack permission to list could not embed its timestamps"
                            .formatted(unlistableCount));
        }
        throw new ValidationException(
                "Cannot update Signing Profile '%s': %s".formatted(sourceName, String.join("; ", refusals)));
    }

    /**
     * Resolved before the update takes the source's lock, so the key lookup runs outside it. When the algorithm cannot
     * be resolved, only a family that restricts the algorithm refuses the update.
     */
    private @Nullable SignatureAlgorithm timestampSignatureAlgorithmOf(SigningProfileRequestDto request) {
        if (!(request.getWorkflow() instanceof TimestampingWorkflowRequestDto)
                || !(request.getSigningScheme() instanceof StaticKeyManagedSigningRequestDto scheme)) {
            return null;
        }
        try {
            return signerFactory
                    .signatureAlgorithm(managedSchemeResolver.resolve(request.getName(), staticKeySigningOf(scheme)));
        } catch (SigningEngineException e) {
            log
                    .info("Signing Profile '{}' cannot resolve its signature algorithm: {}", request.getName(),
                            e.operatorMessage());
            return null;
        }
    }

    /**
     * Signing refuses a disabled timestamp source. A disabled referencing profile counts too, because it can be enabled
     * at any time, and only its latest version counts, because signing uses that one.
     */
    private void refuseDisablingTimestampSourceInUse(SigningProfile profile) {
        List<SigningProfile> referencingProfiles = signingProfileVersionRepository
                .findSigningProfilesUsingTimestampSourceProfileInLatestVersion(profile.getUuid());
        if (!referencingProfiles.isEmpty()) {
            throw new ValidationException("Cannot disable Signing Profile '%s': %s"
                    .formatted(profile.getName(), namedAsTimestampSourceBy(referencingProfiles)));
        }
    }

    private static boolean supportsProtocol(SigningWorkflowType workflowType, SigningProtocol protocol) {
        return SUPPORTED_PROTOCOLS.getOrDefault(workflowType, EnumSet.noneOf(SigningProtocol.class)).contains(protocol);
    }

    private void validateSupportedProtocol(SigningWorkflowType workflowType, SigningProtocol protocol) {
        if (!supportsProtocol(workflowType, protocol)) {
            throw new ValidationException(
                    protocol.getCode() + " is not supported for workflow type " + workflowType.getCode());
        }
    }

    /**
     * A raw profile saved before keys were bound to one workflow can still share its key with a content-signing or
     * timestamping profile, and ILM_NATIVE would let it sign raw digests with that key.
     */
    private void refuseSharedRawSigningKey(SigningProfile profile) {
        if (profile.getWorkflowType() != SigningWorkflowType.RAW_SIGNING) {
            return;
        }
        Certificate certificate = signingProfileVersionRepository
                .findLatestByProfileUuid(profile.getUuid())
                .map(SigningProfileVersion::getCertificate)
                .orElse(null);
        if (certificate == null || certificate.getKeyUuid() == null) {
            // Only a static-key scheme names a key ILM signs with.
            return;
        }
        refuseSharedSigningKey(SigningWorkflowType.RAW_SIGNING, certificate.getUuid(), certificate.getKeyUuid());
    }

    /** An update may move a profile to a workflow or scheme that cannot carry a protocol it had enabled. */
    private static void dropProtocolsTheConfigurationCannotCarry(SigningProfile profile) {
        if (!admitsIlmNative(profile)) {
            profile.setIlmNativeEnabled(false);
        }
        if (!supportsProtocol(profile.getWorkflowType(), SigningProtocol.TSP)) {
            profile.setTspProfile(null);
        }
    }

    /**
     * Native operations sign only with keys ILM manages, so ILM_NATIVE needs a workflow that offers it and a scheme
     * that is not delegated.
     */
    private static boolean admitsIlmNative(SigningProfile profile) {
        return supportsProtocol(profile.getWorkflowType(), SigningProtocol.ILM_NATIVE)
                && profile.getSigningScheme() != SigningScheme.DELEGATED;
    }

    private void validateSigningSchemeCoherence(SigningSchemeRequestDto scheme) {
        if (scheme.getSigningScheme() == SigningScheme.MANAGED
                && !(scheme instanceof ManagedSigningRequestSchemeInterface)) {
            throw new ValidationException("MANAGED signing scheme must specify managedSigningType");
        }
        if (scheme.getSigningScheme() == SigningScheme.DELEGATED
                && scheme instanceof ManagedSigningRequestSchemeInterface) {
            throw new ValidationException("DELEGATED signing scheme must not have managedSigningType");
        }
    }

    /**
     * Applies the signing scheme request to both the profile header (cache column) and the version entity
     * (authoritative).
     */
    private void applyScheme(SigningProfile p, SigningProfileVersion version, SigningSchemeRequestDto scheme)
            throws NotFoundException {
        p.setSigningScheme(scheme.getSigningScheme()); // cache column
        version.setSigningScheme(scheme.getSigningScheme());
        version.setManagedSigningType(null);
        version.setTokenProfile(null);
        version.setCertificate(null);
        version.setRaProfile(null);
        version.setCsrTemplateUuid(null);
        version.setDelegatedSignerConnector(null);

        switch (scheme) {
            case StaticKeyManagedSigningRequestDto s -> {
                version.setManagedSigningType(ManagedSigningType.STATIC_KEY);
                Certificate certificate = certificateService
                        .getCertificateEntity(SecuredUUID.fromUUID(s.getCertificateUuid()));
                CertificatePurposeRequirements certificatePurpose = certificatePurposeOf(version);
                if (CertificateEligibilityUtil
                        .isCertificateDigitalSigningAcceptable(certificate, p.getWorkflowType(),
                                Boolean.TRUE.equals(version.getQualifiedTimestamp()), certificatePurpose)) {
                    version.setCertificate(certificate);
                } else {
                    throw new ValidationException(
                            notEligibleMessage(certificate, p.getWorkflowType(), certificatePurpose));
                }
                if (!certificateService
                        .getCertificateChain(SecuredUUID.fromUUID(certificate.getUuid()), false)
                        .isCompleteChain()) {
                    throw new ValidationException("Certificate " + certificate.getUuid()
                            + " does not represent a complete certificate chain");
                }
            }
            case OneTimeKeyManagedSigningRequestDto s -> {
                version.setManagedSigningType(ManagedSigningType.ONE_TIME_KEY);
                TokenProfile tokenProfile = tokenProfileService
                        .getTokenProfileEntity(SecuredUUID.fromUUID(s.getTokenProfileUuid()));
                version.setTokenProfile(tokenProfile);
                RaProfile raProfile = raProfileService.getRaProfileEntity(SecuredUUID.fromUUID(s.getRaProfileUuid()));
                version.setRaProfile(raProfile);
                version.setCsrTemplateUuid(s.getCsrTemplateUuid());
            }
            case DelegatedSigningRequestDto s -> {
                Connector connector = connectorService.getConnectorEntity(SecuredUUID.fromUUID(s.getConnectorUuid()));
                version.setDelegatedSignerConnector(connector);
            }
            default ->
                throw new IllegalStateException("Unexpected type for Signing Scheme: " + scheme.getSigningScheme());
        }
    }

    /**
     * Applies the workflow request to both the profile header (cache columns / unversioned fields) and the version
     * entity (authoritative versioned fields). The signing scheme decides which of the workflow's fields apply at all.
     */
    private void applyWorkflow(SigningProfile p, SigningProfileVersion version, WorkflowRequestDto workflow,
            SigningScheme signingScheme, Set<DocumentTransferMode> transferModes) throws NotFoundException {
        p.setTimeQualityConfiguration(null);
        p.setWorkflowType(workflow.getType()); // cache column
        version.setWorkflowType(workflow.getType());
        version.setSignatureFormattingConnector(null);
        version.setSignatureFamily(null);
        version.setSignatureLevel(null);
        version.setTimestampSourceProfileUuid(null);
        version.setRequireNonRepudiation(false);
        version.setRequiredExtendedKeyUsageOids(new ArrayList<>());
        version.setAllowedSigningRequestAttributes(new ArrayList<>());
        version.setTransferModes(new ArrayList<>());
        version.setQualifiedTimestamp(null);
        version.setDefaultPolicyId(null);
        version.setAllowedPolicyIds(new ArrayList<>());
        version.setAllowedDigestAlgorithms(new ArrayList<>());
        version.setValidateTokenSignature(null);

        switch (workflow) {
            case ContentSigningWorkflowRequestDto w when signingScheme == SigningScheme.MANAGED ->
                applyManagedContentSigning(version, w, transferModes);
            case ContentSigningWorkflowRequestDto ignored -> {
                // Delegated signing keeps the content-signing fields at the values reset above.
            }
            case RawSigningWorkflowRequestDto w when signingScheme == SigningScheme.MANAGED -> {
                version.setRequireNonRepudiation(Boolean.TRUE.equals(w.getRequireNonRepudiation()));
                version
                        .setRequiredExtendedKeyUsageOids(new ArrayList<>(
                                Objects.requireNonNullElse(w.getRequiredExtendedKeyUsageOids(), Set.of())));
            }
            case RawSigningWorkflowRequestDto ignored -> {
                // Delegated signing keeps the purpose columns at the values reset above.
            }
            case TimestampingWorkflowRequestDto w -> {
                if (w.getSignatureFormattingConnectorUuid() == null) {
                    throw new ValidationException(
                            "Signature formatting connector is required for timestamping workflow");
                }
                Connector tsaConnector = connectorService
                        .getConnectorEntity(SecuredUUID.fromUUID(w.getSignatureFormattingConnectorUuid()));
                SignatureFormattingInterfaces
                        .requireServes(tsaConnector.getInterfaces(), tsaConnector.getName(), FeatureFlag.TIMESTAMPING);
                version.setSignatureFormattingConnector(tsaConnector);
                version.setQualifiedTimestamp(w.getQualifiedTimestamp());
                version.setDefaultPolicyId(w.getDefaultPolicyId());
                version
                        .setAllowedPolicyIds(
                                w.getAllowedPolicyIds() != null ? w.getAllowedPolicyIds() : new ArrayList<>());
                if (w.getAllowedDigestAlgorithms() != null) {
                    version
                            .setAllowedDigestAlgorithms(
                                    w.getAllowedDigestAlgorithms().stream().map(DigestAlgorithm::getCode).toList());
                }
                version.setValidateTokenSignature(w.getValidateTokenSignature());
                // Time Quality Configuration is unversioned
                if (w.getTimeQualityConfigurationUuid() != null) {
                    TimeQualityConfiguration tqc = timeQualityConfigurationRepository
                            .findByUuid(SecuredUUID.fromUUID(w.getTimeQualityConfigurationUuid()))
                            .orElseThrow(() -> new NotFoundException(TimeQualityConfiguration.class,
                                    w.getTimeQualityConfigurationUuid()));
                    p.setTimeQualityConfiguration(tqc);
                }
            }
            default -> throw new IllegalStateException("Unexpected type for Signing Workflow: " + workflow);
        }
    }

    /**
     * Runs outside the persistence transaction, so a request the contract already refuses never reaches a connector
     * round-trip: {@code fetchFormattingAttributeDefinitions} calls the named provider straight after this.
     */
    private void validateContentSigningWorkflow(SigningProfileRequestDto request, @Nullable UUID targetProfileUuid)
            throws NotFoundException {
        if (!(request.getWorkflow() instanceof ContentSigningWorkflowRequestDto w)) {
            return;
        }
        if (request.getSigningScheme().getSigningScheme() != SigningScheme.MANAGED) {
            requireNoSignatureFormattingConnector(w);
            requireNoLevelLadder(w);
            requireNoAllowedSigningRequestAttributes(w);
            return;
        }
        StaticKeyManagedSigningRequestDto scheme = requireStaticKeyManagedSigning(request.getSigningScheme());
        Connector formattingConnector = connectorService
                .getConnectorEntity(SecuredUUID.fromUUID(requireSignatureFormattingConnectorUuid(w)));
        requireCertificateAccess(scheme.getCertificateUuid());
        SignatureAlgorithm signatureAlgorithm = signatureAlgorithmOf(request.getName(), scheme);
        contentSigningWorkflowValidator.validate(w, formattingConnector, signatureAlgorithm, targetProfileUuid);
    }

    /** The certificate's signing snapshot and key items are read without access checks, so the caller's comes first. */
    private void requireCertificateAccess(UUID certificateUuid) throws NotFoundException {
        certificateService.getCertificateEntity(SecuredUUID.fromUUID(certificateUuid));
    }

    /** Signing resolves the algorithm the same way, so save checks the algorithm the profile signs with. */
    private SignatureAlgorithm signatureAlgorithmOf(String profileName, StaticKeyManagedSigningRequestDto scheme) {
        ResolvedManagedScheme signingScheme = resolveSigningScheme(profileName, scheme);
        return signatureAlgorithmOf(profileName, scheme.getCertificateUuid(), signingScheme);
    }

    private ResolvedManagedScheme resolveSigningScheme(String profileName, StaticKeyManagedSigningRequestDto scheme) {
        try {
            return managedSchemeResolver.resolve(profileName, staticKeySigningOf(scheme));
        } catch (SigningEngineException e) {
            throw unresolvableSignatureAlgorithm(profileName, scheme.getCertificateUuid(), e);
        }
    }

    private static StaticKeyManagedSigning staticKeySigningOf(StaticKeyManagedSigningRequestDto scheme) {
        return new StaticKeyManagedSigning(scheme.getCertificateUuid(),
                Objects.requireNonNullElse(scheme.getSigningOperationAttributes(), List.of()));
    }

    private SignatureAlgorithm signatureAlgorithmOf(String profileName, UUID certificateUuid,
            ResolvedManagedScheme signingScheme) {
        try {
            return signerFactory.signatureAlgorithm(signingScheme);
        } catch (SigningEngineException e) {
            throw unresolvableSignatureAlgorithm(profileName, certificateUuid, e);
        }
    }

    private static ValidationException unresolvableSignatureAlgorithm(String profileName, UUID certificateUuid,
            SigningEngineException e) {
        log.info("Signing Profile '{}' cannot resolve its signature algorithm: {}", profileName, e.operatorMessage());
        return new ValidationException("Signature algorithm cannot be resolved for certificate %s: %s"
                .formatted(certificateUuid, e.clientMessage()));
    }

    /**
     * Only the static-key scheme resolves for content signing, so a one-time-key profile would save cleanly and then
     * fail on every request.
     */
    private static StaticKeyManagedSigningRequestDto requireStaticKeyManagedSigning(SigningSchemeRequestDto scheme) {
        if (!(scheme instanceof StaticKeyManagedSigningRequestDto staticKeyScheme)) {
            throw new ValidationException("Managed content signing requires the %s managed signing type"
                    .formatted(ManagedSigningType.STATIC_KEY));
        }
        return staticKeyScheme;
    }

    private static UUID requireSignatureFormattingConnectorUuid(ContentSigningWorkflowRequestDto w) {
        if (w.getSignatureFormattingConnectorUuid() == null) {
            throw new ValidationException(
                    "Signature formatting connector is required for an ILM-managed content signing workflow");
        }
        return w.getSignatureFormattingConnectorUuid();
    }

    /**
     * Runs outside the persistence transaction, beside {@code validateContentSigningWorkflow}, and after the key
     * binding check, so a key another workflow signs with is refused for that whatever its provider. A delegated raw
     * profile names no certificate, since its signer connector holds the key, so neither the algorithm rule nor the
     * provider rule applies to it.
     */
    private void validateRawSigningWorkflow(SigningProfileRequestDto request) throws NotFoundException {
        if (!(request.getWorkflow() instanceof RawSigningWorkflowRequestDto)) {
            return;
        }
        SigningSchemeRequestDto scheme = request.getSigningScheme();
        RawSigningProfileRules.refuseOneTimeKey(scheme);
        if (!(scheme instanceof StaticKeyManagedSigningRequestDto staticKeyScheme)) {
            return;
        }
        UUID certificateUuid = staticKeyScheme.getCertificateUuid();
        requireCertificateAccess(certificateUuid);
        ResolvedManagedScheme signingScheme = resolveSigningScheme(request.getName(), staticKeyScheme);
        SignatureAlgorithm signatureAlgorithm = signatureAlgorithmOf(request.getName(), certificateUuid, signingScheme);
        RawSigningProfileRules.requireDataDigestSigning(signatureAlgorithm);
        RawSigningProfileRules
                .requireDataDigestSigningProvider(certificateUuid, dataDigestSigningSupportOf(signingScheme));
    }

    /** Signing uses the private key item; resolving the signature algorithm has already refused a key without one. */
    private DataDigestSigningCapability.Support dataDigestSigningSupportOf(ResolvedManagedScheme signingScheme)
            throws NotFoundException {
        CryptographicKeyItemOperationModel privateKeyItem = switch (signingScheme) {
            case ResolvedStaticKeyManagedSigning staticKey ->
                SigningKeyItems.first(KeyType.PRIVATE_KEY, staticKey.keyItems()).orElseThrow();
        };
        return dataDigestSigningCapability.of(privateKeyItem);
    }

    /**
     * Refuses a key that a profile of a {@link RawSigningProfileRules#conflictingWorkflows conflicting workflow} signs,
     * or once signed, with, through any certificate. Runs outside the persistence transaction; only a static-key
     * profile names a key ILM signs with.
     */
    private void validateSigningKeyWorkflowBinding(SigningProfileRequestDto request) throws NotFoundException {
        if (!(request.getSigningScheme() instanceof StaticKeyManagedSigningRequestDto scheme)) {
            return;
        }
        UUID certificateUuid = scheme.getCertificateUuid();
        requireCertificateAccess(certificateUuid);
        UUID keyUuid = certificateService.getSigningCertificate(certificateUuid).keyUuid();
        if (keyUuid == null) {
            // The eligibility check refuses a certificate without a key.
            return;
        }
        refuseSharedSigningKey(request.getWorkflow().getType(), certificateUuid, keyUuid);
    }

    /**
     * Validates a static-key certificate again, so that, unless validation is disabled for the certificate, the
     * eligibility check reads a status computed from its chain as it is now. The stored status lags any change on the
     * chain, such as an issuer losing trust, until the certificate's own validation runs. Runs outside the persistence
     * transaction, as {@link CertificateInternalService#validateIfEnabled} requires.
     */
    private void revalidateSigningCertificate(SigningSchemeRequestDto scheme) throws NotFoundException {
        if (scheme instanceof StaticKeyManagedSigningRequestDto staticKey) {
            certificateService.validateIfEnabled(staticKey.getCertificateUuid());
        }
    }

    private void refuseSharedSigningKey(SigningWorkflowType workflowType, UUID certificateUuid, UUID keyUuid) {
        List<String> conflictingProfileNames = signingProfileVersionRepository
                .findProfileNamesBySigningKeyAndWorkflowIn(keyUuid,
                        RawSigningProfileRules.conflictingWorkflows(workflowType));
        RawSigningProfileRules.refuseSharedSigningKey(workflowType, certificateUuid, conflictingProfileNames);
    }

    /**
     * Whether an update writes its change as a new version instead of overwriting {@code current} in place. A change of
     * workflow or signing key always keeps the old version: a profile can sign without leaving a record, and the key
     * binding reads what a key signed for from the stored versions.
     */
    private boolean updateKeepsVersion(UUID profileUuid, SigningProfileVersion current,
            SigningProfileRequestDto request) throws NotFoundException {
        return current.getWorkflowType() != request.getWorkflow().getType()
                || leavesSigningKey(current, request.getSigningScheme())
                || signingRecordInternalService.doesSigningRecordExistInternal(profileUuid, current.getVersion())
                || recordPolicyDiffersFromVersion(current, request.getRecordPolicy());
    }

    /** Whether {@code scheme} moves the profile off the key {@code current} signs with, to another key or to none. */
    private boolean leavesSigningKey(SigningProfileVersion current, SigningSchemeRequestDto scheme)
            throws NotFoundException {
        Certificate currentCertificate = current.getCertificate();
        if (currentCertificate == null || currentCertificate.getKeyUuid() == null) {
            return false;
        }
        if (!(scheme instanceof StaticKeyManagedSigningRequestDto staticKey)) {
            return true;
        }
        UUID requestedKeyUuid = certificateService
                .getCertificateEntity(SecuredUUID.fromUUID(staticKey.getCertificateUuid()))
                .getKeyUuid();
        return !currentCertificate.getKeyUuid().equals(requestedKeyUuid);
    }

    /**
     * Resolves and stores a workflow that {@code validateContentSigningWorkflow} validated, and its formatting
     * connector judged, before the transaction opened.
     */
    private void applyManagedContentSigning(SigningProfileVersion version, ContentSigningWorkflowRequestDto w,
            Set<DocumentTransferMode> transferModes) throws NotFoundException {
        Connector contentConnector = connectorService
                .getConnectorEntity(SecuredUUID.fromUUID(w.getSignatureFormattingConnectorUuid()));
        version.setSignatureFormattingConnector(contentConnector);
        version.setSignatureFamily(w.getFamily());
        version.setSignatureLevel(w.getLevel());
        version.setTimestampSourceProfileUuid(TimestampSourceRequests.internalProfileUuid(w.getTimestampSource()));
        version.setRequireNonRepudiation(Boolean.TRUE.equals(w.getRequireNonRepudiation()));
        version
                .setRequiredExtendedKeyUsageOids(
                        new ArrayList<>(Objects.requireNonNullElse(w.getRequiredExtendedKeyUsageOids(), Set.of())));
        version
                .setAllowedSigningRequestAttributes(
                        new ArrayList<>(Objects.requireNonNullElse(w.getAllowedSigningRequestAttributes(), Set.of())));
        List<DocumentTransferMode> modesInDeclarationOrder = transferModes
                .stream()
                .sorted()
                .collect(Collectors.toCollection(ArrayList::new));
        version.setTransferModes(modesInDeclarationOrder);
    }

    /**
     * A delegated signature is built by the signer connector outside ILM, which is why the API contract refuses a
     * formatting connector on such a request. A version that stored one anyway would advertise formatting the platform
     * never performs, and would collect attributes nothing ever replays.
     */
    private static void requireNoSignatureFormattingConnector(ContentSigningWorkflowRequestDto w) {
        if (w.getSignatureFormattingConnectorUuid() != null) {
            throw new ValidationException(
                    "signatureFormattingConnectorUuid must be omitted for delegated content signing: the signer connector builds the data to be signed itself");
        }
        if (w.getSignatureFormattingConnectorAttributes() != null
                && !w.getSignatureFormattingConnectorAttributes().isEmpty()) {
            throw new ValidationException(
                    "signatureFormattingConnectorAttributes must be omitted for delegated content signing: no formatting connector is configured to consume them");
        }
    }

    /**
     * The signer connector levels a delegated signature itself, so the family, level and timestamp source are its own.
     */
    private static void requireNoLevelLadder(ContentSigningWorkflowRequestDto w) {
        if (w.getFamily() != null || w.getLevel() != null || w.getTimestampSource() != null) {
            throw new ValidationException(
                    "family, level and timestampSource must be omitted for delegated content signing: the signer connector levels the signature itself");
        }
    }

    /**
     * Allowed signing request attributes name a formatting connector's declarations. The signer connector formats a
     * delegated signature itself.
     */
    private static void requireNoAllowedSigningRequestAttributes(ContentSigningWorkflowRequestDto w) {
        if (w.getAllowedSigningRequestAttributes() != null && !w.getAllowedSigningRequestAttributes().isEmpty()) {
            throw new ValidationException(
                    "allowedSigningRequestAttributes must be omitted for delegated content signing: the signer connector formats the signature itself");
        }
    }

    private static String notEligibleMessage(Certificate certificate, SigningWorkflowType workflowType,
            CertificatePurposeRequirements certificatePurpose) {
        return "Certificate " + certificate.getUuid() + " is not eligible for signing workflow type " + workflowType
                + CertificateEligibilityUtil
                        .describeSigningPurposeMismatch(certificate, workflowType, certificatePurpose)
                        .map(reason -> ": " + reason)
                        .orElse("");
    }

    private static CertificatePurposeRequirements certificatePurposeOf(SigningProfileVersion version) {
        return CertificatePurposeRequirements
                .of(version.isRequireNonRepudiation(), version.getRequiredExtendedKeyUsageOids());
    }

    private boolean recordPolicyDiffersFromVersion(SigningProfileVersion v, SigningRecordPolicyRequestDto p) {
        if (p == null) {
            return false;
        }
        return v.isRecordingEnabled() != p.isRecordingEnabled()
                || v.isRecordRequestMetadata() != p.isRecordRequestMetadata()
                || v.isRecordSignature() != p.isRecordSignature()
                || v.isRecordSignedDocument() != p.isRecordSignedDocument() || v.isRecordDtbs() != p.isRecordDtbs()
                || !Objects.equals(v.getRetentionDays(), p.getRetentionDays())
                || v.isDeleteAfterRetrieval() != p.isDeleteAfterRetrieval()
                || resolvePersistenceMode(p) != v.getPersistenceMode();
    }

    /** An update without a record policy keeps the current one, also when it writes a new version. */
    private static void copyRecordPolicy(SigningProfileVersion from, SigningProfileVersion to) {
        to.setRecordingEnabled(from.isRecordingEnabled());
        to.setRecordRequestMetadata(from.isRecordRequestMetadata());
        to.setRecordSignature(from.isRecordSignature());
        to.setRecordSignedDocument(from.isRecordSignedDocument());
        to.setRecordDtbs(from.isRecordDtbs());
        to.setRetentionDays(from.getRetentionDays());
        to.setDeleteAfterRetrieval(from.isDeleteAfterRetrieval());
        to.setPersistenceMode(from.getPersistenceMode());
    }

    private void applyRecordPolicyToVersion(SigningProfileVersion v, SigningRecordPolicyRequestDto p) {
        if (p == null) {
            return;
        }
        v.setRecordingEnabled(p.isRecordingEnabled());
        v.setRecordRequestMetadata(p.isRecordRequestMetadata());
        v.setRecordSignature(p.isRecordSignature());
        v.setRecordSignedDocument(p.isRecordSignedDocument());
        v.setRecordDtbs(p.isRecordDtbs());
        v.setRetentionDays(p.getRetentionDays());
        v.setDeleteAfterRetrieval(p.isDeleteAfterRetrieval());
        v.setPersistenceMode(resolvePersistenceMode(p));
    }

    private SigningRecordPersistenceMode resolvePersistenceMode(SigningRecordPolicyRequestDto p) {
        return p.getPersistenceMode() != null ? p.getPersistenceMode() : SigningRecordPersistenceMode.DEFERRED_DURABLE;
    }

    /**
     * Builds a full DTO from a version row. Reads attributes from AttributeEngine using the version number.
     */
    private SigningProfileDto buildDtoFromVersion(SigningProfile profile, SigningProfileVersion spv) {
        List<ResponseAttribute> customAttributes = attributeEngine
                .getObjectCustomAttributesContent(Resource.SIGNING_PROFILE, profile.getUuid());
        List<ResponseAttribute> signingOperationAttributes = attributeEngine
                .getObjectDataAttributesContent(ObjectAttributeContentInfo
                        .builder(Resource.SIGNING_PROFILE, profile.getUuid())
                        .connector(signingAttributeOwner(spv))
                        .operation(AttributeOperation.SIGN)
                        .version(spv.getVersion())
                        .build());
        List<ResponseAttribute> signatureFormattingConnectorAttributes = attributeEngine
                .getObjectDataAttributesContent(ObjectAttributeContentInfo
                        .builder(Resource.SIGNING_PROFILE, profile.getUuid())
                        .connector(spv.getSignatureFormattingConnectorUuid())
                        .operation(AttributeOperation.WORKFLOW_FORMATTING)
                        .version(spv.getVersion())
                        .build());
        return SigningProfileMapper
                .toDto(profile, spv, customAttributes, signingOperationAttributes,
                        signatureFormattingConnectorAttributes, timestampSourceProfileName(spv));
    }

    /** Returns the connector UUID for this signing profile version or {@code null} for v1 crypto provider. */
    private UUID signingAttributeOwner(SigningProfileVersion version) {
        Certificate certificate = version.getCertificate();
        if (certificate == null || certificate.getKeyUuid() == null) {
            return null;
        }
        return cryptographicKeyItemRepository
                .findPrivateOperationRowByKeyUuid(certificate.getKeyUuid())
                .map(row -> row.toModel().operationAttributeOwner())
                .orElse(null);
    }

    private String timestampSourceProfileName(SigningProfileVersion version) {
        if (version.getTimestampSourceProfileUuid() == null) {
            return null;
        }
        return signingProfileRepository
                .findById(version.getTimestampSourceProfileUuid())
                .map(SigningProfile::getName)
                .orElse(null);
    }

    private SigningProfileDto buildDtoFromProfile(SigningProfile profile) {
        SigningProfileVersion current = signingProfileVersionRepository
                .findBySigningProfileUuidAndVersion(profile.getUuid(), profile.getLatestVersion())
                .orElseThrow(() -> new IllegalStateException("No version row found for signing profile "
                        + profile.getUuid() + " version " + profile.getLatestVersion()));
        return buildDtoFromVersion(profile, current);
    }

    private AttributesWithOwner fetchValidatedSigningOperationSchema(SigningSchemeRequestDto signingScheme)
            throws NotFoundException, ConnectorException {
        Objects.requireNonNull(signingScheme, "signingScheme must not be null");
        if (!(signingScheme instanceof StaticKeyManagedSigningRequestDto staticKeyScheme)) {
            return new AttributesWithOwner(null, List.of());
        }
        UUID keyUuid = signingKeyUuid(SecuredUUID.fromUUID(staticKeyScheme.getCertificateUuid()));
        if (keyUuid == null) {
            // applyScheme rejects ineligible certificates before persistence writes any profile state.
            return new AttributesWithOwner(null, List.of());
        }
        List<RequestAttribute> submittedAttributes = staticKeyScheme.getSigningOperationAttributes();
        // The key's token determines which cryptography provider interface handles signing. With the legacy v1
        // interface, FALCON, MLDSA and SLHDSA keys determine their own signature algorithm and expose no signing
        // attributes, so a signing-profile request may omit this list (null). Validation requires a non-null list.
        // The v2 interface requires an explicit algorithm selection even when only one algorithm is available;
        // converting null to an empty list lets that validation reject the missing selection.
        List<RequestAttribute> signingAttributes = submittedAttributes == null ? List.of() : submittedAttributes;
        return cryptographicOperationService.validateAttributesAndGetSchema(keyUuid, signingAttributes);
    }

    private List<ResponseAttribute> persistSigningOperationAttributes(SigningProfile signingProfile,
            SigningProfileVersion version, SigningSchemeRequestDto signingScheme, AttributesWithOwner signingSchema)
            throws AttributeException, NotFoundException {
        Objects.requireNonNull(signingProfile, "signingProfile must not be null");
        Objects.requireNonNull(version, "version must not be null");
        Objects.requireNonNull(signingScheme, "signingScheme must not be null");
        Objects.requireNonNull(signingSchema, "signingSchema must not be null");

        if (signingScheme instanceof StaticKeyManagedSigningRequestDto staticKeyScheme) {
            ObjectAttributeContentInfo content = ObjectAttributeContentInfo
                    .builder(Resource.SIGNING_PROFILE, signingProfile.getUuid())
                    .connector(signingSchema.ownerConnectorUuid())
                    .operation(AttributeOperation.SIGN)
                    .version(version.getVersion())
                    .build();

            List<RequestAttribute> submittedAttributes = staticKeyScheme.getSigningOperationAttributes();
            List<RequestAttribute> signingOperationAttributes = submittedAttributes == null
                    ? List.of()
                    : submittedAttributes;
            attributeEngine
                    .validateUpdateDataAttributes(signingSchema.ownerConnectorUuid(), AttributeOperation.SIGN,
                            signingSchema.definitions(), signingOperationAttributes);
            return attributeEngine.replaceObjectDataAttributesContent(content, signingOperationAttributes);
        } else {
            // Clears what an earlier write left for this version, whichever connector owned it.
            ObjectAttributeContentInfo content = ObjectAttributeContentInfo
                    .builder(Resource.SIGNING_PROFILE, signingProfile.getUuid())
                    .connector(null)
                    .operation(AttributeOperation.SIGN)
                    .version(version.getVersion())
                    .build();

            attributeEngine.replaceObjectDataAttributesContent(content, List.of());
            return List.of();
        }

    }

    private List<ResponseAttribute> persistSignatureFormattingConnectorAttributes(SigningProfile p,
            SigningProfileVersion version, WorkflowRequestDto workflow, List<BaseAttribute> formattingDefinitions)
            throws AttributeException, NotFoundException {
        return switch (workflow) {
            case ContentSigningWorkflowRequestDto w -> {
                storeDefinitionsAndValidateValues(w.getSignatureFormattingConnectorUuid(), formattingDefinitions,
                        w.getSignatureFormattingConnectorAttributes());
                yield attributeEngine
                        .replaceObjectDataAttributesContent(ObjectAttributeContentInfo
                                .builder(Resource.SIGNING_PROFILE, p.getUuid())
                                .connector(w.getSignatureFormattingConnectorUuid())
                                .operation(AttributeOperation.WORKFLOW_FORMATTING)
                                .version(version.getVersion())
                                .build(), w.getSignatureFormattingConnectorAttributes());
            }
            case RawSigningWorkflowRequestDto ignored -> {
                // Raw signing has no formatting; clean up any formatting attributes that may remain for this version.
                attributeEngine
                        .deleteOperationObjectAttributesContent(AttributeType.DATA,
                                ObjectAttributeContentInfo
                                        .builder(Resource.SIGNING_PROFILE, p.getUuid())
                                        .operation(AttributeOperation.WORKFLOW_FORMATTING)
                                        .version(version.getVersion())
                                        .build());
                yield null;
            }
            case TimestampingWorkflowRequestDto w -> {
                storeDefinitionsAndValidateValues(w.getSignatureFormattingConnectorUuid(), formattingDefinitions,
                        w.getSignatureFormattingConnectorAttributes());
                yield attributeEngine
                        .replaceObjectDataAttributesContent(ObjectAttributeContentInfo
                                .builder(Resource.SIGNING_PROFILE, p.getUuid())
                                .connector(w.getSignatureFormattingConnectorUuid())
                                .operation(AttributeOperation.WORKFLOW_FORMATTING)
                                .version(version.getVersion())
                                .build(), w.getSignatureFormattingConnectorAttributes());
            }
            default -> throw new IllegalStateException("Unexpected type for Signing Workflow: " + workflow);
        };
    }

    /** Refuses attributes the formatter no longer publishes. */
    private static void requireDefinedFormattingAttributes(List<BaseAttribute> formattingDefinitions,
            List<RequestAttribute> attributes) {
        List<String> undefined = FormattingAttributesCheck
                .undefinedNames(formattingDefinitions, attributes == null ? List.of() : attributes);
        if (!undefined.isEmpty()) {
            throw new ValidationException(
                    undefined.stream().map(SigningProfileServiceImpl::undefinedFormattingAttribute).toList());
        }
    }

    private static ValidationError undefinedFormattingAttribute(String name) {
        return ValidationErrorWithProblemCause
                .naming(name, "The signature formatting connector does not define {}", name);
    }

    /** Returns the UUID of the certificate's key, or null when that key has no private item. */
    private UUID signingKeyUuid(SecuredUUID certificateUuid) throws NotFoundException {
        UUID keyUuid = certificateService.getCertificateEntity(certificateUuid).getKeyUuid();
        if (keyUuid == null || cryptographicKeyItemRepository.findPrivateOperationRowByKeyUuid(keyUuid).isEmpty()) {
            return null;
        }
        return keyUuid;
    }

    /**
     * Fetches formatting attribute definitions from the connector without persisting them. Definitions are persisted
     * later inside the transaction by {@link #persistSignatureFormattingConnectorAttributes} via
     * {@link AttributeEngine#validateUpdateDataAttributes}, which keeps the definition upsert and content write atomic.
     */
    private List<BaseAttribute> fetchFormattingAttributeDefinitions(WorkflowRequestDto workflow,
            SigningScheme signingScheme) throws ConnectorException, NotFoundException {
        return switch (workflow) {
            case ContentSigningWorkflowRequestDto w when signingScheme == SigningScheme.MANAGED ->
                fetchContentSigningDefinitionsCheckingAllowedNames(w);
            case ContentSigningWorkflowRequestDto ignored -> List.of();
            case TimestampingWorkflowRequestDto w ->
                fetchTimestampingFormattingDefinitions(w.getSignatureFormattingConnectorUuid());
            default -> List.of();
        };
    }

    /** The formatter's listing decides which names a profile may allow. */
    private List<BaseAttribute> fetchContentSigningDefinitionsCheckingAllowedNames(ContentSigningWorkflowRequestDto w)
            throws ConnectorException, NotFoundException {
        ContentSigningFormattingDefinitions definitions = fetchContentSigningDefinitions(
                w.getSignatureFormattingConnectorUuid(), w.getFamily(), w.getLevel());
        requireDeclaredAllowedNames(definitions, w.getAllowedSigningRequestAttributes());
        return definitions.all();
    }

    /**
     * Fetches the connector's attribute definitions for a family and level. When the connector has dropped the family
     * since Core last read its declaration, Core answers with a 422 that asks to reconnect it.
     */
    private ContentSigningFormattingDefinitions fetchContentSigningDefinitions(UUID connectorUuid, String family,
            SignatureLevel level) throws ConnectorException, NotFoundException {
        ApiClientConnectorInfo connector = connectorService.getConnectorForApiClient(connectorUuid);
        try {
            return contentSigningFormattingAttributes.aggregate(connector, family, level);
        } catch (ConnectorProblemException e) {
            if (e.getProblemDetail().getErrorCode() != ErrorCode.PARAMETER_UNSUPPORTED) {
                throw e;
            }
            throw new ValidationException(
                    "Signature Formatting Provider '%s' no longer serves the %s family; reconnect it to refresh its declaration"
                            .formatted(connector.getName(), family));
        }
    }

    private static void requireDeclaredAllowedNames(ContentSigningFormattingDefinitions definitions,
            Set<String> allowed) {
        List<String> undeclared = SigningRequestAttributesCheck
                .undeclaredAllowedNames(definitions, Objects.requireNonNullElse(allowed, Set.of()));
        if (!undeclared.isEmpty()) {
            throw new ValidationException(
                    undeclared.stream().map(SigningProfileServiceImpl::undeclaredAllowedEntry).toList());
        }
    }

    private static ValidationError undeclaredAllowedEntry(String entry) {
        return ValidationErrorWithProblemCause
                .naming(ALLOWED_SIGNING_REQUEST_ATTRIBUTES_FIELD,
                        "{} names neither a declared signing request attribute nor a group", entry);
    }

    /**
     * Returns the transfer modes a managed content-signing profile's formatting connector allows, and none for any
     * other profile. Core checks each value against its definition first, because the connector contract sends the
     * connector only values Core has checked.
     */
    private Set<DocumentTransferMode> validateWithFormattingConnector(SigningProfileRequestDto request,
            List<BaseAttribute> formattingDefinitions)
            throws AttributeException, ConnectorException, NotFoundException {
        if (!(request.getWorkflow() instanceof ContentSigningWorkflowRequestDto w)
                || request.getSigningScheme().getSigningScheme() != SigningScheme.MANAGED) {
            return Set.of();
        }
        self.validateContentSigningFormattingValues(w, formattingDefinitions);
        return connectorProfileValidation
                .validate(connectorService.getConnectorForApiClient(w.getSignatureFormattingConnectorUuid()), w);
    }

    /**
     * Checks the formatting attribute values in a transaction of its own, because the connector call that follows must
     * run outside any transaction.
     */
    @Transactional(propagation = Propagation.REQUIRES_NEW, rollbackFor = Exception.class)
    void validateContentSigningFormattingValues(ContentSigningWorkflowRequestDto w,
            List<BaseAttribute> formattingDefinitions) throws AttributeException {
        storeDefinitionsAndValidateValues(w.getSignatureFormattingConnectorUuid(),
                FormattingAttributeDefinitions.storableCopies(formattingDefinitions),
                w.getSignatureFormattingConnectorAttributes());
        discardDefinitionUpserts();
    }

    /** Checks formatting attribute values against the definitions, which the check stores as it reads them. */
    private void storeDefinitionsAndValidateValues(UUID connectorUuid, List<BaseAttribute> formattingDefinitions,
            List<RequestAttribute> values) throws AttributeException {
        requireDefinedFormattingAttributes(formattingDefinitions, values);
        attributeEngine
                .validateUpdateDataAttributes(connectorUuid, AttributeOperation.WORKFLOW_FORMATTING,
                        formattingDefinitions, values);
    }

    /** Rolls back the definitions a check stored, so a save the connector refuses leaves them as they were. */
    private static void discardDefinitionUpserts() {
        TransactionAspectSupport.currentTransactionStatus().setRollbackOnly();
    }

    private List<BaseAttribute> fetchTimestampingFormattingDefinitions(UUID connectorUuid)
            throws ConnectorException, NotFoundException {
        ApiClientConnectorInfo apiClientInfo = connectorService.getConnectorForApiClient(connectorUuid);
        return formattingAttributeDefinitions.liveForTimestamping(apiClientInfo);
    }

    // ──────────────────────────────────────────────────────────────────────────
    // ResourceExtensionService
    // ──────────────────────────────────────────────────────────────────────────

    @Override
    @Transactional(readOnly = true)
    public NameAndUuidDto getResourceObjectInternal(UUID objectUuid) throws NotFoundException {
        return signingProfileRepository.findResourceObject(objectUuid, SigningProfile_.name);
    }

    @Override
    @ExternalAuthorization(resource = Resource.SIGNING_PROFILE, action = ResourceAction.DETAIL)
    @Transactional(readOnly = true)
    public NameAndUuidDto getResourceObjectExternal(SecuredUUID objectUuid) throws NotFoundException {
        return signingProfileRepository.findResourceObject(objectUuid.getValue(), SigningProfile_.name);
    }

    @Override
    @ExternalAuthorization(resource = Resource.SIGNING_PROFILE, action = ResourceAction.LIST)
    @Transactional(readOnly = true)
    public List<NameAndUuidDto> listResourceObjects(SecurityFilter filter, List<SearchFilterRequestDto> filters,
            PaginationRequestDto pagination) {
        return signingProfileRepository.listResourceObjects(filter, SigningProfile_.name);
    }

    @Override
    @ExternalAuthorization(resource = Resource.SIGNING_PROFILE, action = ResourceAction.UPDATE)
    @Transactional(readOnly = true)
    public void evaluatePermissionChain(SecuredUUID uuid) throws NotFoundException {
        findByUuid(uuid);
    }

    // ──────────────────────────────────────────────────────────────────────────
    // Dependencies
    // ──────────────────────────────────────────────────────────────────────────

    private CommentInternalService commentService;

    @Autowired
    public void setCommentService(CommentInternalService commentService) {
        this.commentService = commentService;
    }

    @Autowired
    public void setAuthHelper(AuthHelper authHelper) {
        this.authHelper = authHelper;
    }

    @Lazy
    @Autowired
    public void setSelf(SigningProfileServiceImpl self) {
        this.self = self;
    }

    @Autowired
    public void setCacheEvictor(CacheEvictor cacheEvictor) {
        this.cacheEvictor = cacheEvictor;
    }

    @Autowired
    public void setAttributeEngine(AttributeEngine attributeEngine) {
        this.attributeEngine = attributeEngine;
    }

    @Autowired
    public void setCryptographicOperationService(CryptographicOperationInternalService cryptographicOperationService) {
        this.cryptographicOperationService = cryptographicOperationService;
    }

    @Autowired
    public void setManagedSchemeResolver(ManagedSchemeResolver managedSchemeResolver) {
        this.managedSchemeResolver = managedSchemeResolver;
    }

    @Autowired
    public void setSignerFactory(SignerFactory signerFactory) {
        this.signerFactory = signerFactory;
    }

    @Autowired
    public void setDataDigestSigningCapability(DataDigestSigningCapability dataDigestSigningCapability) {
        this.dataDigestSigningCapability = dataDigestSigningCapability;
    }

    @Autowired
    public void setRawSigningCertificateFilter(RawSigningCertificateFilter rawSigningCertificateFilter) {
        this.rawSigningCertificateFilter = rawSigningCertificateFilter;
    }

    @Autowired
    public void setCertificateService(CertificateInternalService certificateService) {
        this.certificateService = certificateService;
    }

    @Autowired
    public void setConnectorService(ConnectorInternalService connectorService) {
        this.connectorService = connectorService;
    }

    @Autowired
    public void setTokenProfileService(TokenProfileInternalService tokenProfileService) {
        this.tokenProfileService = tokenProfileService;
    }

    @Autowired
    public void setRaProfileService(RaProfileInternalService raProfileService) {
        this.raProfileService = raProfileService;
    }

    @Autowired
    public void setCryptographicKeyItemRepository(CryptographicKeyItemRepository cryptographicKeyItemRepository) {
        this.cryptographicKeyItemRepository = cryptographicKeyItemRepository;
    }

    @Autowired
    public void setSigningProfileRepository(SigningProfileRepository signingProfileRepository) {
        this.signingProfileRepository = signingProfileRepository;
    }

    @Autowired
    public void setSigningProfileVersionRepository(SigningProfileVersionRepository signingProfileVersionRepository) {
        this.signingProfileVersionRepository = signingProfileVersionRepository;
    }

    @Autowired
    public void setSigningProfileWriter(SigningProfileWriter signingProfileWriter) {
        this.signingProfileWriter = signingProfileWriter;
    }

    @Autowired
    public void setTimeQualityConfigurationRepository(
            TimeQualityConfigurationRepository timeQualityConfigurationRepository) {
        this.timeQualityConfigurationRepository = timeQualityConfigurationRepository;
    }

    @Autowired
    public void setSigningRecordService(SigningRecordExternalService signingRecordService) {
        this.signingRecordService = signingRecordService;
    }

    @Autowired
    public void setSigningRecordInternalService(SigningRecordInternalService signingRecordInternalService) {
        this.signingRecordInternalService = signingRecordInternalService;
    }

    @Autowired
    @Lazy
    public void setTspProfileService(TspProfileInternalService tspProfileService) {
        this.tspProfileService = tspProfileService;
    }

    @Autowired
    public void setFormattingAttributeDefinitions(FormattingAttributeDefinitions formattingAttributeDefinitions) {
        this.formattingAttributeDefinitions = formattingAttributeDefinitions;
    }

    @Autowired
    public void setClusterSynchronizer(ClusterOperationSynchronizer clusterSynchronizer) {
        this.clusterSynchronizer = clusterSynchronizer;
    }

    @Autowired
    public void setContentSigningWorkflowValidator(ContentSigningWorkflowValidator contentSigningWorkflowValidator) {
        this.contentSigningWorkflowValidator = contentSigningWorkflowValidator;
    }

    @Autowired
    public void setContentSigningFormattingAttributes(
            ContentSigningFormattingAttributes contentSigningFormattingAttributes) {
        this.contentSigningFormattingAttributes = contentSigningFormattingAttributes;
    }

    @Autowired
    public void setContentSigningDeclarations(ContentSigningDeclarations contentSigningDeclarations) {
        this.contentSigningDeclarations = contentSigningDeclarations;
    }

    @Autowired
    public void setConnectorProfileValidation(ConnectorProfileValidation connectorProfileValidation) {
        this.connectorProfileValidation = connectorProfileValidation;
    }
}
