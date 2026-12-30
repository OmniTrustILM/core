package com.otilm.core.service.v2.impl;

import com.otilm.api.clients.ApiClientConnectorInfo;
import com.otilm.api.clients.BaseApiClient;
import com.otilm.api.exception.AlreadyExistException;
import com.otilm.api.exception.AttributeException;
import com.otilm.api.exception.ConnectorCommunicationException;
import com.otilm.api.exception.ConnectorEntityNotFoundException;
import com.otilm.api.exception.ConnectorException;
import com.otilm.api.exception.ConnectorServerException;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.exception.ValidationError;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.client.certificate.SearchFilterRequestDto;
import com.otilm.api.model.client.certificate.SearchRequestDto;
import com.otilm.api.model.client.connector.ConnectRequestDto;
import com.otilm.api.model.client.connector.v2.ConnectorInfo;
import com.otilm.api.model.client.connector.v2.ConnectorVersion;
import com.otilm.api.model.client.connector.v2.HealthInfo;
import com.otilm.api.model.common.BulkActionMessageDto;
import com.otilm.api.model.common.NameAndUuidDto;
import com.otilm.api.model.common.PaginationResponseDto;
import com.otilm.api.model.common.attribute.common.BaseAttribute;
import com.otilm.api.model.connector.signatures.formatting.v2.declaration.SignatureFormattingDeclarationDto;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.connector.AuthType;
import com.otilm.api.model.core.connector.ConnectorApiClientDtoV1;
import com.otilm.api.model.core.connector.ConnectorStatus;
import com.otilm.api.model.core.connector.v2.ConnectInfo;
import com.otilm.api.model.core.connector.v2.ConnectInfoV2;
import com.otilm.api.model.core.connector.v2.ConnectorDetailDto;
import com.otilm.api.model.core.connector.v2.ConnectorDto;
import com.otilm.api.model.core.connector.v2.ConnectorRequestDto;
import com.otilm.api.model.core.connector.v2.ConnectorUpdateRequestDto;
import com.otilm.api.model.core.scheduler.PaginationRequestDto;
import com.otilm.api.model.core.search.FilterFieldSource;
import com.otilm.api.model.core.search.SearchFieldDataByGroupDto;
import com.otilm.api.model.core.search.SearchFieldDataDto;
import com.otilm.core.aop.OutsideTransaction;
import com.otilm.core.attribute.engine.AttributeColumnProjector;
import com.otilm.core.attribute.engine.AttributeEngine;
import com.otilm.core.attribute.engine.AttributeEngine.CustomAttributeContentFilter;
import com.otilm.core.attribute.engine.ListingSortResolver;
import com.otilm.core.comparator.SearchFieldDataComparator;
import com.otilm.core.config.cache.CacheConfig;
import com.otilm.core.config.cache.CacheEvictor;
import com.otilm.core.dao.entity.AuthorityInstanceReference;
import com.otilm.core.dao.entity.ComplianceProfile;
import com.otilm.core.dao.entity.Connector;
import com.otilm.core.dao.entity.Connector2FunctionGroup;
import com.otilm.core.dao.entity.ConnectorInterfaceEntity;
import com.otilm.core.dao.entity.Connector_;
import com.otilm.core.dao.entity.Credential;
import com.otilm.core.dao.entity.EntityInstanceReference;
import com.otilm.core.dao.entity.Proxy;
import com.otilm.core.dao.entity.TokenInstanceReference;
import com.otilm.core.dao.entity.VaultInstance;
import com.otilm.core.dao.entity.notifications.NotificationInstanceReference;
import com.otilm.core.dao.repository.AuthorityInstanceReferenceRepository;
import com.otilm.core.dao.repository.ComplianceProfileRepository;
import com.otilm.core.dao.repository.ComplianceProfileRuleRepository;
import com.otilm.core.dao.repository.Connector2FunctionGroupRepository;
import com.otilm.core.dao.repository.ConnectorRepository;
import com.otilm.core.dao.repository.CredentialRepository;
import com.otilm.core.dao.repository.DiscoveryRepository;
import com.otilm.core.dao.repository.EntityInstanceReferenceRepository;
import com.otilm.core.dao.repository.ProxyRepository;
import com.otilm.core.dao.repository.TokenInstanceReferenceRepository;
import com.otilm.core.dao.repository.VaultInstanceRepository;
import com.otilm.core.dao.repository.notifications.NotificationInstanceReferenceRepository;
import com.otilm.core.enums.FilterField;
import com.otilm.core.events.ConnectorChangedEvent;
import com.otilm.core.events.transaction.TransactionHandler;
import com.otilm.core.model.auth.ResourceAction;
import com.otilm.core.model.connector.ConnectorRoute;
import com.otilm.core.model.connector.ImmutableConnectorBasicModel;
import com.otilm.core.model.connector.ImmutableConnectorFullModel;
import com.otilm.core.model.connector.ImmutableConnectorInfo;
import com.otilm.core.model.discovery.DiscoveryRunLifecycle;
import com.otilm.core.security.authz.ExternalAuthorization;
import com.otilm.core.security.authz.SecuredUUID;
import com.otilm.core.security.authz.SecurityFilter;
import com.otilm.core.security.authz.SecurityResourceFilter;
import com.otilm.core.service.CommentInternalService;
import com.otilm.core.service.ConnectorAuthInternalService;
import com.otilm.core.service.handler.ConnectorAdapter;
import com.otilm.core.service.handler.discovery.DiscoveryRunTerminator;
import com.otilm.core.service.v2.ConnectorExternalService;
import com.otilm.core.service.v2.ConnectorInternalService;
import com.otilm.core.service.writer.ConnectorWriter;
import com.otilm.core.service.writer.DiscoveryWriter;
import com.otilm.core.signing.contentsigning.declaration.SignatureLevelNames;
import com.otilm.core.util.AttributeDefinitionUtils;
import com.otilm.core.util.FilterPredicatesBuilder;
import com.otilm.core.util.RequestValidatorHelper;
import com.otilm.core.util.SearchHelper;
import jakarta.persistence.criteria.CriteriaBuilder;
import jakarta.persistence.criteria.CriteriaQuery;
import jakarta.persistence.criteria.Predicate;
import jakarta.persistence.criteria.Root;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.function.Supplier;
import java.util.stream.Collectors;
import org.apache.commons.lang3.StringUtils;
import org.apache.commons.lang3.function.TriFunction;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.cache.annotation.Cacheable;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import reactor.core.Exceptions;

@Service(Resource.Codes.CONNECTOR)
public class ConnectorServiceImpl implements ConnectorExternalService, ConnectorInternalService {

    private static final Logger logger = LoggerFactory.getLogger(ConnectorServiceImpl.class);

    private Map<String, ConnectorAdapter> connectorAdapters;

    private ConnectorRepository connectorRepository;
    private ConnectorWriter connectorWriter;
    private Connector2FunctionGroupRepository connector2FunctionGroupRepository;
    private CredentialRepository credentialRepository;
    private AuthorityInstanceReferenceRepository authorityInstanceReferenceRepository;
    private EntityInstanceReferenceRepository entityInstanceReferenceRepository;
    private TokenInstanceReferenceRepository tokenInstanceReferenceRepository;
    private VaultInstanceRepository vaultInstanceRepository;
    private DiscoveryWriter discoveryWriter;
    private DiscoveryRepository discoveryRepository;
    private DiscoveryRunTerminator discoveryRunTerminator;
    private ComplianceProfileRepository complianceProfileRepository;
    private ComplianceProfileRuleRepository complianceProfileRuleRepository;
    private ProxyRepository proxyRepository;

    private ConnectorAuthInternalService connectorAuthService;

    private AttributeEngine attributeEngine;
    private TransactionHandler transactionHandler;

    private CacheEvictor cacheEvictor;
    private ApplicationEventPublisher applicationEventPublisher;
    private NotificationInstanceReferenceRepository notificationInstanceReferenceRepository;

    private CommentInternalService commentService;

    private AttributeColumnProjector attributeColumnProjector;

    private ListingSortResolver listingSortResolver;

    @Autowired
    public void setCommentService(CommentInternalService commentService) {
        this.commentService = commentService;
    }

    @Autowired
    public void setAttributeColumnProjector(AttributeColumnProjector attributeColumnProjector) {
        this.attributeColumnProjector = attributeColumnProjector;
    }

    @Autowired
    public void setListingSortResolver(ListingSortResolver listingSortResolver) {
        this.listingSortResolver = listingSortResolver;
    }

    @Autowired
    public void setNotificationInstanceReferenceRepository(
            NotificationInstanceReferenceRepository notificationInstanceReferenceRepository) {
        this.notificationInstanceReferenceRepository = notificationInstanceReferenceRepository;
    }

    @Autowired
    public void setCacheEvictor(CacheEvictor cacheEvictor) {
        this.cacheEvictor = cacheEvictor;
    }

    @Autowired
    public void setApplicationEventPublisher(ApplicationEventPublisher applicationEventPublisher) {
        this.applicationEventPublisher = applicationEventPublisher;
    }

    @Autowired
    public void setDiscoveryWriter(DiscoveryWriter discoveryWriter) {
        this.discoveryWriter = discoveryWriter;
    }

    @Autowired
    public void setDiscoveryRepository(DiscoveryRepository discoveryRepository) {
        this.discoveryRepository = discoveryRepository;
    }

    @Autowired
    public void setDiscoveryRunTerminator(DiscoveryRunTerminator discoveryRunTerminator) {
        this.discoveryRunTerminator = discoveryRunTerminator;
    }

    @Autowired
    public void setVaultInstanceRepository(VaultInstanceRepository vaultInstanceRepository) {
        this.vaultInstanceRepository = vaultInstanceRepository;
    }

    @Autowired
    public void setConnectorAdapters(Map<String, ConnectorAdapter> connectorAdapters) {
        this.connectorAdapters = connectorAdapters;
    }

    @Autowired
    public void setConnectorRepository(ConnectorRepository connectorRepository) {
        this.connectorRepository = connectorRepository;
    }

    @Autowired
    public void setConnectorWriter(ConnectorWriter connectorWriter) {
        this.connectorWriter = connectorWriter;
    }

    @Autowired
    public void setAttributeEngine(AttributeEngine attributeEngine) {
        this.attributeEngine = attributeEngine;
    }

    @Autowired
    public void setTransactionHandler(TransactionHandler transactionHandler) {
        this.transactionHandler = transactionHandler;
    }

    @Autowired
    public void setCredentialRepository(CredentialRepository credentialRepository) {
        this.credentialRepository = credentialRepository;
    }

    @Autowired
    public void setAuthorityInstanceReferenceRepository(
            AuthorityInstanceReferenceRepository authorityInstanceReferenceRepository) {
        this.authorityInstanceReferenceRepository = authorityInstanceReferenceRepository;
    }

    @Autowired
    public void setEntityInstanceReferenceRepository(
            EntityInstanceReferenceRepository entityInstanceReferenceRepository) {
        this.entityInstanceReferenceRepository = entityInstanceReferenceRepository;
    }

    @Autowired
    public void setTokenInstanceReferenceRepository(TokenInstanceReferenceRepository tokenInstanceReferenceRepository) {
        this.tokenInstanceReferenceRepository = tokenInstanceReferenceRepository;
    }

    @Autowired
    public void setComplianceProfileRepository(ComplianceProfileRepository complianceProfileRepository) {
        this.complianceProfileRepository = complianceProfileRepository;
    }

    @Autowired
    public void setComplianceProfileRuleRepository(ComplianceProfileRuleRepository complianceProfileRuleRepository) {
        this.complianceProfileRuleRepository = complianceProfileRuleRepository;
    }

    @Autowired
    public void setConnector2FunctionGroupRepository(
            Connector2FunctionGroupRepository connector2FunctionGroupRepository) {
        this.connector2FunctionGroupRepository = connector2FunctionGroupRepository;
    }

    @Autowired
    public void setProxyRepository(ProxyRepository proxyRepository) {
        this.proxyRepository = proxyRepository;
    }

    @Autowired
    public void setConnectorAuthService(ConnectorAuthInternalService connectorAuthService) {
        this.connectorAuthService = connectorAuthService;
    }

    @Override
    @ExternalAuthorization(resource = Resource.CONNECTOR, action = ResourceAction.LIST)
    @Transactional(readOnly = true)
    public PaginationResponseDto<ConnectorDto> listConnectors(SecurityFilter filter, SearchRequestDto request) {
        RequestValidatorHelper.revalidateSearchRequestDto(request);
        final Pageable p = PageRequest.of(request.getPageNumber() - 1, request.getItemsPerPage());

        final Supplier<CustomAttributeContentFilter> contentFilter = attributeEngine.customAttributeContentFilterOnce();
        final TriFunction<Root<Connector>, CriteriaBuilder, CriteriaQuery<?>, Predicate> additionalWhereClause = (root,
                cb,
                cr) -> FilterPredicatesBuilder.getFiltersPredicate(cb, cr, root, request.getFilters(), contentFilter);
        final List<ConnectorDto> connectorDtos = connectorRepository
                .findUsingSecurityFilter(filter, List.of(), additionalWhereClause, p,
                        (root, cb) -> cb.desc(root.get("created")),
                        listingSortResolver.resolve(Resource.CONNECTOR, request.getSort(), contentFilter))
                .stream()
                .map(Connector::mapToListDto)
                .toList();
        attributeColumnProjector
                .project(Resource.CONNECTOR, request.getColumns(), connectorDtos,
                        connector -> AttributeColumnProjector.parseUuid(connector.getUuid()), contentFilter);

        final Long maxItems = connectorRepository.countUsingSecurityFilter(filter, additionalWhereClause);

        PaginationResponseDto<ConnectorDto> response = new PaginationResponseDto<>();
        response.setItems(connectorDtos);
        response.setPageNumber(request.getPageNumber());
        response.setItemsPerPage(request.getItemsPerPage());
        response.setTotalItems(maxItems);
        response.setTotalPages((int) Math.ceil((double) maxItems / request.getItemsPerPage()));
        return response;
    }

    @Override
    @ExternalAuthorization(resource = Resource.CONNECTOR, action = ResourceAction.DETAIL)
    @Transactional(readOnly = true)
    public ConnectorDetailDto getConnector(SecuredUUID uuid) throws NotFoundException, ConnectorException {
        Connector connector = getConnectorEntity(uuid);

        ConnectorDetailDto dto = connector.mapToDetailDto();
        dto.setCustomAttributes(attributeEngine.getObjectCustomAttributesContent(Resource.CONNECTOR, uuid.getValue()));
        return dto;
    }

    @Override
    @ExternalAuthorization(resource = Resource.CONNECTOR, action = ResourceAction.ANY)
    @Transactional(readOnly = true)
    public ImmutableConnectorFullModel getConnectorFullModel(SecuredUUID uuid) throws NotFoundException {
        return loadConnectorFullModel(uuid.getValue());
    }

    @Override
    @ExternalAuthorization(resource = Resource.CONNECTOR, action = ResourceAction.ANY)
    @Transactional(readOnly = true)
    public ImmutableConnectorBasicModel getConnectorBasicModel(SecuredUUID uuid) throws NotFoundException {
        return loadConnectorBasicModel(uuid.getValue());
    }

    @Override
    @ExternalAuthorization(resource = Resource.CONNECTOR, action = ResourceAction.CREATE)
    @OutsideTransaction
    public ConnectorDetailDto createConnector(ConnectorRequestDto request)
            throws ConnectorException, NotFoundException, AlreadyExistException, AttributeException {
        return createNewConnector(request, ConnectorStatus.CONNECTED,
                attributeEngine::loadCustomAttributesSecurityResourceFilter);
    }

    // Internal and anonymous user only - Should not use as replacement for createConnector method, as it will create
    // connector in waiting for approval status without any authorization check
    @Override
    @OutsideTransaction
    public ConnectorDetailDto createNewWaitingConnector(ConnectorRequestDto request)
            throws ConnectorException, AlreadyExistException, AttributeException, NotFoundException {
        // The anonymous user has no attribute permissions, so the request may set exactly the attributes it names. A
        // required attribute it does not name is no reason to refuse it: a connector cannot know about it.
        SecurityResourceFilter customAttributesFilter = attributeEngine
                .createFilterOfSentCustomAttributes(Resource.CONNECTOR, request.getCustomAttributes());
        return createNewConnector(request, ConnectorStatus.WAITING_FOR_APPROVAL, () -> customAttributesFilter);
    }

    @Override
    @ExternalAuthorization(resource = Resource.CONNECTOR, action = ResourceAction.UPDATE)
    @OutsideTransaction
    public ConnectorDetailDto editConnector(SecuredUUID uuid, ConnectorUpdateRequestDto request)
            throws NotFoundException, ConnectorException, AttributeException {
        CallTarget target = loadCallTarget(uuid);

        Proxy proxy = resolveProxy(request.getProxyUuid(), null);
        attributeEngine.validateCustomAttributesContent(Resource.CONNECTOR, request.getCustomAttributes());
        List<BaseAttribute> authAttributes = connectorAuthService
                .mergeAndValidateAuthAttributes(request.getAuthType(),
                        AttributeEngine.getResponseAttributesFromRequestAttributes(request.getAuthAttributes()));

        CallTarget editedTarget = target
                .routedOver(request.getUrl(), request.getAuthType(), AttributeDefinitionUtils.serialize(authAttributes),
                        proxy);

        ConnectorAdapter connectorAdapter = getAdapter(target.version());
        ConnectInfo connectInfo = connectorAdapter.checkConnection(editedTarget.apiClientInfo());
        connectorAdapter.validateConnection(connectInfo);
        SecurityResourceFilter customAttributesFilter = attributeEngine.loadCustomAttributesSecurityResourceFilter();
        ConnectorDetailDto dto = connectorWriter
                .applyEdit(target.uuid(), editedTarget.route(), connectorAdapter, connectInfo,
                        request.getCustomAttributes(), customAttributesFilter);
        evictConnectorCache(target.uuid());
        return dto;
    }

    @Override
    @ExternalAuthorization(resource = Resource.CONNECTOR, action = ResourceAction.DELETE)
    @Transactional
    public void deleteConnector(SecuredUUID uuid) throws NotFoundException {
        Connector connector = getConnectorEntity(uuid);
        deleteConnector(connector);
    }

    @Override
    @ExternalAuthorization(resource = Resource.CONNECTOR, action = ResourceAction.DELETE)
    @Transactional
    public List<BulkActionMessageDto> bulkDeleteConnector(List<SecuredUUID> uuids) {
        List<BulkActionMessageDto> messages = new ArrayList<>();
        for (SecuredUUID uuid : uuids) {
            Connector connector = null;
            try {
                connector = getConnectorEntity(uuid);
                deleteConnector(connector);
            } catch (Exception e) {
                logger.error("Unable to delete Connector", e);
                messages
                        .add(BulkActionMessageDto
                                .failure(uuid.toString(), connector != null ? connector.getName() : "", e,
                                        "Delete failed"));
            }
        }
        return messages;
    }

    @Override
    @ExternalAuthorization(resource = Resource.CONNECTOR, action = ResourceAction.DELETE)
    @Transactional
    public List<BulkActionMessageDto> forceDeleteConnector(List<SecuredUUID> uuids) {
        List<BulkActionMessageDto> messages = new ArrayList<>();
        for (SecuredUUID uuid : uuids) {
            Connector connector = null;
            try {
                connector = getConnectorEntity(uuid);
                UUID connectorUuid = connector.getUuid();
                // Its own transaction, with the catch outside it: the bulk contract needs that catch, but inside
                // the caller's transaction a refused delete still commits the runs this ended and the associations it
                // stripped.
                transactionHandler.runInNewTransaction(() -> {
                    Connector deleting = connectorRepository.findByUuid(connectorUuid).orElseThrow();
                    endLiveDiscoveryRuns(deleting);
                    removeConnectorAssociations(deleting);
                    deleteConnector(deleting);
                });
            } catch (Exception e) {
                logger.error("Unable to force delete Connector", e);
                messages
                        .add(BulkActionMessageDto
                                .failure(uuid.toString(), connector != null ? connector.getName() : "", e,
                                        "Force delete failed"));
            }
        }
        return messages;
    }

    @Override
    @ExternalAuthorization(resource = Resource.CONNECTOR, action = ResourceAction.CONNECT)
    @OutsideTransaction
    public List<ConnectInfo> connect(ConnectRequestDto request) throws ConnectorException {
        List<ConnectInfo> connectInfos = new ArrayList<>();

        ConnectorApiClientDtoV1 apiClientDto = new ConnectorApiClientDtoV1();
        apiClientDto.setUuid(request.getUuid());
        apiClientDto.setUrl(request.getUrl());
        apiClientDto.setAuthType(request.getAuthType());
        apiClientDto
                .setAuthAttributes(
                        AttributeEngine.getResponseAttributesFromRequestAttributes(request.getAuthAttributes()));
        apiClientDto.setProxy(request.getProxy());
        for (ConnectorAdapter connectorAdapter : connectorAdapters.values()) {
            Optional<ConnectInfo> answer = connectInfoOf(connectorAdapter, apiClientDto);
            if (answer.isEmpty()) {
                continue;
            }
            ConnectInfo connectInfo = answer.get();

            Optional<UUID> knownConnectorUuid = transactionHandler
                    .runInTransaction(() -> connectorRepository
                            .findByUrlAndVersion(request.getUrl(), connectorAdapter.getVersion())
                            .map(Connector::getUuid));
            knownConnectorUuid.ifPresent(connectInfo::setConnectorUuid);
            connectInfos.add(withEveryLevelNamed(connectInfo));
        }

        if (connectInfos.isEmpty()) {
            throw new ConnectorCommunicationException(
                    "Unable to connect to any connector on the provided URL '%s' with the provided credentials."
                            .formatted(request.getUrl()),
                    null);
        }

        connectInfos.sort(Comparator.comparing(ConnectInfo::getVersion));
        return connectInfos;
    }

    @Override
    @ExternalAuthorization(resource = Resource.CONNECTOR, action = ResourceAction.CONNECT)
    @OutsideTransaction
    public ConnectInfo reconnect(SecuredUUID uuid) throws NotFoundException, ConnectorException {
        ConnectInfo reconnected = reconnect(loadCallTarget(uuid));
        return withEveryLevelNamed(reconnected);
    }

    @Override
    @ExternalAuthorization(resource = Resource.CONNECTOR, action = ResourceAction.CONNECT)
    @OutsideTransaction
    public List<BulkActionMessageDto> bulkReconnect(List<SecuredUUID> uuids) {
        List<BulkActionMessageDto> messages = new ArrayList<>();
        for (SecuredUUID uuid : uuids) {
            CallTarget target = null;
            try {
                target = loadCallTarget(uuid);
                reconnect(target);
            } catch (Exception e) {
                logger.error("Unable to reconnect connector", e);
                messages
                        .add(BulkActionMessageDto
                                .failure(uuid.toString(), target != null ? target.apiClientInfo().getName() : "", e,
                                        "Reconnect failed"));
            }
        }
        return messages;
    }

    @Override
    @ExternalAuthorization(resource = Resource.CONNECTOR, action = ResourceAction.APPROVE)
    @Transactional
    public void approve(SecuredUUID uuid) throws NotFoundException {
        Connector connector = getConnectorEntity(uuid);
        approve(connector);
    }

    @Override
    @ExternalAuthorization(resource = Resource.CONNECTOR, action = ResourceAction.APPROVE)
    @Transactional
    public List<BulkActionMessageDto> bulkApprove(List<SecuredUUID> uuids) {
        List<BulkActionMessageDto> messages = new ArrayList<>();
        for (SecuredUUID uuid : uuids) {
            Connector connector = null;
            try {
                connector = getConnectorEntity(uuid);
                approve(connector);
            } catch (Exception e) {
                logger.error("Unable to approve connector", e);
                messages
                        .add(BulkActionMessageDto
                                .failure(uuid.toString(), connector != null ? connector.getName() : "", e,
                                        "Approve failed"));
            }
        }
        return messages;
    }

    @Override
    @ExternalAuthorization(resource = Resource.CONNECTOR, action = ResourceAction.DETAIL)
    @OutsideTransaction
    public HealthInfo checkHealth(SecuredUUID uuid) throws NotFoundException, ConnectorException {
        CallTarget target = loadCallTarget(uuid);
        return getAdapter(target.version()).checkHealth(target.apiClientInfo());
    }

    @Override
    @ExternalAuthorization(resource = Resource.CONNECTOR, action = ResourceAction.DETAIL)
    @OutsideTransaction
    public ConnectorInfo getInfo(SecuredUUID uuid) throws NotFoundException, ConnectorException {
        CallTarget target = loadCallTarget(uuid);
        return getAdapter(target.version()).getInfo(target.apiClientInfo());
    }

    @Override
    @ExternalAuthorization(resource = Resource.CONNECTOR, action = ResourceAction.LIST)
    @Transactional(readOnly = true)
    public List<SearchFieldDataByGroupDto> getSearchableFieldInformationByGroup() {
        final List<SearchFieldDataByGroupDto> searchFieldDataByGroupDtos = attributeEngine
                .getResourceSearchableFields(Resource.CONNECTOR, false);

        List<SearchFieldDataDto> fields = List
                .of(SearchHelper.prepareSearch(FilterField.CONNECTOR_NAME),
                        SearchHelper.prepareSearch(FilterField.CONNECTOR_URL),
                        SearchHelper.prepareSearch(FilterField.CONNECTOR_VERSION),
                        SearchHelper.prepareSearch(FilterField.CONNECTOR_STATUS),
                        SearchHelper.prepareSearch(FilterField.CONNECTOR_AUTH_TYPE),
                        SearchHelper.prepareSearch(FilterField.CONNECTOR_INTERFACE),
                        SearchHelper.prepareSearch(FilterField.CONNECTOR_FUNCTION_GROUP),
                        SearchHelper.prepareSearch(FilterField.CONNECTOR_FEATURES));

        fields = new ArrayList<>(fields);
        fields.sort(new SearchFieldDataComparator());

        searchFieldDataByGroupDtos.add(new SearchFieldDataByGroupDto(fields, FilterFieldSource.PROPERTY));

        return searchFieldDataByGroupDtos;
    }

    /**
     * Cached lookup of the connector routing info used by API client calls.
     *
     * @implNote Do not invoke this from inside {@code ConnectorServiceImpl} via {@code this.} — Spring self-invocation
     * bypasses the proxy and skips {@code @Cacheable}, including any cache eviction registered for the current
     * transaction.
     */
    @Override
    @Cacheable(value = CacheConfig.CONNECTOR_API_CLIENT_CACHE, key = "#connectorUuid", sync = true)
    @Transactional(readOnly = true)
    public ApiClientConnectorInfo getConnectorForApiClient(UUID connectorUuid) throws NotFoundException {
        Connector connector = connectorRepository
                .findByUuid(connectorUuid)
                .orElseThrow(() -> new NotFoundException(Connector.class, connectorUuid));
        return ImmutableConnectorInfo.of(connector);
    }

    @Override
    @Transactional(readOnly = true)
    public ImmutableConnectorFullModel getConnectorFullModelForApiClient(UUID connectorUuid) throws NotFoundException {
        return loadConnectorFullModel(connectorUuid);
    }

    private ImmutableConnectorFullModel loadConnectorFullModel(UUID connectorUuid) throws NotFoundException {
        Connector connector = connectorRepository
                .findWithInterfacesAndFunctionGroupsByUuid(connectorUuid)
                .orElseThrow(() -> new NotFoundException(Connector.class, connectorUuid));
        return ImmutableConnectorFullModel.from(connector);
    }

    private ImmutableConnectorBasicModel loadConnectorBasicModel(UUID connectorUuid) throws NotFoundException {
        Connector connector = connectorRepository
                .findByUuid(connectorUuid)
                .orElseThrow(() -> new NotFoundException(Connector.class, connectorUuid));
        return ImmutableConnectorBasicModel.from(connector);
    }

    @Override
    @Transactional(readOnly = true)
    public NameAndUuidDto getResourceObjectInternal(UUID objectUuid) throws NotFoundException {
        return connectorRepository.findResourceObject(objectUuid, Connector_.name);
    }

    @Override
    @ExternalAuthorization(resource = Resource.CONNECTOR, action = ResourceAction.DETAIL)
    @Transactional(readOnly = true)
    public NameAndUuidDto getResourceObjectExternal(SecuredUUID objectUuid) throws NotFoundException {
        return connectorRepository.findResourceObject(objectUuid.getValue(), Connector_.name);
    }

    @Override
    @ExternalAuthorization(resource = Resource.CONNECTOR, action = ResourceAction.LIST)
    @Transactional(readOnly = true)
    public List<NameAndUuidDto> listResourceObjects(SecurityFilter filter, List<SearchFilterRequestDto> filters,
            PaginationRequestDto pagination) {
        return connectorRepository.listResourceObjects(filter, Connector_.name, null, pagination);
    }

    @Override
    @ExternalAuthorization(resource = Resource.CONNECTOR, action = ResourceAction.UPDATE)
    @Transactional(readOnly = true)
    public void evaluatePermissionChain(SecuredUUID uuid) throws NotFoundException {
        getConnectorEntity(uuid);
    }

    private Connector getConnectorEntity(SecuredUUID uuid) throws NotFoundException {
        return connectorRepository.findByUuid(uuid).orElseThrow(() -> new NotFoundException(Connector.class, uuid));
    }

    /** Reads what a call to the connector needs in a transaction that commits before the call. */
    private CallTarget loadCallTarget(SecuredUUID uuid) throws NotFoundException {
        return transactionHandler
                .runInTransaction(() -> connectorRepository.findByUuid(uuid).map(CallTarget::of))
                .orElseThrow(() -> new NotFoundException(Connector.class, uuid));
    }

    /** The connector data a call needs, with the route the call goes over. */
    private record CallTarget(UUID uuid, ConnectorVersion version, ImmutableConnectorInfo apiClientInfo,
            ConnectorRoute route) {

        static CallTarget of(Connector connector) {
            return new CallTarget(connector.getUuid(), connector.getVersion(), ImmutableConnectorInfo.of(connector),
                    ConnectorRoute.of(connector));
        }

        /** The same connector reached over the route an edit proposes. */
        CallTarget routedOver(String url, AuthType authType, String serializedAuthAttributes, @Nullable Proxy proxy) {
            ConnectorRoute editedRoute = ConnectorRoute.of(url, authType, serializedAuthAttributes, proxy);
            ImmutableConnectorInfo editedInfo = apiClientInfo
                    .routedOver(url, authType, serializedAuthAttributes, proxy);
            return new CallTarget(uuid, version, editedInfo, editedRoute);
        }
    }

    private ConnectorDetailDto createNewConnector(ConnectorRequestDto request, ConnectorStatus connectorStatus,
            Supplier<SecurityResourceFilter> customAttributesFilter)
            throws ConnectorException, AlreadyExistException, AttributeException, NotFoundException {
        if (StringUtils.isBlank(request.getName())) {
            throw new ValidationException(ValidationError.create("Connector name must not be empty"));
        }
        boolean nameTaken = transactionHandler
                .runInTransaction(() -> connectorRepository.findByName(request.getName()).isPresent());
        if (nameTaken) {
            throw new AlreadyExistException(Connector.class, request.getName());
        }
        boolean routeTaken = transactionHandler
                .runInTransaction(() -> connectorRepository
                        .findByUrlAndVersion(request.getUrl(), request.getVersion())
                        .isPresent());
        if (routeTaken) {
            throw new AlreadyExistException(Connector.class,
                    "URL %s with version %s".formatted(request.getUrl(), request.getVersion().getLabel()));
        }

        Proxy proxy = resolveProxy(request.getProxyUuid(), request.getProxyCode());
        List<BaseAttribute> authAttributes = connectorAuthService
                .mergeAndValidateAuthAttributes(request.getAuthType(),
                        AttributeEngine.getResponseAttributesFromRequestAttributes(request.getAuthAttributes()));
        attributeEngine
                .validateCustomAttributesContent(Resource.CONNECTOR, request.getCustomAttributes(),
                        customAttributesFilter.get());

        Connector connector = new Connector();
        connector.setName(request.getName());
        connector.setVersion(request.getVersion());
        connector.setUrl(request.getUrl());
        connector.setAuthType(request.getAuthType());
        connector.setAuthAttributes(AttributeDefinitionUtils.serialize(authAttributes));
        connector.setProxy(proxy);

        ConnectorAdapter connectorAdapter = getAdapter(request.getVersion());
        ConnectInfo connectInfo;
        if (proxy != null) {
            // A proxied connector starts connected. It registered itself through its proxy.
            // Its API-client view needs a UUID before the insert.
            connector.setUuid(UUID.randomUUID());
            connector.setStatus(ConnectorStatus.CONNECTED);
            connectInfo = connectorAdapter.checkConnection(connector.mapToApiClientDtoV2());
        } else {
            ConnectorApiClientDtoV1 connectorApiDto = new ConnectorApiClientDtoV1();
            connectorApiDto.setName(request.getName());
            connectorApiDto.setUrl(request.getUrl());
            connectorApiDto.setAuthType(request.getAuthType());
            connectorApiDto.setAuthAttributes(AttributeEngine.getResponseAttributesFromBaseAttributes(authAttributes));

            connectInfo = connectorAdapter.checkConnection(connectorApiDto);
            connector.setStatus(connectorStatus);
        }
        connectorAdapter.validateConnection(connectInfo);

        ConnectorDetailDto dto = connectorWriter
                .create(connector, connectorAdapter, connectInfo, request.getCustomAttributes(),
                        customAttributesFilter.get());
        evictConnectorCache(connector.getUuid());
        return dto;
    }

    private void removeConnectorAssociations(Connector connector) {
        if (!connector.getCredentials().isEmpty()) {
            for (Credential credential : connector.getCredentials()) {
                credential.setConnectorUuid(null);
                credentialRepository.save(credential);
            }
            connector.getCredentials().removeAll(connector.getCredentials());
            connectorRepository.save(connector);
        }

        if (!connector.getAuthorityInstanceReferences().isEmpty()) {
            for (AuthorityInstanceReference ref : connector.getAuthorityInstanceReferences()) {
                ref.setConnector(null);
                ref.setConnectorUuid(null);
                authorityInstanceReferenceRepository.save(ref);
            }
            connector.getAuthorityInstanceReferences().removeAll(connector.getAuthorityInstanceReferences());
            connectorRepository.save(connector);
        }

        if (!connector.getEntityInstanceReferences().isEmpty()) {
            for (EntityInstanceReference ref : connector.getEntityInstanceReferences()) {
                ref.setConnector(null);
                ref.setConnectorUuid(null);
                entityInstanceReferenceRepository.save(ref);
            }
            connector.getEntityInstanceReferences().removeAll(connector.getEntityInstanceReferences());
            connectorRepository.save(connector);
        }

        if (!connector.getTokenInstanceReferences().isEmpty()) {
            for (TokenInstanceReference ref : connector.getTokenInstanceReferences()) {
                ref.setConnector(null);
                ref.setConnectorUuid(null);
                ref.setConnectorInterface(null);
                tokenInstanceReferenceRepository.save(ref);
            }
            connector.getTokenInstanceReferences().removeAll(connector.getTokenInstanceReferences());
            connectorRepository.save(connector);
        }

        if (!connector.getVaultInstances().isEmpty()) {
            for (VaultInstance vaultInstance : connector.getVaultInstances()) {
                vaultInstance.setConnector(null);
                vaultInstance.setConnectorInterface(null);
                vaultInstanceRepository.save(vaultInstance);
            }
            connector.getVaultInstances().clear();
            connectorRepository.save(connector);
        }

        if (!connector.getNotificationInstanceReferences().isEmpty()) {
            for (NotificationInstanceReference ref : connector.getNotificationInstanceReferences()) {
                ref.setConnector(null);
                ref.setConnectorUuid(null);
                notificationInstanceReferenceRepository.save(ref);
            }
            connector.getNotificationInstanceReferences().removeAll(connector.getNotificationInstanceReferences());
            connectorRepository.save(connector);
        }

        // delete connector associations to compliance profiles rules
        complianceProfileRuleRepository.deleteByConnectorUuid(connector.getUuid());
    }

    private ConnectInfo reconnect(CallTarget target) throws ConnectorException, NotFoundException {
        ConnectorAdapter connectorAdapter = getAdapter(target.version());
        ConnectInfo connectInfo = checkConnectionOrMarkOffline(target, connectorAdapter);
        connectorAdapter.validateConnection(connectInfo);
        connectorWriter.applyReconnect(target.uuid(), target.route(), connectorAdapter, connectInfo);
        evictConnectorCache(target.uuid());
        return connectInfo;
    }

    /** Names a declaration's levels on a copy for clients, so the stored declaration stays as the connector sent it. */
    private static ConnectInfo withEveryLevelNamed(ConnectInfo connectInfo) {
        if (connectInfo instanceof ConnectInfoV2 connectInfoV2
                && connectInfoV2.getSignatureFormattingDeclaration() != null) {
            SignatureFormattingDeclarationDto declared = connectInfoV2.getSignatureFormattingDeclaration();
            connectInfoV2.setSignatureFormattingDeclaration(SignatureLevelNames.withEveryLevelNamed(declared));
        }
        return connectInfo;
    }

    private ConnectInfo checkConnectionOrMarkOffline(CallTarget target, ConnectorAdapter connectorAdapter)
            throws ConnectorException {
        try {
            return connectorAdapter.checkConnection(target.apiClientInfo());
        } catch (ConnectorCommunicationException e) {
            String message = String
                    .format("Unable to reconnect to connector %s. Error in communication or no connector of version %s is running on the provided URL '%s'.",
                            target.apiClientInfo().getName(), connectorAdapter.getVersion().getLabel(),
                            target.apiClientInfo().getUrl());
            logger.error(message, Exceptions.unwrap(e));
            connectorWriter.markOffline(target.uuid(), target.route());
            evictConnectorCache(target.uuid());
            throw new ConnectorException(message);
        }
    }

    /**
     * Returns the answer of the adapter's version at the connector's URL, carrying the reason it was refused, or empty
     * when no connector of that version runs there.
     */
    private Optional<ConnectInfo> connectInfoOf(ConnectorAdapter connectorAdapter,
            ApiClientConnectorInfo connectorInfo) {
        ConnectInfo connectInfo;
        try {
            connectInfo = connectorAdapter.checkConnection(connectorInfo);
        } catch (ConnectorCommunicationException | ConnectorEntityNotFoundException | ConnectorServerException e) {
            logger
                    .debug("No connector of version {} is running on the provided URL '{}'.",
                            connectorAdapter.getVersion().getLabel(), connectorInfo.getUrl());
            return Optional.empty();
        } catch (ConnectorException | ValidationException e) {
            logConnectFailure(connectorAdapter, connectorInfo, e);
            return Optional.of(ConnectInfo.fromError(connectorAdapter.getVersion(), e.getMessage()));
        }

        try {
            connectorAdapter.validateConnection(connectInfo);
        } catch (ValidationException e) {
            logConnectFailure(connectorAdapter, connectorInfo, e);
            connectInfo.setErrorMessage(e.getMessage());
        }
        return Optional.of(connectInfo);
    }

    private static void logConnectFailure(ConnectorAdapter connectorAdapter, ApiClientConnectorInfo connectorInfo,
            Exception e) {
        if (e instanceof ValidationException) {
            logger
                    .error("Validation error when connecting to connector of version {} with the provided URL '{}': {}",
                            connectorAdapter.getVersion().getLabel(), connectorInfo.getUrl(), e.getMessage());
        } else {
            logger
                    .error("Unable to connect to connector of version {} running on the provided URL '{}': {}",
                            connectorAdapter.getVersion().getLabel(), connectorInfo.getUrl(), e.getMessage(), e);
        }
    }

    private void approve(Connector connector) {
        if (connector.getStatus() == ConnectorStatus.WAITING_FOR_APPROVAL) {
            connector.setStatus(ConnectorStatus.CONNECTED);
            connectorRepository.save(connector);
            evictConnectorCache(connector.getUuid());
        } else {
            throw new ValidationException(ValidationError
                    .create("Connector '{}' has unexpected status {}", connector.getName(),
                            connector.getStatus().getLabel()));
        }
    }

    /** How many live runs a refusal names before it counts the rest. */
    private static final int DEPENDENT_RUNS_NAMED = 10;

    private List<UUID> interfaceUuidsOf(Connector connector) {
        return connector.getInterfaces().stream().map(ConnectorInterfaceEntity::getUuid).toList();
    }

    /**
     * A live run is driven through its interface association: released, it would route to the v1 adapter, drop out of
     * the reaper's view and leave its agenda and the connector-side scan orphaned. A plain delete refuses over these.
     *
     * @return the refusal's account of the live runs, or empty when there are none
     */
    private Optional<String> liveDiscoveryRunsBoundTo(Connector connector) {
        if (connector.getInterfaces().isEmpty()) {
            return Optional.empty();
        }
        List<UUID> interfaceUuids = interfaceUuidsOf(connector);
        List<String> named = discoveryRepository
                .findLiveRunNamesBoundTo(interfaceUuids, DiscoveryRunLifecycle.terminalStatuses(),
                        PageRequest.of(0, DEPENDENT_RUNS_NAMED));
        if (named.isEmpty()) {
            return Optional.empty();
        }
        long unnamed = discoveryRepository
                .countByConnectorInterfaceUuidInAndStatusNotIn(interfaceUuids, DiscoveryRunLifecycle.terminalStatuses())
                - named.size();
        return Optional.of(String.join(", ", named) + (unnamed > 0 ? " and " + unnamed + " more" : ""));
    }

    /** A force delete ends the runs a plain delete would refuse over; they stay as cancelled history. */
    private void endLiveDiscoveryRuns(Connector connector) {
        if (connector.getInterfaces().isEmpty()) {
            return;
        }
        int ended = discoveryRunTerminator
                .endRunsBoundTo(interfaceUuidsOf(connector),
                        "Connector " + connector.getName() + " was deleted while this run was live");
        if (ended > 0) {
            logger
                    .info("Ended {} live discovery run(s) of connector {} before deleting it", ended,
                            connector.getUuid());
        }
    }

    private void deleteConnector(Connector connector) {
        List<String> errors = new ArrayList<>();
        if (!connector.getCredentials().isEmpty()) {
            errors
                    .add("Dependent credentials: " + String
                            .join(", ",
                                    connector
                                            .getCredentials()
                                            .stream()
                                            .map(Credential::getName)
                                            .collect(Collectors.toSet())));
        }

        if (!connector.getAuthorityInstanceReferences().isEmpty()) {
            errors
                    .add("Dependent Authority Instances: " + String
                            .join(", ",
                                    connector
                                            .getAuthorityInstanceReferences()
                                            .stream()
                                            .map(AuthorityInstanceReference::getName)
                                            .collect(Collectors.toSet())));
        }

        if (!connector.getEntityInstanceReferences().isEmpty()) {
            errors
                    .add("Dependent Entity Instances: " + String
                            .join(", ",
                                    connector
                                            .getEntityInstanceReferences()
                                            .stream()
                                            .map(EntityInstanceReference::getName)
                                            .collect(Collectors.toSet())));
        }

        if (!connector.getTokenInstanceReferences().isEmpty()) {
            errors
                    .add("Dependent Token Instances: " + String
                            .join(", ",
                                    connector
                                            .getTokenInstanceReferences()
                                            .stream()
                                            .map(TokenInstanceReference::getName)
                                            .collect(Collectors.toSet())));
        }

        if (!connector.getVaultInstances().isEmpty()) {
            errors
                    .add("Dependent Vault Instances: " + String
                            .join(", ",
                                    connector
                                            .getVaultInstances()
                                            .stream()
                                            .map(VaultInstance::getName)
                                            .collect(Collectors.toSet())));
        }

        if (!connector.getNotificationInstanceReferences().isEmpty()) {
            errors
                    .add("Dependent Notification Instances: " + String
                            .join(", ",
                                    connector
                                            .getNotificationInstanceReferences()
                                            .stream()
                                            .map(NotificationInstanceReference::getName)
                                            .collect(Collectors.toSet())));
        }

        Set<String> complianceProfileNames = complianceProfileRepository
                .findDistinctByComplianceRulesConnectorUuid(connector.getUuid())
                .stream()
                .map(ComplianceProfile::getName)
                .collect(Collectors.toSet());
        if (!complianceProfileNames.isEmpty()) {
            errors.add("Dependent Compliance Profiles: " + String.join(", ", complianceProfileNames));
        }

        liveDiscoveryRunsBoundTo(connector)
                .ifPresent(liveRuns -> errors.add("Dependent discovery runs still running: " + liveRuns));

        if (!errors.isEmpty()) {
            throw new ValidationException(ValidationError.create(String.join("\n", errors)));
        }

        // Runs stay as history; only their hold on the interfaces goes, see DiscoveryWriter#releaseConnectorInterfaces.
        if (!connector.getInterfaces().isEmpty()) {
            int released = discoveryWriter
                    .releaseConnectorInterfaces(
                            connector.getInterfaces().stream().map(ConnectorInterfaceEntity::getUuid).toList());
            if (released > 0) {
                logger
                        .debug("Released {} discovery run(s) from the interfaces of connector {}", released,
                                connector.getUuid());
            }
        }

        // remove connector attribute definitions and content if they are only dependent resources
        attributeEngine.deleteConnectorAttributeDefinitionsContent(connector.getUuid());

        List<Connector2FunctionGroup> connector2FunctionGroups = connector2FunctionGroupRepository
                .findAllByConnector(connector);
        connector2FunctionGroupRepository.deleteAll(connector2FunctionGroups);

        UUID deletedUuid = connector.getUuid();
        attributeEngine.deleteObjectAttributeContent(Resource.CONNECTOR, deletedUuid);
        commentService.removeObjectComments(Resource.CONNECTOR, connector.getUuid());
        connectorRepository.delete(connector);
        evictConnectorCache(deletedUuid);
    }

    private Proxy resolveProxy(String proxyUuid, String proxyCode) throws NotFoundException {
        if (proxyUuid != null && !proxyUuid.isBlank()) {
            return transactionHandler
                    .runInTransaction(() -> proxyRepository.findByUuid(SecuredUUID.fromString(proxyUuid)))
                    .orElseThrow(() -> new NotFoundException(Proxy.class, proxyUuid));
        }
        if (proxyCode != null && !proxyCode.isBlank()) {
            return transactionHandler
                    .runInTransaction(() -> proxyRepository.findByCode(proxyCode))
                    .orElseThrow(() -> new NotFoundException(Proxy.class, proxyCode));
        }
        return null;
    }

    private ConnectorAdapter getAdapter(ConnectorVersion version) {
        ConnectorAdapter adapter = connectorAdapters.get(version.getCode());
        if (adapter == null) {
            throw new IllegalStateException("No adapter registered for connector version: " + version);
        }
        return adapter;
    }

    void evictConnectorCache(UUID uuid) {
        cacheEvictor.evict(CacheConfig.CONNECTOR_API_CLIENT_CACHE, uuid);
        applicationEventPublisher.publishEvent(new ConnectorChangedEvent(uuid));
        // Drop any cached CERTIFICATE WebClient built for this connector so a deleted or reconfigured
        // connector does not retain its client (and parsed key material). Keyed by the UUID string,
        // matching mapToApiClientDtoV2().
        BaseApiClient.evictCertificateClient(uuid.toString());
    }

}
