package com.otilm.core.service.impl;

import com.otilm.api.clients.ApiClientConnectorInfo;
import com.otilm.api.exception.AlreadyExistException;
import com.otilm.api.exception.AttributeException;
import com.otilm.api.exception.ConnectorException;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.exception.ValidationError;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.client.attribute.RequestAttribute;
import com.otilm.api.model.client.attribute.ResponseAttribute;
import com.otilm.api.model.client.certificate.EntityInstanceResponseDto;
import com.otilm.api.model.client.certificate.SearchFilterRequestDto;
import com.otilm.api.model.client.certificate.SearchRequestDto;
import com.otilm.api.model.client.entity.EntityInstanceUpdateRequestDto;
import com.otilm.api.model.common.NameAndUuidDto;
import com.otilm.api.model.common.attribute.common.BaseAttribute;
import com.otilm.api.model.common.attribute.v3.content.data.ResourceObjectContentData;
import com.otilm.api.model.common.attribute.v3.content.data.ResourceSimpleContentData;
import com.otilm.api.model.connector.entity.EntityInstanceRequestDto;
import com.otilm.api.model.core.auth.AttributeResource;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.connector.ConnectorDto;
import com.otilm.api.model.core.connector.FunctionGroupCode;
import com.otilm.api.model.core.entity.EntityInstanceDto;
import com.otilm.api.model.core.scheduler.PaginationRequestDto;
import com.otilm.api.model.core.search.FilterFieldSource;
import com.otilm.api.model.core.search.SearchFieldDataByGroupDto;
import com.otilm.api.model.core.search.SearchFieldDataDto;
import com.otilm.core.attribute.engine.AttributeEngine;
import com.otilm.core.attribute.engine.AttributeEngine.CustomAttributeContentFilter;
import com.otilm.core.attribute.engine.records.ObjectAttributeContentInfo;
import com.otilm.core.client.ConnectorApiFactory;
import com.otilm.core.comparator.SearchFieldDataComparator;
import com.otilm.core.dao.entity.Connector;
import com.otilm.core.dao.entity.EntityInstanceReference;
import com.otilm.core.dao.entity.EntityInstanceReference_;
import com.otilm.core.dao.repository.EntityInstanceReferenceRepository;
import com.otilm.core.enums.FilterField;
import com.otilm.core.model.auth.ResourceAction;
import com.otilm.core.security.authz.ExternalAuthorization;
import com.otilm.core.security.authz.SecuredUUID;
import com.otilm.core.security.authz.SecurityFilter;
import com.otilm.core.security.authz.SecurityResourceFilter;
import com.otilm.core.service.CommentInternalService;
import com.otilm.core.service.ConnectorExternalService;
import com.otilm.core.service.ConnectorInternalService;
import com.otilm.core.service.CredentialInternalService;
import com.otilm.core.service.EntityInstanceExternalService;
import com.otilm.core.service.EntityInstanceInternalService;
import com.otilm.core.service.ResourceInternalService;
import com.otilm.core.util.AttributeDefinitionUtils;
import com.otilm.core.util.FilterPredicatesBuilder;
import com.otilm.core.util.RequestValidatorHelper;
import com.otilm.core.util.SearchHelper;
import jakarta.persistence.criteria.CriteriaBuilder;
import jakarta.persistence.criteria.CriteriaQuery;
import jakarta.persistence.criteria.Predicate;
import jakarta.persistence.criteria.Root;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.function.Supplier;
import org.apache.commons.lang3.function.TriFunction;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service(Resource.Codes.ENTITY)
@Transactional
public class EntityInstanceServiceImpl implements EntityInstanceExternalService, EntityInstanceInternalService {

    private static final Logger logger = LoggerFactory.getLogger(EntityInstanceServiceImpl.class);
    private EntityInstanceReferenceRepository entityInstanceReferenceRepository;
    private ConnectorExternalService connectorService;
    private ConnectorInternalService connectorInternalService;
    private CredentialInternalService credentialService;
    private ConnectorApiFactory connectorApiFactory;
    private AttributeEngine attributeEngine;
    private ResourceInternalService resourceService;

    private CommentInternalService commentService;

    @Autowired
    public void setCommentService(CommentInternalService commentService) {
        this.commentService = commentService;
    }

    @Autowired
    public void setConnectorService(ConnectorExternalService connectorService) {
        this.connectorService = connectorService;
    }

    @Autowired
    public void setEntityInstanceReferenceRepository(
            EntityInstanceReferenceRepository entityInstanceReferenceRepository) {
        this.entityInstanceReferenceRepository = entityInstanceReferenceRepository;
    }

    @Autowired
    public void setConnectorInternalService(ConnectorInternalService connectorInternalService) {
        this.connectorInternalService = connectorInternalService;
    }

    @Autowired
    public void setResourceService(ResourceInternalService resourceService) {
        this.resourceService = resourceService;
    }

    @Autowired
    public void setCredentialService(CredentialInternalService credentialService) {
        this.credentialService = credentialService;
    }

    @Autowired
    public void setAttributeEngine(AttributeEngine attributeEngine) {
        this.attributeEngine = attributeEngine;
    }

    @Autowired
    public void setConnectorApiFactory(ConnectorApiFactory connectorApiFactory) {
        this.connectorApiFactory = connectorApiFactory;
    }

    @Override
    @ExternalAuthorization(resource = Resource.ENTITY, action = ResourceAction.LIST)
    public EntityInstanceResponseDto listEntityInstances(final SecurityFilter filter, final SearchRequestDto request) {
        RequestValidatorHelper.revalidateSearchRequestDto(request, Resource.ENTITY);
        final Pageable p = PageRequest.of(request.getPageNumber() - 1, request.getItemsPerPage());

        final Supplier<CustomAttributeContentFilter> contentFilter = attributeEngine.customAttributeContentFilterOnce();
        final TriFunction<Root<EntityInstanceReference>, CriteriaBuilder, CriteriaQuery<?>, Predicate> additionalWhereClause = (
                root, cb,
                cr) -> FilterPredicatesBuilder.getFiltersPredicate(cb, cr, root, request.getFilters(), contentFilter);
        final List<EntityInstanceDto> listedKeyDTOs = entityInstanceReferenceRepository
                .findUsingSecurityFilter(filter, List.of(), additionalWhereClause, p,
                        (root, cb) -> cb.desc(root.get("created")))
                .stream()
                .map(EntityInstanceReference::mapToDto)
                .toList();
        final Long maxItems = entityInstanceReferenceRepository.countUsingSecurityFilter(filter, additionalWhereClause);

        final EntityInstanceResponseDto responseDto = new EntityInstanceResponseDto();
        responseDto.setEntities(listedKeyDTOs);
        responseDto.setItemsPerPage(request.getItemsPerPage());
        responseDto.setPageNumber(request.getPageNumber());
        responseDto.setTotalItems(maxItems);
        responseDto.setTotalPages((int) Math.ceil((double) maxItems / request.getItemsPerPage()));
        return responseDto;
    }

    @Override
    @ExternalAuthorization(resource = Resource.ENTITY, action = ResourceAction.DETAIL)
    public EntityInstanceDto getEntityInstance(SecuredUUID entityUuid) throws ConnectorException, NotFoundException {
        EntityInstanceReference entityInstanceReference = getEntityInstanceReferenceEntity(entityUuid);

        List<ResponseAttribute> attributes = attributeEngine
                .getObjectDataAttributesContent(ObjectAttributeContentInfo
                        .builder(Resource.ENTITY, entityInstanceReference.getUuid())
                        .connector(entityInstanceReference.getConnectorUuid())
                        .build());

        EntityInstanceDto entityInstanceDto = entityInstanceReference.mapToDto();
        entityInstanceDto
                .setCustomAttributes(
                        attributeEngine.getObjectCustomAttributesContent(Resource.ENTITY, entityUuid.getValue()));
        if (entityInstanceReference.getConnector() == null) {
            entityInstanceDto.setConnectorName(entityInstanceReference.getConnectorName() + " (Deleted)");
            entityInstanceDto.setConnectorUuid("");
            entityInstanceDto.setAttributes(attributes);
            logger
                    .warn("Connector associated with the Entity: {} is not found. Unable to show details",
                            entityInstanceReference.getName());
            return entityInstanceDto;
        }

        ApiClientConnectorInfo connectorDto = connectorInternalService
                .getConnectorForApiClient(entityInstanceReference.getConnectorUuid());
        com.otilm.api.model.connector.entity.EntityInstanceDto entityProviderInstanceDto = connectorApiFactory
                .getEntityInstanceApiClient(connectorDto)
                .getEntityInstance(connectorDto, entityInstanceReference.getEntityInstanceUuid());

        if (attributes.isEmpty() && entityProviderInstanceDto.getAttributes() != null
                && !entityProviderInstanceDto.getAttributes().isEmpty()) {
            try {
                List<RequestAttribute> requestAttributes = AttributeDefinitionUtils
                        .getClientAttributes(entityProviderInstanceDto.getAttributes());
                attributeEngine
                        .updateDataAttributeDefinitions(entityInstanceReference.getConnectorUuid(), null,
                                entityProviderInstanceDto.getAttributes());
                attributes = attributeEngine
                        .updateObjectDataAttributesContent(ObjectAttributeContentInfo
                                .builder(Resource.ENTITY, entityInstanceReference.getUuid())
                                .connector(entityInstanceReference.getConnectorUuid())
                                .build(), requestAttributes);
            } catch (AttributeException e) {
                logger
                        .warn("Could not update data attributes for entity {} retrieved from connector",
                                entityInstanceReference.getName());
            }
        }

        entityInstanceDto.setAttributes(attributes);
        return entityInstanceDto;
    }

    @Override
    @ExternalAuthorization(resource = Resource.ENTITY, action = ResourceAction.CREATE)
    public EntityInstanceDto createEntityInstance(com.otilm.api.model.client.entity.EntityInstanceRequestDto request)
            throws AlreadyExistException, ConnectorException, AttributeException, NotFoundException {
        if (entityInstanceReferenceRepository.findByName(request.getName()).isPresent()) {
            throw new AlreadyExistException(EntityInstanceReference.class, request.getName());
        }

        if (request.getConnectorUuid() == null) {
            throw new ValidationException(ValidationError.create("Connector UUID is empty"));
        }

        UUID connectorUuid = UUID.fromString(request.getConnectorUuid());
        ConnectorDto connector = connectorService.getConnector(SecuredUUID.fromUUID(connectorUuid));

        FunctionGroupCode codeToSearch = FunctionGroupCode.ENTITY_PROVIDER;
        requireWritableCustomAttributes(request.getCustomAttributes());
        connectorInternalService
                .mergeAndValidateAttributes(SecuredUUID.fromUUID(connectorUuid), codeToSearch, request.getAttributes(),
                        request.getKind());

        // Load complete credential and resource data
        var dataAttributes = attributeEngine.getDataAttributesByContent(connectorUuid, request.getAttributes());
        credentialService.loadFullCredentialData(dataAttributes);
        resourceService.loadResourceObjectContentData(dataAttributes);

        EntityInstanceRequestDto entityInstanceDto = new EntityInstanceRequestDto();
        entityInstanceDto.setAttributes(AttributeDefinitionUtils.getClientAttributes(dataAttributes));
        entityInstanceDto.setKind(request.getKind());
        entityInstanceDto.setName(request.getName());

        com.otilm.api.model.connector.entity.EntityInstanceDto response = connectorApiFactory
                .getEntityInstanceApiClient(connector)
                .createEntityInstance(connector, entityInstanceDto);

        EntityInstanceReference entityInstanceRef = new EntityInstanceReference();
        entityInstanceRef.setEntityInstanceUuid((response.getUuid()));
        entityInstanceRef.setName(request.getName());
        // entityInstanceRef.setStatus("connected"); // TODO: status of the Entity
        entityInstanceRef.setConnectorUuid(connectorUuid);
        entityInstanceRef.setKind(request.getKind());
        entityInstanceRef.setConnectorName(connector.getName());
        entityInstanceReferenceRepository.save(entityInstanceRef);

        logger.info("Entity {} created with Kind {}", entityInstanceRef.getUuid(), entityInstanceRef.getKind());

        EntityInstanceDto dto = entityInstanceRef.mapToDto();
        dto
                .setCustomAttributes(attributeEngine
                        .updateObjectCustomAttributesContent(Resource.ENTITY, entityInstanceRef.getUuid(),
                                request.getCustomAttributes()));
        dto
                .setAttributes(attributeEngine
                        .updateObjectDataAttributesContent(ObjectAttributeContentInfo
                                .builder(Resource.ENTITY, entityInstanceRef.getUuid())
                                .connector(entityInstanceRef.getConnectorUuid())
                                .build(), request.getAttributes()));
        return dto;
    }

    @Override
    @ExternalAuthorization(resource = Resource.ENTITY, action = ResourceAction.UPDATE)
    public EntityInstanceDto editEntityInstance(SecuredUUID entityUuid, EntityInstanceUpdateRequestDto request)
            throws ConnectorException, AttributeException, NotFoundException {
        EntityInstanceReference entityInstanceRef = getEntityInstanceReferenceEntity(entityUuid);

        EntityInstanceDto ref = getEntityInstance(entityUuid);
        Connector connector = entityInstanceRef.getConnector();

        FunctionGroupCode codeToSearch = FunctionGroupCode.ENTITY_PROVIDER;
        requireWritableCustomAttributes(request.getCustomAttributes());
        connectorInternalService
                .mergeAndValidateAttributes(connector.getSecuredUuid(), codeToSearch, request.getAttributes(),
                        ref.getKind());

        // Load complete credential data
        var dataAttributes = attributeEngine.getDataAttributesByContent(connector.getUuid(), request.getAttributes());
        credentialService.loadFullCredentialData(dataAttributes);
        resourceService.loadResourceObjectContentData(dataAttributes);

        EntityInstanceRequestDto entityInstanceDto = new EntityInstanceRequestDto();
        entityInstanceDto.setAttributes(AttributeDefinitionUtils.getClientAttributes(dataAttributes));
        entityInstanceDto.setKind(entityInstanceRef.getKind());
        entityInstanceDto.setName(entityInstanceRef.getName());
        ApiClientConnectorInfo connectorDto = connectorInternalService.getConnectorForApiClient(connector.getUuid());
        connectorApiFactory
                .getEntityInstanceApiClient(connectorDto)
                .updateEntityInstance(connectorDto, entityInstanceRef.getEntityInstanceUuid(), entityInstanceDto);
        entityInstanceReferenceRepository.save(entityInstanceRef);

        EntityInstanceDto dto = entityInstanceRef.mapToDto();
        dto
                .setCustomAttributes(attributeEngine
                        .updateObjectCustomAttributesContent(Resource.ENTITY, entityInstanceRef.getUuid(),
                                request.getCustomAttributes()));
        dto
                .setAttributes(attributeEngine
                        .updateObjectDataAttributesContent(ObjectAttributeContentInfo
                                .builder(Resource.ENTITY, entityInstanceRef.getUuid())
                                .connector(entityInstanceRef.getConnectorUuid())
                                .build(), request.getAttributes()));
        return dto;
    }

    @Override
    @ExternalAuthorization(resource = Resource.ENTITY, action = ResourceAction.DELETE)
    public void deleteEntityInstance(SecuredUUID entityUuid) throws ConnectorException, NotFoundException {
        EntityInstanceReference entityInstanceRef = getEntityInstanceReferenceEntity(entityUuid);

        List<ValidationError> errors = new ArrayList<>();
        if (!entityInstanceRef.getLocations().isEmpty()) {
            errors
                    .add(ValidationError
                            .create("Entity instance {} has {} dependent Locations", entityInstanceRef.getName(),
                                    entityInstanceRef.getLocations().size()));
            entityInstanceRef.getLocations().forEach(c -> errors.add(ValidationError.create(c.getName())));
        }

        if (!errors.isEmpty()) {
            throw new ValidationException("Could not delete Entity instance", errors);
        }

        ApiClientConnectorInfo connectorDto = connectorInternalService
                .getConnectorForApiClient(entityInstanceRef.getConnectorUuid());
        connectorApiFactory
                .getEntityInstanceApiClient(connectorDto)
                .removeEntityInstance(connectorDto, entityInstanceRef.getEntityInstanceUuid());
        attributeEngine.deleteObjectAttributeContent(Resource.ENTITY, entityInstanceRef.getUuid());
        commentService.removeObjectComments(Resource.ENTITY, entityInstanceRef.getUuid());
        entityInstanceReferenceRepository.delete(entityInstanceRef);

        logger.info("Entity instance {} was deleted", entityInstanceRef.getName());
    }

    @Override
    @ExternalAuthorization(resource = Resource.ENTITY, action = ResourceAction.ANY)
    public List<BaseAttribute> listLocationAttributes(SecuredUUID entityUuid)
            throws ConnectorException, NotFoundException {
        final EntityInstanceReference entityInstance = getEntityInstanceReferenceEntity(entityUuid);
        final ApiClientConnectorInfo connectorDto = connectorInternalService
                .getConnectorForApiClient(entityInstance.getConnectorUuid());
        return connectorApiFactory
                .getEntityInstanceApiClient(connectorDto)
                .listLocationAttributes(connectorDto, entityInstance.getEntityInstanceUuid());
    }

    @Override
    @ExternalAuthorization(resource = Resource.ENTITY, action = ResourceAction.ANY)
    public void validateLocationAttributes(SecuredUUID entityUuid, List<RequestAttribute> attributes)
            throws ConnectorException, NotFoundException {
        EntityInstanceReference entityInstance = getEntityInstanceReferenceEntity(entityUuid);

        ApiClientConnectorInfo connectorDto = connectorInternalService
                .getConnectorForApiClient(entityInstance.getConnectorUuid());

        connectorApiFactory
                .getEntityInstanceApiClient(connectorDto)
                .validateLocationAttributes(connectorDto, entityInstance.getEntityInstanceUuid(), attributes);
    }

    @Override
    public NameAndUuidDto getResourceObjectInternal(UUID objectUuid) throws NotFoundException {
        return entityInstanceReferenceRepository.findResourceObject(objectUuid, EntityInstanceReference_.name);
    }

    @Override
    public Optional<UUID> findOwningConnector(UUID objectUuid) {
        return entityInstanceReferenceRepository.findByUuid(objectUuid).map(EntityInstanceReference::getConnectorUuid);
    }

    @Override
    @ExternalAuthorization(resource = Resource.ENTITY, action = ResourceAction.DETAIL)
    public NameAndUuidDto getResourceObjectExternal(SecuredUUID objectUuid) throws NotFoundException {
        return entityInstanceReferenceRepository
                .findResourceObject(objectUuid.getValue(), EntityInstanceReference_.name);
    }

    @Override
    @ExternalAuthorization(resource = Resource.ENTITY, action = ResourceAction.DETAIL)
    public ResourceObjectContentData getAuthorizedObjectAttributes(SecuredUUID objectUuid) throws NotFoundException {
        EntityInstanceReference ref = entityInstanceReferenceRepository
                .findByUuid(objectUuid.getValue())
                .orElseThrow(() -> new NotFoundException(EntityInstanceReference.class, objectUuid));
        ResourceSimpleContentData data = new ResourceSimpleContentData(AttributeResource.ENTITY);
        data.setAttributes(attributeEngine.getObjectDataAttributesContentUnversioned(Resource.ENTITY, ref.getUuid()));
        data.setUuid(ref.getUuid().toString());
        data.setName(ref.getName());
        return data;
    }

    @Override
    @ExternalAuthorization(resource = Resource.ENTITY, action = ResourceAction.LIST)
    public List<NameAndUuidDto> listResourceObjects(SecurityFilter filter, List<SearchFilterRequestDto> filters,
            PaginationRequestDto pagination) {
        final Supplier<CustomAttributeContentFilter> contentFilter = attributeEngine.customAttributeContentFilterOnce();
        final TriFunction<Root<EntityInstanceReference>, CriteriaBuilder, CriteriaQuery<?>, Predicate> additionalWhereClause = (
                root, cb, cr) -> FilterPredicatesBuilder.getFiltersPredicate(cb, cr, root, filters, contentFilter);
        return entityInstanceReferenceRepository
                .listResourceObjects(filter, EntityInstanceReference_.name, additionalWhereClause, pagination);
    }

    @Override
    @ExternalAuthorization(resource = Resource.ENTITY, action = ResourceAction.UPDATE)
    public void evaluatePermissionChain(SecuredUUID uuid) throws NotFoundException {
        getEntityInstanceReferenceEntity(uuid);
        // Since there are is no parent to the Entity, exclusive parent permission evaluation need not be done
    }

    private EntityInstanceReference getEntityInstanceReferenceEntity(SecuredUUID uuid) throws NotFoundException {
        return entityInstanceReferenceRepository
                .findByUuid(uuid)
                .orElseThrow(() -> new NotFoundException(EntityInstanceReference.class, uuid));
    }

    @Override
    @ExternalAuthorization(resource = Resource.ENTITY, action = ResourceAction.LIST)
    public List<SearchFieldDataByGroupDto> getSearchableFieldInformationByGroup() {
        final List<SearchFieldDataByGroupDto> searchFieldDataByGroupDtos = attributeEngine
                .getResourceSearchableFields(Resource.ENTITY, false);

        List<SearchFieldDataDto> fields = List
                .of(SearchHelper.prepareSearch(FilterField.ENTITY_NAME),
                        SearchHelper
                                .prepareSearch(FilterField.ENTITY_CONNECTOR_NAME,
                                        entityInstanceReferenceRepository.findDistinctConnectorName()),
                        SearchHelper
                                .prepareSearch(FilterField.ENTITY_KIND,
                                        entityInstanceReferenceRepository.findDistinctKind()));

        fields = new ArrayList<>(fields);
        fields.sort(new SearchFieldDataComparator());

        searchFieldDataByGroupDtos.add(new SearchFieldDataByGroupDto(fields, FilterFieldSource.PROPERTY));

        logger.debug("Searchable Fields by Groups: {}", searchFieldDataByGroupDtos);
        return searchFieldDataByGroupDtos;
    }

    /**
     * Refuses the custom attributes that the write would refuse, before the connector saves anything. The content check
     * runs first because its errors carry the problem cause that names the attribute.
     */
    private void requireWritableCustomAttributes(List<RequestAttribute> customAttributes) {
        SecurityResourceFilter permissions = attributeEngine.loadCustomAttributesSecurityResourceFilter();
        attributeEngine.validateCustomAttributesContent(Resource.ENTITY, customAttributes, permissions);
        attributeEngine.validateWritableCustomAttributesContent(Resource.ENTITY, customAttributes, permissions);
    }
}
