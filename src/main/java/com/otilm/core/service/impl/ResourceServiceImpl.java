package com.otilm.core.service.impl;

import com.otilm.api.exception.AttributeException;
import com.otilm.api.exception.ConnectorException;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.exception.NotSupportedException;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.client.attribute.ResponseAttribute;
import com.otilm.api.model.client.certificate.SearchFilterRequestDto;
import com.otilm.api.model.common.NameAndUuidDto;
import com.otilm.api.model.common.attribute.common.AttributeContent;
import com.otilm.api.model.common.attribute.common.AttributeType;
import com.otilm.api.model.common.attribute.common.DataAttribute;
import com.otilm.api.model.common.attribute.common.callback.AttributeCallback;
import com.otilm.api.model.common.attribute.common.callback.AttributeCallbackMapping;
import com.otilm.api.model.common.attribute.common.callback.AttributeValueTarget;
import com.otilm.api.model.common.attribute.common.callback.RequestAttributeCallback;
import com.otilm.api.model.common.attribute.common.content.AttributeContentType;
import com.otilm.api.model.common.attribute.v3.content.ResourceObjectContent;
import com.otilm.api.model.common.attribute.v3.content.data.ResourceObjectContentData;
import com.otilm.api.model.common.attribute.v3.content.data.ResourceSimpleContentData;
import com.otilm.api.model.core.auth.AttributeResource;
import com.otilm.api.model.core.auth.ObjectAllowedActionsRequestDto;
import com.otilm.api.model.core.auth.ObjectAllowedActionsResponseDto;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.other.ResourceDto;
import com.otilm.api.model.core.other.ResourceEvent;
import com.otilm.api.model.core.other.ResourceEventDto;
import com.otilm.api.model.core.other.ResourceObjectDto;
import com.otilm.api.model.core.scheduler.PaginationRequestDto;
import com.otilm.api.model.core.search.FilterFieldSource;
import com.otilm.api.model.core.search.SearchFieldDataByGroupDto;
import com.otilm.api.model.core.search.SearchFieldDataDto;
import com.otilm.core.attribute.engine.AttributeEngine;
import com.otilm.core.certificate.type.cvc.CvcCodec;
import com.otilm.core.enums.FilterField;
import com.otilm.core.enums.SearchFieldTypeEnum;
import com.otilm.core.exception.DanglingReferenceException;
import com.otilm.core.model.auth.ResourceAction;
import com.otilm.core.security.authz.AnyPrincipalEndpoint;
import com.otilm.core.security.authz.AuthorizationEnforcer;
import com.otilm.core.security.authz.ExternalAuthorizationDynamic;
import com.otilm.core.security.authz.ListingParent;
import com.otilm.core.security.authz.ObjectActionResolver;
import com.otilm.core.security.authz.ObjectFilterAspect;
import com.otilm.core.security.authz.SecuredResource;
import com.otilm.core.security.authz.SecuredUUID;
import com.otilm.core.security.authz.SecurityFilter;
import com.otilm.core.security.authz.SecurityResourceFilter;
import com.otilm.core.service.AttributeResourceService;
import com.otilm.core.service.ResourceExtensionService;
import com.otilm.core.service.ResourceExternalService;
import com.otilm.core.service.ResourceInternalService;
import com.otilm.core.util.AttributeDefinitionUtils;
import com.otilm.core.util.FilterPredicatesBuilder;
import com.otilm.core.util.SearchHelper;
import jakarta.persistence.EntityManager;
import jakarta.persistence.PersistenceContext;
import jakarta.transaction.Transactional;
import java.io.Serializable;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Lazy;
import org.springframework.stereotype.Service;

@Service
@Transactional
public class ResourceServiceImpl implements ResourceExternalService, ResourceInternalService {
    private static final Logger logger = LoggerFactory.getLogger(ResourceServiceImpl.class);

    /**
     * Fields the listings filter on and the rule catalogue does not offer. The contributed assets of a CBOM are a
     * predicate on the database, and the access right of a CVC is named by the listing while a rule would compare the
     * stored hexadecimal value with the name of a right.
     */
    private static final Set<FilterField> LISTING_ONLY_FIELDS = EnumSet
            .of(FilterField.CBOM_HAS_CONTRIBUTED_ASSETS, FilterField.CVC_ACCESS_RIGHT);

    private AttributeEngine attributeEngine;

    private Map<String, ResourceExtensionService> resourceExtensionServices;

    private Map<String, AttributeResourceService> attributeResourceServices;

    @Lazy
    @Autowired
    public void setAttributeResourceServices(Map<String, AttributeResourceService> attributeResourceServices) {
        this.attributeResourceServices = attributeResourceServices;
    }

    @Lazy
    @Autowired
    public void setResourceExtensionServices(Map<String, ResourceExtensionService> resourceExtensionServices) {
        this.resourceExtensionServices = resourceExtensionServices;
    }

    @PersistenceContext
    private EntityManager entityManager;

    @Autowired
    public void setAttributeEngine(AttributeEngine attributeEngine) {
        this.attributeEngine = attributeEngine;
    }

    private ObjectFilterAspect objectFilterAspect;

    @Autowired
    public void setObjectFilterAspect(ObjectFilterAspect objectFilterAspect) {
        this.objectFilterAspect = objectFilterAspect;
    }

    private AuthorizationEnforcer authorizationEnforcer;

    @Autowired
    public void setAuthorizationEnforcer(AuthorizationEnforcer authorizationEnforcer) {
        this.authorizationEnforcer = authorizationEnforcer;
    }

    private ObjectActionResolver objectActionResolver;

    @Autowired
    public void setObjectActionResolver(ObjectActionResolver objectActionResolver) {
        this.objectActionResolver = objectActionResolver;
    }

    @Override
    @AnyPrincipalEndpoint
    @Transactional(Transactional.TxType.NOT_SUPPORTED)
    public ObjectAllowedActionsResponseDto listObjectAllowedActions(Resource resource,
            ObjectAllowedActionsRequestDto request) {
        return new ObjectAllowedActionsResponseDto(objectActionResolver.resolve(resource, request.getUuids()));
    }

    @Override
    @AnyPrincipalEndpoint
    public List<ResourceDto> listResources() {
        List<ResourceDto> resources = new ArrayList<>();

        for (Resource resource : Resource.values()) {
            if (resource == Resource.NONE) {
                continue;
            }

            ResourceDto resourceDto = new ResourceDto();
            resourceDto.setResource(resource);
            resourceDto.setHasObjectAccess(resource.hasObjectAccess());
            resourceDto.setHasCustomAttributes(resource.hasCustomAttributes());
            resourceDto.setHasGroups(resource.hasGroups());
            resourceDto.setHasOwner(resource.hasOwner());
            resourceDto.setHasEvents(!ResourceEvent.listEventsByResource(resource).isEmpty());
            resourceDto.setHasRuleEvaluator(ResourceEvent.isResourceOfEvent(resource));
            resourceDto.setComplianceSubject(resource.complianceSubject());
            resourceDto.setHasComplianceProfiles(resource.hasComplianceProfiles());
            resources.add(resourceDto);
        }

        return resources;
    }

    @Override
    public ResourceObjectDto getResourceObject(Resource resource, UUID objectUuid) throws NotFoundException {
        return getResourceObjectDto(resource, objectUuid, false);
    }

    @Override
    public ResourceObjectDto getResourceObjectInternal(Resource resource, UUID objectUuid) throws NotFoundException {
        return getResourceObjectDto(resource, objectUuid, true);
    }

    private ResourceObjectDto getResourceObjectDto(Resource resource, UUID objectUuid, boolean internal)
            throws NotFoundException {
        ResourceExtensionService resourceExtensionService = resourceExtensionServices.get(resource.getCode());
        if (resourceExtensionService == null) {
            throw new NotSupportedException("Cannot retrieve object for requested resource: " + resource.getLabel());
        }

        NameAndUuidDto nameAndUuidDto = internal
                ? resourceExtensionService.getResourceObjectInternal(objectUuid)
                : resourceExtensionService.getResourceObjectExternal(SecuredUUID.fromUUID(objectUuid));
        return new ResourceObjectDto(resource, objectUuid, nameAndUuidDto.getName());
    }

    @Override
    @ExternalAuthorizationDynamic(action = ResourceAction.LIST)
    public List<NameAndUuidDto> getResourceObjects(SecuredResource resource, SecurityFilter filter,
            List<SearchFilterRequestDto> filters, PaginationRequestDto pagination) throws NotSupportedException {
        Resource listedResource = Objects.requireNonNull(resource, "resource").getResource();
        scopeToListingParent(listedResource, filter);
        return doListResourceObjects(listedResource, filter, filters, pagination);
    }

    @Override
    public List<NameAndUuidDto> getResourceObjectsInternal(Resource resource, List<SearchFilterRequestDto> filters,
            PaginationRequestDto pagination) throws NotSupportedException {
        return doListResourceObjects(resource, SecurityFilter.create(), filters, pagination);
    }

    private List<NameAndUuidDto> doListResourceObjects(Resource resource, SecurityFilter filter,
            List<SearchFilterRequestDto> filters, PaginationRequestDto pagination) throws NotSupportedException {
        ResourceExtensionService resourceExtensionService = resourceExtensionServices.get(resource.getCode());
        if (resourceExtensionService == null) {
            throw new NotSupportedException("Cannot list objects for requested resource: " + resource.getLabel());
        }
        return resourceExtensionService.listResourceObjects(filter, filters, pagination);
    }

    @Override
    @Transactional(rollbackOn = {AttributeException.class, NotFoundException.class})
    @ExternalAuthorizationDynamic(action = ResourceAction.UPDATE)
    public List<ResponseAttribute> updateAttributeContentForObject(SecuredResource securedResource,
            SecuredUUID objectUuid, UUID attributeUuid, List<? extends AttributeContent> attributeContentItems)
            throws NotFoundException, AttributeException {
        Resource resource = securedResource.getResource();
        logger
                .info("Updating the attribute {} for resource {} with {} content item(s)", attributeUuid, resource,
                        attributeContentItems == null ? 0 : attributeContentItems.size());
        ResourceExtensionService resourceExtensionService = resourceExtensionServices.get(resource.getCode());
        if (!resource.hasCustomAttributes() || resourceExtensionService == null) {
            throw new NotSupportedException(
                    "Cannot update custom attribute for requested resource: " + resource.getCode());
        }
        SecurityResourceFilter attributeFilter = attributeEngine.loadCustomAttributesSecurityResourceFilter();
        resourceExtensionService.evaluatePermissionChain(objectUuid);

        attributeEngine
                .updateObjectCustomAttributeContent(resource, objectUuid.getValue(), attributeUuid, null,
                        attributeContentItems, attributeFilter);
        return attributeEngine.getObjectCustomAttributesContent(resource, objectUuid.getValue(), attributeFilter);
    }

    @Override
    @AnyPrincipalEndpoint
    public List<SearchFieldDataByGroupDto> listResourceRuleFilterFields(Resource resource, boolean settable)
            throws NotFoundException {

        List<SearchFieldDataByGroupDto> searchFieldDataByGroupDtos = attributeEngine
                .getResourceSearchableFields(resource, settable);
        List<FilterField> filterFields = FilterField.getEnumsForResource(resource);
        if (filterFields.isEmpty() && searchFieldDataByGroupDtos.isEmpty()) {
            return List.of();
        }
        Boolean storedValuesVisible = null;
        List<SearchFieldDataDto> fieldDataDtos = new ArrayList<>();
        for (FilterField filterField : filterFields) {
            // Listing-only predicates and JSON paths cannot be evaluated as rule conditions.
            if (LISTING_ONLY_FIELDS.contains(filterField) || filterField.isObservationSearch()
                    || filterField.getJsonPath() != null || (settable && !filterField.isSettable())) {
                continue;
            }
            // Filter field has a single value, don't need to provide list
            if (filterField.getType() != SearchFieldTypeEnum.LIST) {
                fieldDataDtos.add(SearchHelper.prepareSearch(filterField));
            } else {
                // The roles of a CVC are the fixed identifiers its codec stores
                if (filterField == FilterField.CVC_ROLE) {
                    fieldDataDtos.add(SearchHelper.prepareSearch(filterField, CvcCodec.ROLES));
                    // Filter field has values of an Enum
                } else if (filterField.getEnumClass() != null) {
                    fieldDataDtos.add(SearchHelper.prepareSearch(filterField, filterField.getEnumValues()));
                    // Filter field has values of all objects of another entity
                } else if (filterField.getFieldResource() != null) {
                    fieldDataDtos
                            .add(SearchHelper.prepareSearch(filterField, listRuleFieldResourceObjects(filterField)));
                    // Filter field has values of all possible values of a property
                } else {
                    if (storedValuesVisible == null) {
                        storedValuesVisible = listsEveryObject(resource);
                    }
                    fieldDataDtos
                            .add(SearchHelper
                                    .prepareStoredValueSearch(filterField, storedValuesVisible,
                                            () -> FilterPredicatesBuilder
                                                    .getAllValuesOfProperty(filterField, resource, entityManager)
                                                    .getResultList()));
                }
            }
        }

        if (!fieldDataDtos.isEmpty()) {
            searchFieldDataByGroupDtos.add(new SearchFieldDataByGroupDto(fieldDataDtos, FilterFieldSource.PROPERTY));
        }

        return searchFieldDataByGroupDtos;
    }

    @Override
    public SearchFieldDataDto prepareFieldResourceSearch(FilterField filterField) {
        if (!passesDirectListingVotes(filterField.getFieldResource())) {
            return SearchHelper.prepareTextSearch(filterField);
        }
        return SearchHelper
                .prepareSearch(filterField,
                        listScopedFieldResourceObjects(filterField.getFieldResource())
                                .stream()
                                .map(NameAndUuidDto::getName)
                                .toList());
    }

    @Override
    public boolean listsEveryObject(Resource resource) {
        return passesDirectListingVotes(resource) && listingFilter(resource).allowsEveryObject();
    }

    private List<NameAndUuidDto> listRuleFieldResourceObjects(FilterField filterField) throws NotSupportedException {
        if (!passesDirectListingVotes(filterField.getFieldResource())) {
            return List.of();
        }
        return listScopedFieldResourceObjects(filterField.getFieldResource());
    }

    private boolean passesDirectListingVotes(Resource resource) {
        return listingParent(resource)
                .map(parent -> authorizationEnforcer.isAuthorized(parent.resource(), parent.action()))
                .orElse(true) && authorizationEnforcer.isAuthorized(resource, ResourceAction.LIST);
    }

    private List<NameAndUuidDto> listScopedFieldResourceObjects(Resource fieldResource) throws NotSupportedException {
        return doListResourceObjects(fieldResource, listingFilter(fieldResource), null, null);
    }

    private SecurityFilter listingFilter(Resource resource) {
        SecurityFilter filter = SecurityFilter.create();
        Optional<ListingParent> parent = listingParent(resource);
        objectFilterAspect
                .populateSecurityFilter(resource, ResourceAction.LIST, parent.map(ListingParent::resource).orElse(null),
                        parent.map(ListingParent::action).orElse(null), filter);
        parent.ifPresent(listingParent -> filter.setParentRefProperty(listingParent.refProperty()));
        return filter;
    }

    // The dynamic authorization has already voted on the resource and filtered its objects, so only the parent's
    // vote and object scope are added, as the resource's regular listing applies them.
    private void scopeToListingParent(Resource resource, SecurityFilter filter) {
        listingParent(resource).ifPresent(parent -> {
            authorizationEnforcer.enforceListing(resource, parent.resource(), parent.action());
            objectFilterAspect.populateParentResourceFilter(parent.resource(), parent.action(), filter);
            filter.setParentRefProperty(parent.refProperty());
        });
    }

    private Optional<ListingParent> listingParent(Resource resource) {
        ResourceExtensionService resourceExtensionService = resourceExtensionServices.get(resource.getCode());
        return resourceExtensionService == null ? Optional.empty() : resourceExtensionService.listingParent();
    }

    @Override
    @AnyPrincipalEndpoint
    public List<ResourceEventDto> listResourceEvents(Resource resource) {
        return ResourceEvent.listEventsByResource(resource).stream().map(ResourceEventDto::new).toList();
    }

    @Override
    @AnyPrincipalEndpoint
    public Map<ResourceEvent, List<ResourceEventDto>> listAllResourceEvents() {
        return Arrays
                .stream(ResourceEvent.values())
                .collect(Collectors
                        .groupingBy(event -> event, Collectors.mapping(ResourceEventDto::new, Collectors.toList())));
    }

    @Override
    public boolean hasResourceExtensionService(Resource resource) {
        return resourceExtensionServices.keySet().stream().anyMatch(key -> key.equals(resource.getCode()));
    }

    @Override
    public void loadResourceObjectContentData(AttributeCallback callback,
            RequestAttributeCallback requestAttributeCallback, Map<String, AttributeResource> resources)
            throws NotFoundException, AttributeException, ConnectorException {
        if (callback == null) {
            logger.warn("Missing attribute callback for request attribute callback {}", requestAttributeCallback);
            return;
        }

        if (callback.getMappings() != null) {
            for (AttributeCallbackMapping mapping : callback.getMappings()) {
                if (AttributeContentType.RESOURCE == mapping.getAttributeContentType()) {
                    for (AttributeValueTarget target : mapping.getTargets()) {
                        processMapping(requestAttributeCallback, resources.get(mapping.getTo()), mapping, target);
                    }
                }
            }
        }
    }

    private void processMapping(RequestAttributeCallback requestAttributeCallback, AttributeResource resource,
            AttributeCallbackMapping mapping, AttributeValueTarget target)
            throws NotFoundException, AttributeException, ConnectorException {
        if (target != AttributeValueTarget.BODY) {
            return;
        }
        Serializable bodyKeyValue = requestAttributeCallback.getBody().get(mapping.getTo());
        NameAndUuidDto resourceId = getResourceId(bodyKeyValue);
        String resourceUuid = resourceId.getUuid();
        ResourceObjectContentData data = getResourceObjectContentData(resource, UUID.fromString(resourceUuid),
                resourceId.getName());
        requestAttributeCallback.getBody().put(mapping.getTo(), data);
    }

    private static NameAndUuidDto getResourceId(Serializable bodyKeyValue) {
        if (bodyKeyValue instanceof List<?> list && list.getFirst() instanceof Map<?, ?> map) {
            if (map.get("uuid") == null) {
                throw new ValidationException("Missing UUID in body " + bodyKeyValue);
            }
            return new NameAndUuidDto(map.get("uuid").toString(), Objects.toString(map.get("name"), null));
        }

        if (bodyKeyValue instanceof Map<?, ?> map) {
            if (map.get("uuid") == null) {
                throw new ValidationException("Missing UUID in body " + bodyKeyValue);
            }
            return new NameAndUuidDto(map.get("uuid").toString(), Objects.toString(map.get("name"), null));
        }

        if (bodyKeyValue instanceof String uuid) {
            try {
                return new NameAndUuidDto(UUID.fromString(uuid).toString(), null);
            } catch (Exception e) {
                throw new ValidationException(
                        "Cannot convert body value %s to UUID: %s".formatted(uuid, e.getMessage()));
            }
        }

        throw new ValidationException(
                "Invalid data in body %s of request callback. Cannot extract UUID.".formatted(bodyKeyValue));
    }

    @Override
    public void loadResourceObjectContentData(List<DataAttribute> attributes)
            throws NotFoundException, AttributeException, ConnectorException {
        if (attributes == null || attributes.isEmpty()) {
            return;
        }

        for (DataAttribute attribute : attributes) {
            if (!AttributeContentType.RESOURCE.equals(attribute.getContentType()) || attribute.getContent() == null
                    || ((List<?>) attribute.getContent()).isEmpty()) {
                continue;
            }
            List<NameAndUuidDto> resourceIds = AttributeDefinitionUtils
                    .getNameAndUuidDataList(attribute.getName(),
                            AttributeDefinitionUtils.getClientAttributes(attributes));
            if (resourceIds.isEmpty()) {
                throw new AttributeException("No Resource Object UUIDs found for attribute: " + attribute.getName(),
                        attribute.getUuid(), attribute.getName(), AttributeType.DATA, "");
            }
            List<ResourceObjectContent> contents = new ArrayList<>();
            for (NameAndUuidDto resourceId : resourceIds) {
                if (resourceId == null || resourceId.getUuid() == null) {
                    throw new AttributeException("UUID of Resource Object is missing.", attribute.getUuid(),
                            attribute.getName(), AttributeType.DATA, "");
                }
                ResourceObjectContentData data = getReferencedObjectContentData(attribute, resourceId);
                contents.add(new ResourceObjectContent(resourceId.getName(), data));
            }
            attribute.setContent(contents);
        }
    }

    /**
     * A stored reference can outlive its object, such as one stored before deletes checked references. The operator
     * fixes that on the referring object, so the refusal names the attribute rather than the missing object alone. A
     * refusal from a reference nested inside the object, such as its vault's login, already names its attribute.
     */
    private ResourceObjectContentData getReferencedObjectContentData(DataAttribute attribute, NameAndUuidDto resourceId)
            throws DanglingReferenceException, AttributeException, ConnectorException {
        AttributeResource resource = attribute.getProperties().getResource();
        try {
            return getResourceObjectContentData(resource, UUID.fromString(resourceId.getUuid()), resourceId.getName());
        } catch (DanglingReferenceException e) {
            throw e;
        } catch (NotFoundException e) {
            String nameOrUuid = Objects.requireNonNullElse(resourceId.getName(), resourceId.getUuid());
            throw new DanglingReferenceException(
                    "Attribute '%s' refers to %s '%s', which does not exist. Select another one."
                            .formatted(attribute.getProperties().getLabel(), resource.getLabel(), nameOrUuid));
        }
    }

    @Override
    public ResourceObjectContentData loadReferencedObjectContent(AttributeResource resource, UUID uuid)
            throws NotFoundException, AttributeException, ConnectorException {
        return getResourceObjectContentData(resource, uuid, storedNameOf(resource, uuid));
    }

    /**
     * The object's own name, which a reference stored without one cannot supply and the connector's schema requires.
     */
    private String storedNameOf(AttributeResource resource, UUID uuid) throws NotFoundException {
        ResourceExtensionService extensionService = resourceExtensionServices.get(resource.getCode());
        return extensionService == null ? null : extensionService.getResourceObjectInternal(uuid).getName();
    }

    @Override
    public Optional<UUID> findOwningConnector(AttributeResource resource, UUID uuid) {
        ResourceExtensionService extensionService = resourceExtensionServices.get(resource.getCode());
        return extensionService == null ? Optional.empty() : extensionService.findOwningConnector(uuid);
    }

    private ResourceObjectContentData getResourceObjectContentData(AttributeResource resource, UUID uuid, String name)
            throws NotFoundException, AttributeException, ConnectorException {
        ResourceObjectContentData data;
        if (resource.getContentClass() == ResourceSimpleContentData.class) {
            data = getSimpleContentData(resource, uuid);
        } else {
            data = attributeResourceServices.get(resource.getCode()).getResourceObjectContent(uuid);
        }
        data.setUuid(uuid.toString());
        data.setName(name);
        return data;
    }

    private ResourceSimpleContentData getSimpleContentData(AttributeResource resource, UUID uuid)
            throws NotFoundException {
        Resource objectResource = Resource.findByCode(resource.getCode());
        requireResourceObjectExists(objectResource, uuid);
        ResourceSimpleContentData data = new ResourceSimpleContentData(resource);
        data.setAttributes(attributeEngine.getObjectDataAttributesContentUnversioned(objectResource, uuid));
        return data;
    }

    private void requireResourceObjectExists(Resource resource, UUID uuid) throws NotFoundException {
        getResourceObjectInternal(resource, uuid);
    }

}
