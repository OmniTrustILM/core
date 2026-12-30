package com.otilm.core.attribute.engine;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.otilm.api.exception.AttributeException;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.exception.ValidationError;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.client.attribute.RequestAttribute;
import com.otilm.api.model.client.attribute.RequestAttributeV2;
import com.otilm.api.model.client.attribute.RequestAttributeV3;
import com.otilm.api.model.client.attribute.ResponseAttribute;
import com.otilm.api.model.client.attribute.ResponseAttributeV2;
import com.otilm.api.model.client.attribute.ResponseAttributeV3;
import com.otilm.api.model.client.metadata.MetadataResponseDto;
import com.otilm.api.model.client.metadata.ResponseMetadata;
import com.otilm.api.model.common.NameAndUuidDto;
import com.otilm.api.model.common.attribute.common.AttributeContent;
import com.otilm.api.model.common.attribute.common.AttributeType;
import com.otilm.api.model.common.attribute.common.AttributeVersion;
import com.otilm.api.model.common.attribute.common.BaseAttribute;
import com.otilm.api.model.common.attribute.common.CustomAttribute;
import com.otilm.api.model.common.attribute.common.DataAttribute;
import com.otilm.api.model.common.attribute.common.MetadataAttribute;
import com.otilm.api.model.common.attribute.common.callback.AttributeCallback;
import com.otilm.api.model.common.attribute.common.constraint.AttributeConstraintType;
import com.otilm.api.model.common.attribute.common.constraint.BaseAttributeConstraint;
import com.otilm.api.model.common.attribute.common.content.AttributeContentType;
import com.otilm.api.model.common.attribute.common.content.data.AttributeContentData;
import com.otilm.api.model.common.attribute.common.content.data.ProtectionLevel;
import com.otilm.api.model.common.attribute.common.properties.DataAttributeProperties;
import com.otilm.api.model.common.attribute.common.properties.MetadataAttributeProperties;
import com.otilm.api.model.common.attribute.v2.DataAttributeV2;
import com.otilm.api.model.common.attribute.v2.MetadataAttributeV2;
import com.otilm.api.model.common.attribute.v2.content.BaseAttributeContentV2;
import com.otilm.api.model.common.attribute.v3.CustomAttributeV3;
import com.otilm.api.model.common.attribute.v3.DataAttributeV3;
import com.otilm.api.model.common.attribute.v3.MetadataAttributeV3;
import com.otilm.api.model.common.attribute.v3.content.BaseAttributeContentV3;
import com.otilm.api.model.common.attribute.v3.mapping.ExtensionMappedField;
import com.otilm.api.model.common.attribute.v3.mapping.FieldMapping;
import com.otilm.api.model.common.attribute.v3.mapping.MappedField;
import com.otilm.api.model.common.attribute.v3.mapping.RdnMappedField;
import com.otilm.api.model.common.attribute.v3.mapping.SanMappedField;
import com.otilm.api.model.common.attribute.v3.mapping.ValueSourceType;
import com.otilm.api.model.common.error.ProblemCauseDto;
import com.otilm.api.model.core.auth.AttributeResource;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.certificate.CertificateKeyUsage;
import com.otilm.api.model.core.certificate.GeneralNameType;
import com.otilm.api.model.core.oid.ExtensionValueEncoding;
import com.otilm.api.model.core.oid.OidCategory;
import com.otilm.api.model.core.oid.SystemOid;
import com.otilm.api.model.core.search.FilterFieldSource;
import com.otilm.api.model.core.search.SearchFieldDataByGroupDto;
import com.otilm.core.attribute.engine.records.ObjectAttributeContent;
import com.otilm.core.attribute.engine.records.ObjectAttributeContentDetail;
import com.otilm.core.attribute.engine.records.ObjectAttributeContentInfo;
import com.otilm.core.attribute.engine.records.ObjectAttributeDefinitionContent;
import com.otilm.core.dao.entity.AttributeContent2Object;
import com.otilm.core.dao.entity.AttributeContentItem;
import com.otilm.core.dao.entity.AttributeDefinition;
import com.otilm.core.dao.entity.AttributeRelation;
import com.otilm.core.dao.repository.AttributeContent2ObjectRepository;
import com.otilm.core.dao.repository.AttributeContentItemRepository;
import com.otilm.core.dao.repository.AttributeDefinitionRepository;
import com.otilm.core.dao.repository.AttributeRelationRepository;
import com.otilm.core.exception.ValidationErrorWithProblemCause;
import com.otilm.core.extension.ExtensionValues;
import com.otilm.core.extension.JerCodec;
import com.otilm.core.model.AttributeDefinitionIdentity;
import com.otilm.core.model.SearchFieldObject;
import com.otilm.core.model.auth.ResourceAction;
import com.otilm.core.oid.OidHandler;
import com.otilm.core.oid.OidRecord;
import com.otilm.core.security.authz.SecurityResourceFilter;
import com.otilm.core.serialization.AttributeContentJson;
import com.otilm.core.serialization.ObjectMapperFactory;
import com.otilm.core.service.writer.AttributeContentItemWriter;
import com.otilm.core.service.writer.AttributeDefinitionWriter;
import com.otilm.core.util.AttributeDefinitionUtils;
import com.otilm.core.util.AuthHelper;
import com.otilm.core.util.ConstraintSchemas;
import com.otilm.core.util.SearchHelper;
import com.otilm.core.util.SecretEncodingVersion;
import com.otilm.core.util.SecretsUtil;
import com.otilm.core.util.StructuredExtensionCodec;
import jakarta.persistence.EntityManager;
import jakarta.persistence.LockModeType;
import jakarta.persistence.PersistenceContext;
import java.time.DateTimeException;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.UUID;
import java.util.function.Function;
import java.util.function.Supplier;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.IntStream;
import org.apache.commons.lang3.StringUtils;
import org.bouncycastle.asn1.x509.Extension;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.function.SingletonSupplier;

@Component
@Transactional
public class AttributeEngine {

    public static final String ATTRIBUTE_DEFINITION_FORCE_UPDATE_LABEL = "<UPDATE_NEEDED>";
    private static final Logger logger = LoggerFactory.getLogger(AttributeEngine.class);
    private static final Pattern UUID_REGEX = Pattern
            .compile("^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$");

    private static final ObjectMapper ATTRIBUTES_OBJECT_MAPPER = ObjectMapperFactory.attributeContent();

    /**
     * The order metadata is written in, so two writes of the same definitions lock them and their new values alike.
     * Name first, then UUID, whatever the scope: a global definition is unique by name, while a global and a
     * connector's own definition can collide on the connector's key, so two writers that disagree on which definitions
     * are global still take them in one order.
     */
    public static final Comparator<MetadataAttribute> METADATA_WRITE_ORDER = Comparator
            .comparing(MetadataAttribute::getName, Comparator.nullsLast(Comparator.<String>naturalOrder()))
            .thenComparing(AttributeEngine::uuidKey, Comparator.nullsLast(Comparator.naturalOrder()));

    /**
     * The order connector and platform definitions are registered in, so two registrations of the same new definitions
     * insert them in one order and the second waits on the first rather than deadlocking.
     */
    static final Comparator<BaseAttribute> DEFINITION_WRITE_ORDER = Comparator
            .comparing(BaseAttribute::getType, Comparator.nullsLast(Comparator.naturalOrder()))
            .thenComparing(AttributeEngine::uuidKey, Comparator.nullsLast(Comparator.naturalOrder()))
            .thenComparing(BaseAttribute::getName, Comparator.nullsLast(Comparator.naturalOrder()));

    /** A UUID as the database compares it, whatever case the caller wrote it in. */
    private static String uuidKey(BaseAttribute attribute) {
        return attribute.getUuid() == null ? null : attribute.getUuid().toLowerCase(Locale.ROOT);
    }

    @PersistenceContext
    private EntityManager entityManager;
    private AttributeDefinitionRepository attributeDefinitionRepository;
    private AttributeRelationRepository attributeRelationRepository;
    private AttributeContentItemRepository attributeContentItemRepository;
    private AttributeContent2ObjectRepository attributeContent2ObjectRepository;
    private AttributeDefinitionWriter attributeDefinitionWriter;
    private AttributeContentItemWriter attributeContentItemWriter;
    private AttributeSearchFieldCatalogue attributeSearchFieldCatalogue;

    private AuthHelper authHelper;

    @Autowired
    public void setAuthHelper(AuthHelper authHelper) {
        this.authHelper = authHelper;
    }

    @Autowired
    public void setAttributeDefinitionRepository(AttributeDefinitionRepository attributeDefinitionRepository) {
        this.attributeDefinitionRepository = attributeDefinitionRepository;
    }

    @Autowired
    public void setAttributeDefinitionWriter(AttributeDefinitionWriter attributeDefinitionWriter) {
        this.attributeDefinitionWriter = attributeDefinitionWriter;
    }

    @Autowired
    public void setAttributeContentItemWriter(AttributeContentItemWriter attributeContentItemWriter) {
        this.attributeContentItemWriter = attributeContentItemWriter;
    }

    @Autowired
    public void setAttributeRelationRepository(AttributeRelationRepository attributeRelationRepository) {
        this.attributeRelationRepository = attributeRelationRepository;
    }

    @Autowired
    public void setAttributeContentRepository(AttributeContentItemRepository attributeContentItemRepository) {
        this.attributeContentItemRepository = attributeContentItemRepository;
    }

    @Autowired
    public void setAttributeContent2ObjectRepository(
            AttributeContent2ObjectRepository attributeContent2ObjectRepository) {
        this.attributeContent2ObjectRepository = attributeContent2ObjectRepository;
    }

    @Autowired
    public void setAttributeSearchFieldCatalogue(AttributeSearchFieldCatalogue attributeSearchFieldCatalogue) {
        this.attributeSearchFieldCatalogue = attributeSearchFieldCatalogue;
    }

    // region Search (Filtering) related methods

    /**
     * The attribute fields of the resource's catalogue that the current caller may read. A custom attribute whose
     * content the caller's permissions withhold is left out, definition and all: its column would be empty, every
     * condition on it would answer as though no object held a value, and offering it discloses a definition the caller
     * may not see.
     */
    public List<SearchFieldDataByGroupDto> getResourceSearchableFields(Resource resource, boolean settable) {
        return searchableFieldGroups(resource, settable,
                readable(attributeSearchFieldCatalogue.fields(resource, settable), customAttributeContentFilterOnce()));
    }

    /**
     * As {@link #getResourceSearchableFields(Resource, boolean)}, but certain to include each attribute field in
     * {@code named} that exists and the caller may read: a request that names a field is answered from a catalogue
     * rebuilt if it lacked one.
     */
    public List<SearchFieldDataByGroupDto> getResourceSearchableFields(Resource resource, boolean settable,
            Collection<NamedField> named) {
        return getResourceSearchableFields(resource, settable, named, customAttributeContentFilterOnce());
    }

    /**
     * As {@link #getResourceSearchableFields(Resource, boolean, Collection)}, narrowed by permissions the caller has
     * already resolved, so a listing that also filters and projects by them resolves them once.
     */
    public List<SearchFieldDataByGroupDto> getResourceSearchableFields(Resource resource, boolean settable,
            Collection<NamedField> named, Supplier<CustomAttributeContentFilter> contentFilterSource) {
        return searchableFieldGroups(resource, settable,
                readable(attributeSearchFieldCatalogue.fieldsNaming(resource, settable, named), contentFilterSource));
    }

    /**
     * The definitions currently registered under each named attribute field in the resource's catalogue, narrowed to
     * the custom definitions the caller may read. A field with none is absent from the map. A definition of the same
     * name and content type that belongs only to another resource is not one of them, so it cannot vouch for a field it
     * does not back here, and neither can one the caller may not read.
     *
     * <p>
     * Read from the definitions rather than the cached catalogue, so a definition deleted or created on another replica
     * is seen at once: an identifier names only an attribute and content type, and these are what tell a definition
     * created later under the same identifier apart from the one a stored view was bound to.
     */
    public Map<NamedField, Set<UUID>> definitionsBehind(Resource resource, Collection<NamedField> named,
            Supplier<CustomAttributeContentFilter> contentFilterSource) {
        Map<String, List<NamedField>> byName = new HashMap<>();
        for (NamedField field : named) {
            if (field.isAttribute()) {
                field
                        .attributeName()
                        .ifPresent(name -> byName.computeIfAbsent(name, n -> new ArrayList<>()).add(field));
            }
        }
        if (byName.isEmpty()) {
            return Map.of();
        }

        Set<AttributeType> types = byName
                .values()
                .stream()
                .flatMap(List::stream)
                .map(field -> field.source().getAttributeType())
                .collect(Collectors.toCollection(() -> EnumSet.noneOf(AttributeType.class)));
        Set<NamedField> wanted = byName.values().stream().flatMap(List::stream).collect(Collectors.toSet());
        Map<NamedField, Set<UUID>> definitions = new HashMap<>();
        for (AttributeDefinitionIdentity identity : attributeDefinitionRepository
                .findIdentitiesOfResource(resource, types, byName.keySet())) {
            if (identity.contentType() == null
                    || identity.type() == AttributeType.CUSTOM && !contentFilterSource.get().permits(identity.uuid())) {
                continue;
            }
            NamedField field = NamedField.ofDefinition(identity.type(), identity.name(), identity.contentType());
            if (wanted.contains(field)) {
                definitions.computeIfAbsent(field, f -> new HashSet<>()).add(identity.uuid());
            }
        }
        return definitions;
    }

    /**
     * The rows the caller's permissions let them read. The cached rows are shared by every caller, so they are narrowed
     * here on each read rather than when loaded; the permissions are resolved only when a custom row is present.
     */
    private static List<SearchFieldObject> readable(List<SearchFieldObject> rows,
            Supplier<CustomAttributeContentFilter> contentFilterSource) {
        return rows
                .stream()
                .filter(row -> row.getAttributeType() != AttributeType.CUSTOM
                        || contentFilterSource.get().permits(row.getDefinitionUuid()))
                .toList();
    }

    private static List<SearchFieldDataByGroupDto> searchableFieldGroups(Resource resource, boolean settable,
            List<SearchFieldObject> rows) {
        final List<SearchFieldDataByGroupDto> groups = new ArrayList<>();
        if (settable) {
            if (!rows.isEmpty()) {
                groups
                        .add(new SearchFieldDataByGroupDto(SearchHelper.prepareSearchForJSON(rows, resource),
                                FilterFieldSource.CUSTOM));
            }
            return groups;
        }
        for (FilterFieldSource source : List
                .of(FilterFieldSource.CUSTOM, FilterFieldSource.DATA, FilterFieldSource.META)) {
            List<SearchFieldObject> ofSource = rows
                    .stream()
                    .filter(row -> row.getAttributeType() == source.getAttributeType())
                    .toList();
            if (!ofSource.isEmpty()) {
                groups
                        .add(new SearchFieldDataByGroupDto(SearchHelper.prepareSearchForJSON(ofSource, resource),
                                source));
            }
        }
        return groups;
    }

    // endregion

    public static List<ResponseAttribute> getResponseAttributesFromBaseAttributes(List<BaseAttribute> attributes) {
        if (attributes == null || attributes.isEmpty()) {
            return List.of();
        }
        return attributes
                .stream()
                .map(attribute -> AttributeVersionHelper
                        .getResponseAttribute(UUID.fromString(attribute.getUuid()), attribute.getName(),
                                getLabelFromAttributeProperties(attribute), attribute.getContent(),
                                getAttributeContentType(attribute), attribute.getType(), attribute.getVersion()))
                .toList();
    }

    private static String getLabelFromAttributeProperties(BaseAttribute attribute) {
        if (attribute.getType() == AttributeType.DATA && ((DataAttribute) attribute).getProperties() != null) {
            return ((DataAttribute) attribute).getProperties().getLabel();
        }
        if (attribute.getType() == AttributeType.CUSTOM && ((CustomAttributeV3) attribute).getProperties() != null) {
            return ((CustomAttributeV3) attribute).getProperties().getLabel();
        }
        return attribute.getName();
    }

    private static AttributeContentType getAttributeContentType(BaseAttribute attribute) {
        if (attribute.getType() == AttributeType.DATA) {
            return ((DataAttribute) attribute).getContentType();
        }
        if (attribute.getType() == AttributeType.CUSTOM) {
            return ((CustomAttributeV3) attribute).getContentType();
        }
        return null;
    }

    public static List<ResponseAttribute> getResponseAttributesFromRequestAttributes(
            List<RequestAttribute> attributes) {
        if (attributes == null || attributes.isEmpty()) {
            return List.of();
        }
        return attributes
                .stream()
                .map(attribute -> AttributeVersionHelper
                        .getResponseAttribute(attribute.getUuid(), attribute.getName(), attribute.getName(),
                                attribute.getContent(), attribute.getContentType(), AttributeType.DATA,
                                attribute.getVersion().getVersion()))
                .toList();
    }

    public List<CustomAttribute> getCustomAttributesByResource(Resource resource,
            SecurityResourceFilter securityResourceFilter) {
        List<AttributeRelation> relations = attributeRelationRepository
                .findByResourceAndAttributeDefinitionTypeAndAttributeDefinitionEnabled(resource, AttributeType.CUSTOM,
                        true);

        // filter definitions that are not allowed for user
        if (securityResourceFilter.areOnlySpecificObjectsAllowed()) {
            return relations
                    .stream()
                    .filter(r -> securityResourceFilter
                            .getAllowedObjects()
                            .contains(r.getAttributeDefinition().getUuid()))
                    .map(AttributeEngine::getCustomAttributeWithDecryptedContentFromRelation)
                    .toList();
        } else {
            return relations
                    .stream()
                    .filter(r -> !securityResourceFilter
                            .getForbiddenObjects()
                            .contains(r.getAttributeDefinition().getUuid()))
                    .map(AttributeEngine::getCustomAttributeWithDecryptedContentFromRelation)
                    .toList();
        }
    }

    private static CustomAttribute getCustomAttributeWithDecryptedContentFromRelation(AttributeRelation r) {
        CustomAttribute attribute = new CustomAttributeV3(
                (CustomAttributeV3) r.getAttributeDefinition().getDefinition());
        if (attribute.getProperties().getProtectionLevel() == ProtectionLevel.ENCRYPTED
                && r.getAttributeDefinition().getEncryptedData() != null) {
            List<String> encryptedDataList = r.getAttributeDefinition().getEncryptedData();
            List<AttributeContent> content = attribute.getContent();
            List<AttributeContent> decryptedData = new ArrayList<>();
            for (int i = 0; i < content.size(); i++) {
                AttributeContent decryptedItem = i < encryptedDataList.size()
                        ? AttributeVersionHelper
                                .decryptContent(content.get(i), 3, attribute.getContentType(), encryptedDataList.get(i))
                        : content.get(i);
                decryptedData.add(decryptedItem);
            }
            attribute.setContent(decryptedData);
        }
        return attribute;
    }

    public DataAttribute getDataAttributeDefinition(UUID connectorUuid, String name) {
        AttributeDefinition definition = selectByNameDeterministic(AttributeType.DATA, connectorUuid, name);
        if (definition != null) {
            return (DataAttribute) definition.getDefinition();
        }
        return null;
    }

    public BaseAttribute getGroupAttributeDefinition(UUID connectorUuid, String name) {
        AttributeDefinition definition = selectByNameDeterministic(AttributeType.GROUP, connectorUuid, name);
        if (definition != null) {
            return definition.getDefinition();
        }
        return null;
    }

    /**
     * NG-callback resolution: resolve the definition the caller actually referenced by its {@code attributeUuid}, not
     * just by name. Two rows can share {@code (type, connector, name)} with both {@code operation == null} but
     * different {@code attributeUuid}/{@code contentType} (the registry-fetch, GROUP-child and callback-ingest paths
     * all write {@code operation == null}), and the legacy Optional name finder would throw
     * {@code IncorrectResultSizeDataAccessException} (500) on them. The UUID-keyed List finder already exists
     * ({@code findByTypeAndConnectorUuidAndAttributeUuidInAndNameIn}) and is the insert/guard key, so an exact
     * {@code (attributeUuid, name)} match is unique by construction.
     */
    public DataAttribute getDataAttributeDefinitionStrict(UUID connectorUuid, UUID attributeUuid, String name) {
        AttributeDefinition definition = findStrictByUuid(AttributeType.DATA, connectorUuid, attributeUuid, name);
        return definition == null ? null : (DataAttribute) definition.getDefinition();
    }

    public BaseAttribute getGroupAttributeDefinitionStrict(UUID connectorUuid, UUID attributeUuid, String name) {
        AttributeDefinition definition = findStrictByUuid(AttributeType.GROUP, connectorUuid, attributeUuid, name);
        return definition == null ? null : definition.getDefinition();
    }

    /**
     * METADATA strict read for NG resolution. The META connector read is UUID-keyed via the Optional finder
     * {@code findByTypeAndConnectorUuidAndAttributeUuidAndName}, which {@code uq_attribute_definition_key} keeps unique
     * for a connector's definitions. Metadata left by deleted connectors, which has no connector and may repeat, is not
     * looked up by this finder.
     */
    public BaseAttribute getMetadataAttributeDefinitionStrict(UUID connectorUuid, UUID attributeUuid, String name) {
        AttributeDefinition definition = attributeDefinitionRepository
                .findByTypeAndConnectorUuidAndAttributeUuidAndName(AttributeType.META, connectorUuid, attributeUuid,
                        name)
                .orElse(null);
        return definition == null ? null : definition.getDefinition();
    }

    private AttributeDefinition findStrictByUuid(AttributeType type, UUID connectorUuid, UUID attributeUuid,
            String name) {
        if (attributeUuid == null) {
            // No UUID discriminator in scope (a definition resolved without a stored uuid). Degrade to the
            // deterministic name-only selection rather than NPE on List.of(null) (which would surface as a 500).
            return selectByNameDeterministic(type, connectorUuid, name);
        }
        if (name == null) {
            // A uuid with no name cannot match the (attributeUuid, name) key; List.of(null) would NPE -> 500.
            return null;
        }
        return attributeDefinitionRepository
                .findByTypeAndConnectorUuidAndAttributeUuidInAndNameIn(type, connectorUuid, List.of(attributeUuid),
                        List.of(name))
                .stream()
                .filter(d -> attributeUuid.equals(d.getAttributeUuid()))
                .findFirst()
                .orElse(null);
    }

    /**
     * Name-only resolution for legacy callers that have no referenced UUID in scope. Uses a List finder plus a
     * deterministic tiebreak so it can never throw {@code IncorrectResultSizeDataAccessException}: prefer the
     * {@code operation == null} (connector/registry-origin) row, else the lexicographically smallest
     * {@code attributeUuid} (a stable tiebreak, not {@code updatedAt} which same-batch ingests share).
     */
    private AttributeDefinition selectByNameDeterministic(AttributeType type, UUID connectorUuid, String name) {
        List<AttributeDefinition> rows = attributeDefinitionRepository
                .findAllByTypeAndConnectorUuidAndName(type, connectorUuid, name);
        if (rows.isEmpty()) {
            return null;
        }
        if (rows.size() == 1) {
            return rows.getFirst();
        }
        return rows
                .stream()
                .min(Comparator
                        .comparingInt((AttributeDefinition d) -> d.getOperation() == null ? 0 : 1)
                        .thenComparing(d -> d.getAttributeUuid() == null ? "" : d.getAttributeUuid().toString()))
                .orElse(null);
    }

    public List<MetadataAttribute> getMetadataAttributesDefinitionContent(ObjectAttributeContentInfo contentInfo) {
        // TODO: use also operation?
        List<ObjectAttributeDefinitionContent> objectDefinitionContents = attributeContent2ObjectRepository
                .getObjectAttributeDefinitionContent(AttributeType.META, contentInfo.connectorUuid(), null,
                        contentInfo.objectType(), contentInfo.objectUuid(), contentInfo.sourceObjectType(),
                        contentInfo.sourceObjectUuid(), contentInfo.objectVersion());

        Map<String, MetadataAttribute> mapping = new HashMap<>();

        for (ObjectAttributeDefinitionContent objectDefinitionContent : objectDefinitionContents) {

            MetadataAttribute definition = (MetadataAttribute) objectDefinitionContent.definition();
            AttributeContent contentItem = decryptedContentItem(objectDefinitionContent.contentItem(),
                    definition.getVersion(), definition.getContentType(), objectDefinitionContent.encryptedContent(),
                    contentContext(definition.getName(), contentInfo.objectType(), contentInfo.objectUuid()));
            if (contentItem.getData() == null) {
                continue;
            }

            String uuid = objectDefinitionContent.uuid().toString();

            MetadataAttribute attribute = mapping.computeIfAbsent(uuid, k -> {
                definition.setContent(new ArrayList<>());
                return definition;
            });

            // Add content (requires raw cast because generics are invariant)
            ((List) attribute.getContent())
                    .add(AttributeVersionHelper
                            .toVersion(contentItem, definition.getVersion(), definition.getContentType()));
        }

        return mapping.values().stream().toList();

    }

    // TODO: make it generic to be used also for DATA attributes and update DTOs accordingly
    public List<MetadataResponseDto> getMappedMetadataContent(ObjectAttributeContentInfo contentInfo) {
        List<ObjectAttributeContentDetail> objectMetadataContents = attributeContent2ObjectRepository
                .getObjectAttributeContentDetail(AttributeType.META, contentInfo.connectorUuid(), null,
                        contentInfo.objectType(), contentInfo.objectUuid(), contentInfo.sourceObjectType(),
                        contentInfo.sourceObjectUuid(), contentInfo.objectVersion());

        Map<UUID, String> connectorMapping = new HashMap<>();
        Map<UUID, Map<Resource, Map<UUID, ResponseMetadata>>> mapping = new HashMap<>();
        for (ObjectAttributeContentDetail objectMetadataContent : objectMetadataContents) {
            AttributeContent contentItem = decryptedContentItem(objectMetadataContent.contentItem(),
                    objectMetadataContent.version(), objectMetadataContent.contentType(),
                    objectMetadataContent.encryptedContent(),
                    contentContext(objectMetadataContent.name(), contentInfo.objectType(), contentInfo.objectUuid()));
            // check in case data is null because of malformed data
            if (contentItem.getData() == null) {
                continue;
            }

            // do we need check for empty content?
            if (!connectorMapping.containsKey(objectMetadataContent.connectorUuid())) {
                // String connectorName = objectMetadataContent.connectorName() != null ?
                // objectMetadataContent.connectorName() : "<No connector>";
                String connectorName = objectMetadataContent.connectorName();
                connectorMapping.put(objectMetadataContent.connectorUuid(), connectorName);
            }
            Map<Resource, Map<UUID, ResponseMetadata>> sourceAttributesContentsMapping = mapping
                    .computeIfAbsent(objectMetadataContent.connectorUuid(), k -> new HashMap<>());
            Map<UUID, ResponseMetadata> sourceAttributesContents = sourceAttributesContentsMapping
                    .computeIfAbsent(objectMetadataContent.sourceObjectType(), k -> new HashMap<>());
            ResponseMetadata metadataResponseAttributeDto = sourceAttributesContents
                    .computeIfAbsent(objectMetadataContent.uuid(),
                            k -> AttributeVersionHelper
                                    .getResponseMetadata(objectMetadataContent.version(), new ArrayList<>(),
                                            objectMetadataContent.uuid(), objectMetadataContent.name(),
                                            objectMetadataContent.label(), objectMetadataContent.type(),
                                            objectMetadataContent.contentType(), new ArrayList<>()));

            AttributeVersionHelper
                    .addResponseMetadataContent(objectMetadataContent.version(), metadataResponseAttributeDto,
                            contentItem);

            if (objectMetadataContent.sourceObjectType() != null) {
                metadataResponseAttributeDto
                        .getSourceObjects()
                        .add(new NameAndUuidDto(objectMetadataContent.sourceObjectUuid().toString(),
                                objectMetadataContent.sourceObjectName()));
            }
        }

        List<MetadataResponseDto> metadataResponses = new ArrayList<>();
        for (var connectorSourceAttributes : mapping.entrySet()) {
            for (var sourceAttributes : connectorSourceAttributes.getValue().entrySet()) {
                var metadataResponseDto = new MetadataResponseDto();
                metadataResponseDto
                        .setConnectorUuid(connectorSourceAttributes.getKey() != null
                                ? connectorSourceAttributes.getKey().toString()
                                : null);
                metadataResponseDto.setConnectorName(connectorMapping.get(connectorSourceAttributes.getKey()));
                metadataResponseDto.setSourceObjectType(sourceAttributes.getKey());
                metadataResponseDto.setItems(sourceAttributes.getValue().values().stream().toList());
                metadataResponses.add(metadataResponseDto);
            }
        }

        return metadataResponses;
    }

    public void updateCustomAttributeResources(UUID uuid, List<Resource> resources) throws NotFoundException {
        AttributeDefinition attributeDefinition = attributeDefinitionRepository
                .findByUuidAndType(uuid, AttributeType.CUSTOM)
                .orElseThrow(() -> new NotFoundException(AttributeDefinition.class, uuid.toString()));
        attributeRelationRepository
                .deleteAll(attributeRelationRepository.findByAttributeDefinitionUuid(attributeDefinition.getUuid()));
        Set<String> differences = resources
                .stream()
                .filter(e -> !Resource.getCustomAttributesResources().contains(e))
                .map(Resource::getCode)
                .collect(Collectors.toSet());
        if (!differences.isEmpty()) {
            throw new ValidationException(ValidationError
                    .create("Unsupported Resources for Custom Attribute binding: "
                            + StringUtils.join(differences, ", ")));
        }

        for (Resource resource : new HashSet<>(resources)) {
            AttributeRelation attributeRelation = new AttributeRelation();
            attributeRelation.setAttributeDefinition(attributeDefinition);
            attributeRelation.setResource(resource);
            attributeRelationRepository.save(attributeRelation);
        }
        attributeSearchFieldCatalogue.evictAll();
    }

    /**
     * Authoring-time validation for platform-owned request-attribute definitions (the platform default set in Settings
     * and RA-profile static sets). Every definition must be a v3 data attribute declaring a {@code fieldMapping} with
     * at least one coherent field: an unmapped definition is never projected into request content (see
     * CertificateRequestAttributeProjector), so in a platform-authored set it can only be dead weight — and nothing
     * downstream re-validates an authored mapping before certificate issue. Default content, when provided, must be
     * well-formed: non-null data, conforming to the declared content type, and satisfying the definition's constraints.
     * Connector-registered attribute sets are validated on the registration path instead and may stay unmapped.
     *
     * @param definitions the authored definitions; {@code null} means "not updating" and is a no-op
     * @throws ValidationException when any definition is malformed; messages are platform-authored and safe to expose
     */
    public static void validateRequestAttributeDefinitions(List<BaseAttribute> definitions) {
        if (definitions == null) {
            return;
        }
        Supplier<Map<String, String>> codeToOidMap = lazyCodeToOidMap();
        for (BaseAttribute definition : definitions) {
            String name = definition == null || definition.getName() == null ? "?" : definition.getName();
            if (!(definition instanceof DataAttributeV3 v3)) {
                throw new ValidationException(
                        "Request attribute definition '%s' must be a v3 data attribute".formatted(name));
            }
            // No explicit type check needed: the DataAttributeV3 constructor pins type = DATA, and the same
            // field is Jackson's polymorphic discriminator, so class and type can never disagree on the wire.
            if (v3.getFieldMapping() == null || v3.getFieldMapping().getFields() == null
                    || v3.getFieldMapping().getFields().isEmpty()) {
                throw new ValidationException(
                        "Request attribute definition '%s' must declare a field mapping with at least one mapped field"
                                .formatted(name));
            }
            try {
                validateAttributeDefinition(v3, null);
                validateFieldMapping(v3, null, codeToOidMap, true);
                validateJsonSchemaDeclarations(v3, null);
            } catch (AttributeException e) {
                // AttributeException messages are authored inside this class — safe to surface.
                ValidationException wrapped = new ValidationException(e.getMessage());
                wrapped.initCause(e);
                throw wrapped;
            }
            validateDefaultContent(v3);
        }
    }

    /**
     * Default content of an authored definition, when present, must be usable at request time: every item carries data,
     * conforms to the declared content type, and satisfies the definition's constraints.
     */
    private static void validateDefaultContent(DataAttributeV3 definition) {
        List<BaseAttributeContentV3<?>> content = definition.getContent();
        if (content == null || content.isEmpty()) {
            return;
        }
        for (BaseAttributeContentV3<?> item : content) {
            if (item == null || item.getData() == null) {
                throw new ValidationException(
                        "Request attribute definition '%s' default content is malformed and does not contain data"
                                .formatted(definition.getName()));
            }
            if (item.getContentType() != definition.getContentType()) {
                throw new ValidationException(
                        "Request attribute definition '%s' default content does not match content type %s"
                                .formatted(definition.getName(), definition.getContentType().getLabel()));
            }
        }
        List<ValidationError> constraintErrors = AttributeDefinitionUtils.validateConstraints(definition, content);
        if (!constraintErrors.isEmpty()) {
            throw new ValidationException("Request attribute definition '%s' default content violates constraints: %s"
                    .formatted(definition.getName(),
                            constraintErrors
                                    .stream()
                                    .map(ValidationError::getErrorDescription)
                                    .collect(Collectors.joining("; "))));
        }
    }

    public AttributeDefinition updateCustomAttributeDefinition(CustomAttributeV3 customAttribute,
            List<Resource> resources) throws AttributeException {
        validateAttributeDefinition(customAttribute, null);

        AttributeDefinition attributeDefinition = attributeDefinitionRepository
                .findByAttributeUuid(UUID.fromString(customAttribute.getUuid()))
                .orElse(null);
        boolean newCustomAttribute = attributeDefinition == null;
        if (newCustomAttribute) {
            attributeDefinition = new AttributeDefinition();
            attributeDefinition.setUuid(UUID.fromString(customAttribute.getUuid()));
            attributeDefinition.setName(customAttribute.getName());
            attributeDefinition.setType(AttributeType.CUSTOM);
            attributeDefinition.setAttributeUuid(attributeDefinition.getUuid());
            attributeDefinition.setContentType(customAttribute.getContentType());
            // Default state of the attribute will always be enabled
            attributeDefinition.setEnabled(true);
        } else {
            if (attributeDefinition.getContentType() != customAttribute.getContentType()) {
                throw new AttributeException(String
                        .format("Custom attribute content type changed to %s while stored attribute definition have content type %s",
                                customAttribute.getContentType().getLabel(),
                                attributeDefinition.getContentType().getLabel()),
                        customAttribute.getUuid(), customAttribute.getName(), customAttribute.getType(), null);
            }
        }

        attributeDefinition.setLabel(customAttribute.getProperties().getLabel());
        attributeDefinition.setRequired(customAttribute.getProperties().isRequired());
        attributeDefinition.setReadOnly(customAttribute.getProperties().isReadOnly());
        attributeDefinition.setVersion(AttributeVersion.V3.getVersion());

        encryptOrDecryptExistingContent(attributeDefinition, customAttribute.getProperties().getProtectionLevel());
        customAttribute
                .setContent(encryptDefaultAttributeContent(customAttribute, attributeDefinition,
                        customAttribute.getProperties().getProtectionLevel()));
        if (customAttribute.getProperties().getProtectionLevel() != ProtectionLevel.ENCRYPTED) {
            attributeDefinition.setEncryptedData(null);
        }

        attributeDefinition.setDefinition(customAttribute);
        attributeDefinition.setProtectionLevel(customAttribute.getProperties().getProtectionLevel());
        attributeDefinition = attributeDefinitionRepository.save(attributeDefinition);

        // save relations
        if (resources != null) {
            if (!newCustomAttribute) {
                attributeDefinition.getRelations().clear();
                attributeRelationRepository.deleteByAttributeDefinitionUuid(attributeDefinition.getUuid());
            }
            if (!resources.isEmpty()) {
                // check for invalid resources
                List<String> invalidResources = resources
                        .stream()
                        .filter(r -> !r.hasCustomAttributes())
                        .map(Resource::getLabel)
                        .toList();
                if (!invalidResources.isEmpty()) {
                    throw new AttributeException(
                            "Unsupported Resources for Custom Attribute: " + StringUtils.join(invalidResources, ", "),
                            customAttribute.getUuid(), customAttribute.getName(), customAttribute.getType(), null);
                }

                for (Resource resource : new HashSet<>(resources)) {
                    AttributeRelation attributeRelation = new AttributeRelation();
                    attributeRelation.setAttributeDefinition(attributeDefinition);
                    attributeRelation.setResource(resource);
                    attributeRelationRepository.save(attributeRelation);
                    attributeDefinition.getRelations().add(attributeRelation);
                }
            }
        }

        attributeSearchFieldCatalogue.evictAll();
        return attributeDefinition;
    }

    private void encryptOrDecryptExistingContent(AttributeDefinition attributeDefinition,
            ProtectionLevel newProtectionLevel) throws AttributeException {
        if (attributeDefinition.getUuid() != null) {
            if (newProtectionLevel == ProtectionLevel.ENCRYPTED
                    && attributeDefinition.getProtectionLevel() != ProtectionLevel.ENCRYPTED) {
                // if changing from NONE to ENCRYPTED, we need to encrypt existing content
                List<AttributeContentItem> contents = attributeContentItemRepository
                        .findByAttributeDefinitionUuid(attributeDefinition.getUuid());
                for (AttributeContentItem contentItem : contents) {
                    String encryptedContent = encryptAttributeContent(attributeDefinition, contentItem.getJson());
                    contentItem.setEncryptedData(encryptedContent);
                    contentItem
                            .setJson(AttributeVersionHelper
                                    .createEncryptedContent(contentItem.getUuid().toString(),
                                            attributeDefinition.getContentType(), attributeDefinition.getVersion()));
                    attributeContentItemRepository.save(contentItem);
                }
            }
            if (newProtectionLevel != ProtectionLevel.ENCRYPTED
                    && attributeDefinition.getProtectionLevel() == ProtectionLevel.ENCRYPTED) {
                // if changing from ENCRYPTED to NONE, we need to decrypt existing content. Encrypted values are stored
                // once per object, so rows decrypting alike fold onto the value's one plaintext row. Rows are read as
                // values and written with statements: held in the session, each statement would walk them all again.
                Set<UUID> survivors = new HashSet<>();
                for (AttributeContentItemRepository.StoredValue encrypted : attributeContentItemRepository
                        .findByAttributeDefinitionUuidAndEncryptedDataIsNotNullOrderByUuid(
                                attributeDefinition.getUuid())) {
                    AttributeContent plaintext = AttributeVersionHelper
                            .decryptContent(encrypted.getJson(), attributeDefinition.getVersion(),
                                    attributeDefinition.getContentType(), encrypted.getEncryptedData());
                    UUID existing = attributeContentItemRepository
                            .findPlaintextUuid(attributeDefinition.getUuid(), AttributeContentJson.render(plaintext));
                    if (existing == null) {
                        attributeContentItemWriter.storePlaintext(encrypted.getUuid(), plaintext);
                    } else if (!existing.equals(encrypted.getUuid())) {
                        // equal when a concurrent switch already stored this very row as plaintext
                        attributeContentItemWriter.foldInto(encrypted.getUuid(), existing);
                        survivors.add(existing);
                    }
                }
                // Once per surviving row, after every fold into it, rather than over its growing mappings per fold.
                survivors.forEach(attributeContentItemWriter::dropRepeatedMappings);
            }
        }
    }

    /**
     * Moves the definition's stored content up to the schema version its connector now declares, so that content is
     * still read in its definition's version after a connector promotes the attribute. Plaintext rows are rewritten in
     * place in one statement, which keeps their mappings and scales with the number of values. A row whose new value
     * the definition already stores is folded into that value's row instead. An encrypted row converts only its
     * placeholder.
     */
    private void convertStoredContentVersion(AttributeDefinition attributeDefinition, int version) {
        if (attributeDefinition.getUuid() == null || attributeDefinition.getVersion() >= version) {
            return;
        }
        logger
                .info("Converting stored content of {} attribute {} with UUID {} of connector {} from version {} to {}",
                        attributeDefinition.getType().getLabel(), attributeDefinition.getName(),
                        attributeDefinition.getAttributeUuid(), attributeDefinition.getConnectorUuid(),
                        attributeDefinition.getVersion(), version);
        Map<UUID, AttributeContent> plaintext = new LinkedHashMap<>();
        for (AttributeContentItemRepository.StoredValue stored : attributeContentItemRepository
                .findByAttributeDefinitionUuidOrderByUuid(attributeDefinition.getUuid())) {
            AttributeContent converted = AttributeVersionHelper
                    .toVersion(stored.getJson(), version, attributeDefinition.getContentType());
            if (converted == stored.getJson()) {
                continue;
            }
            if (stored.getEncryptedData() != null) {
                attributeContentItemWriter.replaceEncryptedPlaceholder(stored.getUuid(), converted);
            } else {
                plaintext.put(stored.getUuid(), converted);
            }
        }
        int rewritten = attributeContentItemWriter.rewritePlaintext(plaintext);
        if (rewritten < plaintext.size()) {
            foldUnconvertedRows(attributeDefinition, version);
        }
    }

    /**
     * Folds each plaintext row still in the older version into the row holding its value in the new version. New values
     * are stored in the order writes of the definition's content store them, so a promotion and a write storing the
     * same new values wait on each other instead of each holding one the other needs.
     */
    private void foldUnconvertedRows(AttributeDefinition attributeDefinition, int version) {
        List<ConvertedValue> unconverted = new ArrayList<>();
        for (AttributeContentItemRepository.StoredValue stored : attributeContentItemRepository
                .findByAttributeDefinitionUuidOrderByUuid(attributeDefinition.getUuid())) {
            AttributeContent converted = AttributeVersionHelper
                    .toVersion(stored.getJson(), version, attributeDefinition.getContentType());
            if (converted != stored.getJson() && stored.getEncryptedData() == null) {
                unconverted.add(new ConvertedValue(stored.getUuid(), converted));
            }
        }
        unconverted.sort(Comparator.comparing(value -> AttributeContentJson.canonical(value.converted())));
        Set<UUID> survivors = new HashSet<>();
        for (ConvertedValue value : unconverted) {
            attributeContentItemWriter.insertIfAbsent(attributeDefinition.getUuid(), value.converted());
            UUID convertedUuid = attributeContentItemRepository
                    .findPlaintextUuid(attributeDefinition.getUuid(), AttributeContentJson.render(value.converted()));
            attributeContentItemWriter.foldInto(value.storedUuid(), convertedUuid);
            survivors.add(convertedUuid);
        }
        survivors.forEach(attributeContentItemWriter::dropRepeatedMappings);
    }

    private record ConvertedValue(UUID storedUuid, AttributeContent converted) {
    }

    /**
     * Content stored in a newer schema version cannot be read in an older one, so a data definition never moves back.
     */
    private static void refuseVersionDowngrade(AttributeDefinition attributeDefinition, DataAttribute dataAttribute,
            UUID connectorUuid) throws AttributeException {
        if (dataAttribute.getVersion() < attributeDefinition.getVersion()) {
            throw new AttributeException(String
                    .format("Connector attribute version changed to %d while stored attribute definition has version %d",
                            dataAttribute.getVersion(), attributeDefinition.getVersion()),
                    dataAttribute.getUuid(), dataAttribute.getName(), dataAttribute.getType(),
                    connectorUuid == null ? null : connectorUuid.toString());
        }
    }

    /** Content sent in an older schema version than its definition's, moved up to the definition's version. */
    private static List<AttributeContent> inDefinitionVersion(AttributeDefinition attributeDefinition,
            List<? extends AttributeContent> contentItems) {
        return contentItems
                .stream()
                .map(item -> AttributeVersionHelper
                        .toVersion(item, attributeDefinition.getVersion(), attributeDefinition.getContentType()))
                .toList();
    }

    private static List<AttributeContent> encryptDefaultAttributeContent(BaseAttribute baseAttribute,
            AttributeDefinition attributeDefinition, ProtectionLevel protectionLevel) throws AttributeException {
        if (protectionLevel == ProtectionLevel.ENCRYPTED && baseAttribute.getContent() != null) {
            List<String> encryptedContents = new ArrayList<>();
            for (AttributeContent contentItem : (List<AttributeContent>) baseAttribute.getContent()) {
                encryptedContents.add(encryptAttributeContent(attributeDefinition, contentItem));
            }
            attributeDefinition.setEncryptedData(encryptedContents);
            return encryptedContentPlaceholders(baseAttribute, attributeDefinition);
        } else {
            return baseAttribute.getContent();
        }
    }

    /** The placeholders a definition stores, and hands back to its caller, in place of encrypted default content. */
    private static List<AttributeContent> encryptedContentPlaceholders(BaseAttribute baseAttribute,
            AttributeDefinition attributeDefinition) {
        List<AttributeContent> placeholders = new ArrayList<>();
        for (AttributeContent contentItem : (List<AttributeContent>) baseAttribute.getContent()) {
            placeholders
                    .add(AttributeVersionHelper
                            .createEncryptedContent(contentItem.getReference(), attributeDefinition.getContentType(),
                                    attributeDefinition.getVersion()));
        }
        return placeholders;
    }

    public void validateUpdateDataAttributes(UUID connectorUuid, String operation,
            List<? extends BaseAttribute> attributes, List<RequestAttribute> requestAttributes)
            throws AttributeException {
        updateDataAttributeDefinitions(connectorUuid, operation, attributes);
        validateDataAttributesContent(connectorUuid, operation, attributes, requestAttributes);
    }

    /** Checks the values a connector reports about the objects it holds. */
    public ReportedValuesChecker reportedValuesChecker(UUID connectorUuid) {
        return new ReportedValuesChecker(connectorUuid);
    }

    /**
     * Keeps the first reported value of each definition when the stored definition accepts it, and reads each
     * definition once.
     */
    public final class ReportedValuesChecker {

        private final UUID connectorUuid;
        private final Map<DefinitionReference, Optional<AttributeDefinition>> definitions = new HashMap<>();

        private ReportedValuesChecker(UUID connectorUuid) {
            this.connectorUuid = connectorUuid;
        }

        public List<RequestAttribute> wellFormed(List<RequestAttribute> values) {
            List<RequestAttribute> wellFormed = new ArrayList<>();
            Set<UUID> definitionsWithAValue = new HashSet<>();
            for (RequestAttribute value : values) {
                Optional<AttributeDefinition> definition = definitions
                        .computeIfAbsent(DefinitionReference.of(value),
                                reference -> findDataAttributeDefinition(connectorUuid, value));
                if (definition.isEmpty()) {
                    logger
                            .warn("Reported value of attribute {} is dropped: it identifies no stored definition",
                                    value.getName());
                } else if (isWellFormed(definition.get(), value)
                        && firstOfItsDefinition(definitionsWithAValue, definition.get(), value)) {
                    wellFormed.add(value);
                }
            }
            return wellFormed;
        }

        private static boolean isWellFormed(AttributeDefinition definition, RequestAttribute value) {
            try {
                requireWellFormed(definition, value);
                return true;
            } catch (AttributeException e) {
                logger.warn("Reported value of attribute {} is dropped: {}", value.getName(), e.getMessage());
                return false;
            }
        }

        /** A later value of the same definition would show on the object as a second value. */
        private static boolean firstOfItsDefinition(Set<UUID> definitionsWithAValue, AttributeDefinition definition,
                RequestAttribute value) {
            if (definitionsWithAValue.add(definition.getUuid())) {
                return true;
            }
            logger
                    .warn("Reported value of attribute {} is dropped: an earlier value of its definition is kept",
                            value.getName());
            return false;
        }
    }

    private record DefinitionReference(UUID uuid, String name) {

        static DefinitionReference of(RequestAttribute value) {
            return new DefinitionReference(value.getUuid(), value.getName());
        }
    }

    private static void requireWellFormed(AttributeDefinition definition, RequestAttribute value)
            throws AttributeException {
        String connectorUuidStr = definition.getConnectorUuid() == null
                ? null
                : definition.getConnectorUuid().toString();
        if (value.getVersion() == null || value.getVersion().getVersion() != definition.getVersion()) {
            throw new AttributeException("Attribute content is in another version than its definition",
                    definition.getUuid().toString(), definition.getName(), definition.getType(), connectorUuidStr);
        }
        List<? extends AttributeContent> content = Objects.requireNonNullElse(value.getContent(), List.of());
        for (AttributeContent item : content) {
            if (item == null || item.getData() == null) {
                throw new AttributeException("Attribute content is malformed and does not contain data",
                        definition.getUuid().toString(), definition.getName(), definition.getType(), connectorUuidStr);
            }
            requireContentTypeOfDefinition(definition, item, connectorUuidStr);
            validateContentData(definition, item, connectorUuidStr);
        }
    }

    /**
     * A v3 item must declare its definition's content type. A v2 item is checked by converting it to the definition's
     * content class instead.
     */
    private static void requireContentTypeOfDefinition(AttributeDefinition definition, AttributeContent item,
            String connectorUuidStr) throws AttributeException {
        if (item.getContentType() == null) {
            validateConvertingContentItemsToClasses(definition, item, connectorUuidStr);
        } else if (item.getContentType() != definition.getContentType()) {
            throw new AttributeException(
                    "Wrong content for attribute of content type " + definition.getContentType().getLabel(),
                    definition.getUuid().toString(), definition.getName(), definition.getType(), connectorUuidStr);
        }
    }

    /**
     * Stores the values a connector reports about an object it holds, in place of the object's data attribute content.
     * They are stored as reported, so they must come from a {@link ReportedValuesChecker}.
     */
    @Transactional(rollbackFor = AttributeException.class)
    public void updateObjectReportedDataAttributesContent(ObjectAttributeContentInfo info,
            List<RequestAttribute> values) throws AttributeException {
        deleteOperationObjectAttributesContent(AttributeType.DATA, info);
        for (var write : inDefinitionOrder(reportedContentWrites(info, values))) {
            storeUnvalidatedObjectAttributeContent(write.definition(), info,
                    write.content() == null ? null : inDefinitionVersion(write.definition(), write.content()));
        }
    }

    /** Skips a value whose definition was removed after the check, so the object is stored without it. */
    private List<ContentWrite> reportedContentWrites(ObjectAttributeContentInfo info, List<RequestAttribute> values) {
        List<ContentWrite> writes = new ArrayList<>();
        for (RequestAttribute value : values) {
            Optional<AttributeDefinition> definition = findDataAttributeDefinition(info.connectorUuid(), value);
            if (definition.isPresent()) {
                writes.add(new ContentWrite(definition.get(), value.getContent()));
            } else {
                logger
                        .warn("Reported value of attribute {} is dropped: its definition was removed meanwhile",
                                value.getName());
            }
        }
        return writes;
    }

    private void validateDataAttributesContent(UUID connectorUuid, String operation,
            List<? extends BaseAttribute> attributes, List<RequestAttribute> requestAttributes)
            throws ValidationException {
        logger.debug("Validating data attributes: {}", attributes);
        if (attributes == null) {
            attributes = new ArrayList<>();
        }

        // alternative is to load all definitions by connector UUID and operation
        // TODO: what to do with orphaned (old) definitions from connector that were replaced and would be still
        // validated and asked to be filled?
        List<UUID> attributeUuids = attributes
                .stream()
                .filter(a -> a.getType() == AttributeType.DATA)
                .map(a -> UUID.fromString(a.getUuid()))
                .toList();
        List<String> attributeNames = attributes
                .stream()
                .filter(a -> a.getType() == AttributeType.DATA)
                .map(BaseAttribute::getName)
                .toList();
        Map<String, AttributeDefinition> definitionsMapping = attributeDefinitionRepository
                .findByTypeAndConnectorUuidAndAttributeUuidInAndNameIn(AttributeType.DATA, connectorUuid,
                        attributeUuids, attributeNames)
                .stream()
                .collect(Collectors.toMap(AttributeDefinition::getName, d -> d));

        List<RequestAttribute> matchedRequestAttributes = new ArrayList<>();
        List<ValidationError> errors = new ArrayList<>();
        for (RequestAttribute requestAttribute : requestAttributes) {
            if (resolveDataAttributeDefinition(connectorUuid, operation, definitionsMapping, requestAttribute)) {
                matchedRequestAttributes.add(requestAttribute);
            } else {
                errors.add(dataAttributeMatchError(connectorUuid, requestAttribute));
            }
        }

        // no attributes to validate
        if (definitionsMapping.isEmpty() && requestAttributes.isEmpty()) {
            return;
        }

        // JSON extension values first: validateAttributesContent removes each matched definition from the
        // mapping as it goes (it uses the leftovers to find missing required attributes), so running after it
        // would see no definition for any attribute that actually carried content.
        errors.addAll(validateVersionsMatch(definitionsMapping, matchedRequestAttributes));
        errors.addAll(validateJsonExtensionValues(definitionsMapping, matchedRequestAttributes));
        errors.addAll(validateAttributesContent(definitionsMapping, matchedRequestAttributes));
        if (!errors.isEmpty()) {
            throw new ValidationException(errors);
        }
    }

    /**
     * Whether the request attribute identifies a data attribute definition, which is then in the name-keyed mapping. A
     * same-named definition it does not identify leaves the mapping, so it is not also reported as missing.
     */
    private boolean resolveDataAttributeDefinition(UUID connectorUuid, String operation,
            Map<String, AttributeDefinition> definitionsMapping, RequestAttribute requestAttribute) {
        AttributeDefinition mapped = definitionsMapping.get(requestAttribute.getName());
        if (mapped != null) {
            boolean identified = mapped.getAttributeUuid().equals(requestAttribute.getUuid());
            if (!identified) {
                definitionsMapping.remove(requestAttribute.getName());
            }
            return identified;
        }
        Optional<AttributeDefinition> found = findDataAttributeDefinition(connectorUuid, requestAttribute);
        found.ifPresent(definition -> {
            claimUnknownOperation(definition, operation);
            definitionsMapping.put(requestAttribute.getName(), definition);
        });
        return found.isPresent();
    }

    /** The definition a data attribute identifies: the one with its uuid, whose name agrees. */
    private Optional<AttributeDefinition> findDataAttributeDefinition(UUID connectorUuid,
            RequestAttribute requestAttribute) {
        if (requestAttribute.getUuid() == null) {
            return Optional.empty();
        }
        return attributeDefinitionRepository
                .findByTypeAndConnectorUuidAndAttributeUuidAndName(AttributeType.DATA, connectorUuid,
                        requestAttribute.getUuid(), requestAttribute.getName());
    }

    /** Why a data attribute identifies no definition, naming the attribute. */
    private ValidationError dataAttributeMatchError(UUID connectorUuid, RequestAttribute requestAttribute) {
        String name = requestAttribute.getName();
        if (requestAttribute.getUuid() == null) {
            return ValidationErrorWithProblemCause
                    .naming(name, "Attribute {} has no uuid; provide the uuid of the attribute", name);
        }
        boolean nameKnown = !attributeDefinitionRepository
                .findAllByTypeAndConnectorUuidAndName(AttributeType.DATA, connectorUuid, name)
                .isEmpty();
        if (nameKnown) {
            return ValidationErrorWithProblemCause
                    .naming(name, "Attribute {} is sent with uuid {}, which is not the uuid of its definition", name,
                            requestAttribute.getUuid());
        }
        return ValidationErrorWithProblemCause
                .naming(name, "Content for attribute {} is provided but definition is not found", name);
    }

    private AttributeDefinition requireDataAttributeDefinition(UUID connectorUuid, RequestAttribute requestAttribute) {
        return findDataAttributeDefinition(connectorUuid, requestAttribute)
                .orElseThrow(() -> new ValidationException(dataAttributeMatchError(connectorUuid, requestAttribute)));
    }

    /**
     * Checks a definition's JSON Schema constraint and its declared default content at registration, so a broken schema
     * or an example value its own mapping rejects fails at save.
     *
     * <p>
     * A registry schema and a constraint that no value can satisfy together are not detectable in general.
     */
    static void validateJsonSchemaDeclarations(DataAttributeV3 attribute, String connectorUuidStr)
            throws AttributeException {
        if (attribute.getConstraints() != null) {
            for (BaseAttributeConstraint<?> constraint : attribute.getConstraints()) {
                if (constraint.getType() != AttributeConstraintType.JSON_SCHEMA) {
                    continue;
                }
                try {
                    ConstraintSchemas.requireValidSchema((String) constraint.getData());
                } catch (ValidationException e) {
                    throw new AttributeException(
                            "JSON Schema constraint of attribute '%s': %s"
                                    .formatted(attribute.getName(), e.getMessage()),
                            attribute.getUuid(), attribute.getName(), attribute.getType(), connectorUuidStr);
                }
            }
        }
        if (attribute.getContent() == null || attribute.getContent().isEmpty()) {
            return;
        }
        RequestAttributeV3 declaredContent = new RequestAttributeV3(UUID.fromString(attribute.getUuid()),
                attribute.getName(), attribute.getContentType(), attribute.getContent());
        List<ValidationError> errors = validateJsonExtensionValues(attribute, declaredContent);
        if (!errors.isEmpty()) {
            String joined = errors.stream().map(ValidationError::getErrorDescription).collect(Collectors.joining("; "));
            throw new AttributeException(joined, attribute.getUuid(), attribute.getName(), attribute.getType(),
                    connectorUuidStr);
        }
    }

    /**
     * The ASN.1-type layer for values of DER-encoded extension mappings. The constraint layer is not here: it already
     * runs with the other constraint types in the general content validation above. An OID whose module is registered
     * holds its values to that type; one nobody has described takes DER as bytes, which nothing here can check.
     */
    private static List<ValidationError> validateJsonExtensionValues(
            Map<String, AttributeDefinition> definitionsMapping, List<RequestAttribute> requestAttributes) {
        List<ValidationError> errors = new ArrayList<>();
        for (RequestAttribute requestAttribute : requestAttributes) {
            AttributeDefinition definition = definitionsMapping.get(requestAttribute.getName());
            if (definition == null || !(definition.getDefinition() instanceof DataAttributeV3 v3)) {
                continue;
            }
            validateJsonExtensionValues(v3, requestAttribute)
                    .stream()
                    .map(error -> ValidationErrorWithProblemCause
                            .naming(v3.getName(), "{}", error.getErrorDescription()))
                    .forEach(errors::add);
        }
        return errors;
    }

    /**
     * The ASN.1-type layer for one definition's submitted values. Package-private so it can be driven directly in a
     * unit test; the map-based caller above is what production goes through.
     */
    static List<ValidationError> validateJsonExtensionValues(DataAttributeV3 definition,
            RequestAttribute requestAttribute) {
        List<ValidationError> errors = new ArrayList<>();
        List<String> extensionOids = derExtensionOids(definition);
        List<?> content = requestAttribute.getContent();
        if (extensionOids.isEmpty() || content == null) {
            return errors;
        }
        String label = definition.getProperties() != null && definition.getProperties().getLabel() != null
                ? definition.getProperties().getLabel()
                : definition.getName();
        for (Object item : content) {
            if (!(item instanceof AttributeContent attributeContent)
                    || !(attributeContent.getData() instanceof String value)) {
                continue;
            }
            checkExtensionValue(value, extensionOids, label, errors);
        }
        return errors;
    }

    /**
     * Checks one submitted value against each OID the definition maps. An OID whose ASN.1 module is registered holds
     * its value to that type; an OID nobody has described takes DER as bytes, which the renderer decodes and nothing
     * here can say more about.
     */
    private static void checkExtensionValue(String value, List<String> extensionOids, String label,
            List<ValidationError> errors) {
        JsonNode written;
        try {
            written = JerCodec.tryParse(value).orElse(null);
        } catch (ValidationException e) {
            errors.add(ValidationError.create("Extension value of attribute {}: {}", label, e.getMessage()));
            return;
        }
        if (written == null) {
            return;
        }
        for (String extensionOid : extensionOids) {
            checkWrittenValue(written, extensionOid, label, errors);
        }
    }

    /** One written value against one mapped OID; the first reason it cannot be accepted is the one reported. */
    private static void checkWrittenValue(JsonNode written, String extensionOid, String label,
            List<ValidationError> errors) {
        String structuredTarget = StructuredExtensionCodec.structuredTargetName(extensionOid);
        if (structuredTarget != null) {
            // Authoring a new opaque mapping for these OIDs is already refused; a legacy one must not gain
            // a second, weaker way in. The typed target takes its values from a closed vocabulary, so it
            // cannot express a malformed one.
            errors
                    .add(ValidationError
                            .create("Extension value of attribute {} cannot be written here: extension {} has the {} mapping target, which is the only way to set it",
                                    label, extensionOid, structuredTarget));
            return;
        }
        try {
            ExtensionValues.encode(extensionOid, written);
        } catch (ValidationException e) {
            errors.add(ValidationError.create("Extension value of attribute {}: {}", label, e.getMessage()));
        }
    }

    /** The DER-encoded extension OIDs a definition maps, resolved against the registry cache. */
    private static List<String> derExtensionOids(DataAttributeV3 definition) {
        if (definition.getFieldMapping() == null || definition.getFieldMapping().getFields() == null) {
            return List.of();
        }
        Map<String, OidRecord> registry = OidHandler.getOidCache(OidCategory.CERTIFICATE_EXTENSION);
        List<String> oids = new ArrayList<>();
        for (MappedField field : definition.getFieldMapping().getFields()) {
            if (!(field instanceof ExtensionMappedField ext) || ext.getExtensionOid() == null) {
                continue;
            }
            OidRecord entry = registry == null ? null : registry.get(ext.getExtensionOid());
            ExtensionValueEncoding encoding = entry != null
                    ? entry.valueEncoding()
                    : systemExtensionEncoding(ext.getExtensionOid());
            // A null encoding means DER — the renderer's contract default — so a legacy row created before
            // value_encoding was populated must be validated here rather than fail later at CSR rendering.
            if (encoding == null || encoding == ExtensionValueEncoding.DER) {
                oids.add(ext.getExtensionOid());
            }
        }
        return oids;
    }

    private static ExtensionValueEncoding systemExtensionEncoding(String oid) {
        SystemOid systemOid = SystemOid.fromOID(oid);
        return systemOid == null ? null : systemOid.getValueEncoding();
    }

    public void updateDataAttributeDefinitions(UUID connectorUuid, String operation,
            List<? extends BaseAttribute> attributes) throws AttributeException {
        if (attributes == null) {
            return;
        }
        Supplier<Map<String, String>> codeToOidMap = lazyCodeToOidMap();
        for (BaseAttribute attribute : attributes.stream().sorted(DEFINITION_WRITE_ORDER).toList()) {
            if (attribute.getType() == AttributeType.DATA) {
                updateDataAttributeDefinition(connectorUuid, operation, (DataAttribute) attribute, codeToOidMap);
            }
            if (attribute.getType() == AttributeType.GROUP) {
                updateGroupAttributeDefinition(connectorUuid, attribute);
            }
        }
    }

    public void updateAttributeDefinitionsWithCallback(UUID connectorUuid, List<? extends BaseAttribute> attributes)
            throws AttributeException {
        Supplier<Map<String, String>> codeToOidMap = lazyCodeToOidMap();
        for (BaseAttribute attribute : attributes.stream().sorted(DEFINITION_WRITE_ORDER).toList()) {
            if (attribute.getType() == AttributeType.GROUP) {
                updateGroupAttributeDefinition(connectorUuid, attribute);
            }
            if (attribute.getType() == AttributeType.DATA
                    && ((DataAttribute) attribute).getAttributeCallback() != null) {
                updateDataAttributeDefinition(connectorUuid, null, (DataAttribute) attribute, codeToOidMap);
            }
        }
    }

    private void updateGroupAttributeDefinition(UUID connectorUuid, BaseAttribute attribute) throws AttributeException {
        validateAttributeDefinition(attribute, connectorUuid);
        Supplier<Optional<AttributeDefinition>> lookup = () -> attributeDefinitionRepository
                .findByTypeAndConnectorUuidAndAttributeUuidAndName(AttributeType.GROUP, connectorUuid,
                        UUID.fromString(attribute.getUuid()), attribute.getName());
        AttributeDefinition attributeDefinition = lookup.get().orElse(null);
        if (attributeDefinition == null) {
            attributeDefinition = registerNew(newGroupDefinition(connectorUuid, attribute), lookup);
        }
        replaceDefinitionIfChanged(attributeDefinition, attribute);
        attributeDefinitionRepository.save(attributeDefinition);
    }

    private void updateDataAttributeDefinition(UUID connectorUuid, String operation, DataAttribute dataAttribute,
            Supplier<Map<String, String>> codeToOidMap) throws AttributeException {
        validateAttributeDefinition(dataAttribute, connectorUuid);
        if (dataAttribute instanceof DataAttributeV3 v3) {
            validateJsonSchemaDeclarations(v3, connectorUuid != null ? connectorUuid.toString() : null);
        }
        if (dataAttribute instanceof DataAttributeV3 v3 && v3.getFieldMapping() != null) {
            // A fieldMapping declares projection intent; a malformed one is an authoring error whatever
            // operation the definition registers under (issuance definitions register with operation=null),
            // so validity is intrinsic to the definition and not gated on the operation. An opaque mapping on a
            // structured extension is refused only when authored; a stored or connector-declared one is tolerated
            // here so definitions saved before the typed targets existed keep registering.
            validateFieldMapping(v3, connectorUuid != null ? connectorUuid.toString() : null, codeToOidMap, false);
        }

        // find by connector uuid and name only because attribute uuid could be generated when data attribute was
        // migrated from RequestAttribute
        Supplier<Optional<AttributeDefinition>> lookup = () -> attributeDefinitionRepository
                .findByTypeAndConnectorUuidAndAttributeUuidAndName(AttributeType.DATA, connectorUuid,
                        UUID.fromString(dataAttribute.getUuid()), dataAttribute.getName());
        AttributeDefinition attributeDefinition = lookup.get().orElse(null);
        if (attributeDefinition == null) {
            logger
                    .debug("Registering new data attribute with UUID {} and name {} for connector {}",
                            dataAttribute.getUuid(), dataAttribute.getName(), connectorUuid);
            attributeDefinition = registerNew(newDataDefinition(connectorUuid, operation, dataAttribute), lookup);
        }
        lockUnlessUnchanged(attributeDefinition, dataAttribute, operation);
        // update definition when it was migrated from RequestAttribute
        if (attributeDefinition.getLabel().isEmpty() && attributeDefinition
                .getDefinition()
                .getDescription()
                .equals(ATTRIBUTE_DEFINITION_FORCE_UPDATE_LABEL)) {
            attributeDefinition.setContentType(dataAttribute.getContentType());
            attributeDefinition.setAttributeUuid(UUID.fromString(dataAttribute.getUuid()));
        }
        // check for change of content type
        else if (attributeDefinition.getContentType() != dataAttribute.getContentType()) {
            throw new AttributeException(String
                    .format("Connector attribute content type changed to %s while stored attribute definition have content type %s",
                            dataAttribute.getContentType().getLabel(), attributeDefinition.getContentType().getLabel()),
                    dataAttribute.getUuid(), dataAttribute.getName(), dataAttribute.getType(),
                    connectorUuid == null ? null : connectorUuid.toString());
        }
        refuseVersionDowngrade(attributeDefinition, dataAttribute, connectorUuid);
        claimUnknownOperation(attributeDefinition, operation);

        convertStoredContentVersion(attributeDefinition, dataAttribute.getVersion());
        attributeDefinition.setVersion(dataAttribute.getVersion());
        attributeDefinition.setLabel(dataAttribute.getProperties().getLabel());
        attributeDefinition.setRequired(dataAttribute.getProperties().isRequired());
        attributeDefinition.setReadOnly(dataAttribute.getProperties().isReadOnly());

        ProtectionLevel protectionLevel = dataAttribute.getProperties().getProtectionLevel();
        encryptOrDecryptExistingContent(attributeDefinition, protectionLevel);
        attributeDefinition.setProtectionLevel(protectionLevel);

        // Persist the definition without extensible-list options, but do NOT strip them from the
        // caller's attribute: a listing endpoint returns that same object and the UI needs the
        // options as suggestions. (Secret containment on callback responses is handled separately.)
        if (!Boolean.TRUE.equals(attributeDefinition.isReadOnly())
                && dataAttribute.getProperties().isExtensibleList()) {
            replaceDefinitionIfChanged(attributeDefinition, copyWithoutContent(dataAttribute));
        } else if (storedDefinitionMatches(attributeDefinition, dataAttribute)) {
            // The caller still gets placeholders in place of encrypted default content, as when it is written.
            if (protectionLevel == ProtectionLevel.ENCRYPTED && dataAttribute.getContent() != null) {
                dataAttribute.setContent(encryptedContentPlaceholders(dataAttribute, attributeDefinition));
            }
        } else {
            dataAttribute
                    .setContent(encryptDefaultAttributeContent(dataAttribute, attributeDefinition, protectionLevel));
            attributeDefinition.setDefinition(dataAttribute);
        }
        attributeDefinitionRepository.save(attributeDefinition);
    }

    /**
     * Connectors declare the same definitions on every use, such as the issue attributes on every issuance. A new
     * instance always differs from the stored one by {@code equals}, so replacing an unchanged definition would write
     * the row each time.
     */
    private static void replaceDefinitionIfChanged(AttributeDefinition attributeDefinition, BaseAttribute candidate) {
        if (!AttributeDefinitionValues.sameValue(attributeDefinition.getDefinition(), candidate)) {
            attributeDefinition.setDefinition(candidate);
        }
    }

    /**
     * Returns whether the row stores the definition the connector sent. Encrypted default content is compared by the
     * text it is encrypted from, as the ciphertext differs on every encryption, and a value decrypted into a typed one
     * need not render as the connector sent it, like a date with milliseconds or a decimal beyond float precision. The
     * rest of the definition is compared with the placeholders the row stores in place of that content.
     */
    private static boolean storedDefinitionMatches(AttributeDefinition attributeDefinition, DataAttribute dataAttribute)
            throws AttributeException {
        if (attributeDefinition.getProtectionLevel() != ProtectionLevel.ENCRYPTED
                || dataAttribute.getContent() == null) {
            return AttributeDefinitionValues.sameValue(attributeDefinition.getDefinition(), dataAttribute);
        }
        Optional<List<String>> storedPlaintexts = decryptedDefaultContent(attributeDefinition);
        List<String> sentPlaintexts = plaintextsOf(dataAttribute, attributeDefinition);
        if (storedPlaintexts.isEmpty() || !storedPlaintexts.get().equals(sentPlaintexts)) {
            return false;
        }
        DataAttribute sentWithPlaceholders = copyWithoutContent(dataAttribute);
        sentWithPlaceholders.setContent(encryptedContentPlaceholders(dataAttribute, attributeDefinition));
        return AttributeDefinitionValues.sameValue(attributeDefinition.getDefinition(), sentWithPlaceholders);
    }

    /**
     * Returns the text each stored default content item was encrypted from. A missing entry, or one that does not
     * decrypt, such as after a key change, returns nothing, so the definition counts as changed and is written again.
     */
    private static Optional<List<String>> decryptedDefaultContent(AttributeDefinition attributeDefinition) {
        List<String> encryptedData = attributeDefinition.getEncryptedData();
        if (encryptedData == null || encryptedData.stream().anyMatch(Objects::isNull)) {
            return Optional.empty();
        }
        List<String> plaintexts = new ArrayList<>();
        for (String ciphertext : encryptedData) {
            try {
                plaintexts.add(SecretsUtil.decodeAndDecryptSecretString(ciphertext, SecretEncodingVersion.V1));
            } catch (IllegalArgumentException | IllegalStateException e) {
                logger
                        .debug("Default content of attribute definition {} does not decrypt; writing the definition",
                                attributeDefinition.getName(), e);
                return Optional.empty();
            }
        }
        return Optional.of(plaintexts);
    }

    private static List<String> plaintextsOf(BaseAttribute baseAttribute, AttributeDefinition attributeDefinition)
            throws AttributeException {
        List<String> plaintexts = new ArrayList<>();
        for (AttributeContent contentItem : (List<AttributeContent>) baseAttribute.getContent()) {
            plaintexts.add(plaintextOf(attributeDefinition, contentItem));
        }
        return plaintexts;
    }

    /**
     * Stores a definition nobody had registered, or reuses the one a concurrent registration stored first, and returns
     * it managed: the caller goes on as for any definition already registered.
     */
    private AttributeDefinition registerNew(AttributeDefinition candidate,
            Supplier<Optional<AttributeDefinition>> lookup) {
        attributeDefinitionWriter.insertIfAbsent(candidate);
        return lookup
                .get()
                .orElseThrow(() -> new IllegalStateException(
                        "Attribute definition %s of type %s was neither stored nor found"
                                .formatted(candidate.getName(), candidate.getType())));
    }

    private Optional<AttributeDefinition> findMetadataDefinition(MetadataAttribute metadataAttribute,
            UUID connectorUuid) {
        if (metadataAttribute.getProperties().isGlobal()) {
            Optional<AttributeDefinition> global = attributeDefinitionRepository
                    .findByTypeAndNameAndGlobal(AttributeType.META, metadataAttribute.getName(), true);
            if (global.isPresent()) {
                return global;
            }
        }
        return attributeDefinitionRepository
                .findByTypeAndConnectorUuidAndAttributeUuidAndName(AttributeType.META, connectorUuid,
                        UUID.fromString(metadataAttribute.getUuid()), metadataAttribute.getName());
    }

    private static AttributeDefinition newMetadataDefinition(MetadataAttribute metadataAttribute, UUID connectorUuid,
            String label, ProtectionLevel protectionLevel, MetadataAttribute definitionCopy) {
        AttributeDefinition definition = new AttributeDefinition();
        definition.setConnectorUuid(connectorUuid);
        definition.setAttributeUuid(UUID.fromString(metadataAttribute.getUuid()));
        definition.setName(metadataAttribute.getName());
        definition.setType(AttributeType.META);
        definition.setContentType(metadataAttribute.getContentType());
        definition.setVersion(metadataAttribute.getVersion());
        definition.setGlobal(metadataAttribute.getProperties().isGlobal());
        definition.setLabel(label);
        definition.setProtectionLevel(protectionLevel);
        definition.setDefinition(definitionCopy);
        return definition;
    }

    /**
     * The first row of a data definition carries it without content: the registration that follows encrypts default
     * content into the caller's attribute and writes the full definition when it differs from this row.
     */
    private static AttributeDefinition newDataDefinition(UUID connectorUuid, String operation,
            DataAttribute dataAttribute) {
        AttributeDefinition definition = new AttributeDefinition();
        definition.setConnectorUuid(connectorUuid);
        definition.setAttributeUuid(UUID.fromString(dataAttribute.getUuid()));
        definition.setName(dataAttribute.getName());
        definition.setType(AttributeType.DATA);
        definition.setContentType(dataAttribute.getContentType());
        definition.setOperation(operation);
        definition.setVersion(dataAttribute.getVersion());
        definition.setLabel(dataAttribute.getProperties().getLabel());
        definition.setRequired(dataAttribute.getProperties().isRequired());
        definition.setReadOnly(dataAttribute.getProperties().isReadOnly());
        definition.setProtectionLevel(dataAttribute.getProperties().getProtectionLevel());
        definition.setDefinition(copyWithoutContent(dataAttribute));
        return definition;
    }

    private static AttributeDefinition newGroupDefinition(UUID connectorUuid, BaseAttribute attribute) {
        AttributeDefinition definition = new AttributeDefinition();
        definition.setConnectorUuid(connectorUuid);
        definition.setAttributeUuid(UUID.fromString(attribute.getUuid()));
        definition.setName(attribute.getName());
        definition.setType(AttributeType.GROUP);
        definition.setVersion(attribute.getVersion());
        definition.setLabel(attribute.getName());
        definition.setDefinition(attribute);
        return definition;
    }

    /**
     * A listing call can publish a definition before anything says what it serves; the first write that knows claims
     * it.
     */
    private void claimUnknownOperation(AttributeDefinition definition, String operation) {
        if (operation != null && definition.getOperation() == null
                && attributeDefinitionWriter.claimOperation(definition.getUuid(), operation)) {
            definition.setOperation(operation);
        }
    }

    private static DataAttribute copyWithoutContent(DataAttribute dataAttribute) {
        // Reuse the version-aware copy; fail loud (rather than mutate the caller in place) if a future
        // DataAttribute version has no copy support, so the regression can't slip in silently.
        DataAttribute copy = AttributeVersionHelper.copyDataAttribute(dataAttribute);
        if (copy == null) {
            throw new IllegalStateException(
                    "Unsupported DataAttribute version for content-free copy: " + dataAttribute.getVersion());
        }
        copy.setContent(null);
        return copy;
    }

    /**
     * Registers or updates a metadata attribute definition, persisting the declared {@code protectionLevel} (null is
     * treated as {@code NONE}). When the declared level diverges from the persisted one, all stored content items of
     * the definition are re-protected accordingly (encrypted on upgrade to {@code ENCRYPTED}, decrypted on downgrade).
     * Definitions written before the protection level was persisted carry an unset level, so their first
     * re-registration with a declared {@code ENCRYPTED} level encrypts any previously stored plaintext content — no
     * separate migration exists, as Flyway migrations have no access to the content encryption key.
     */
    public AttributeDefinition updateMetadataAttributeDefinition(MetadataAttribute metadataAttribute,
            UUID connectorUuid) throws AttributeException {
        var isGlobal = metadataAttribute.getProperties().isGlobal();
        if (connectorUuid == null && !isGlobal) {
            throw new AttributeException("Cannot update metadata without specifying connector UUID.",
                    metadataAttribute.getUuid(), metadataAttribute.getName(), metadataAttribute.getType(), null);
        }
        validateAttributeDefinition(metadataAttribute, connectorUuid);

        String label = metadataAttribute.getProperties().getLabel();
        ProtectionLevel protectionLevel = metadataAttribute.getProperties().getProtectionLevel();
        if (protectionLevel == null) {
            protectionLevel = ProtectionLevel.NONE;
        }

        // The definition must not carry content, but the caller's attribute object remains in use
        // after this call (e.g. it is serialized into the register->issue binding as replay meta) —
        // strip content on a copy, never on the caller's instance. The entity holds a live object
        // reference serialized at flush time, so the copy must be a distinct instance.
        MetadataAttribute definitionCopy = metadataAttribute.copy();
        definitionCopy.setContent(List.of());
        applyNormalizedProtectionLevel(definitionCopy, protectionLevel);

        Supplier<Optional<AttributeDefinition>> lookup = () -> findMetadataDefinition(metadataAttribute, connectorUuid);
        AttributeDefinition attributeDefinition = lookup.get().orElse(null);
        if (attributeDefinition == null) {
            logger
                    .debug("Registering new {} metadata attribute with UUID {} and name {} for connector {}",
                            isGlobal ? "global" : "connector", metadataAttribute.getUuid(), metadataAttribute.getName(),
                            connectorUuid);
            attributeDefinition = registerNew(
                    newMetadataDefinition(metadataAttribute, connectorUuid, label, protectionLevel, definitionCopy),
                    lookup);
        }
        // check for change of content type
        if (attributeDefinition.getContentType() != metadataAttribute.getContentType()) {
            throw new AttributeException(String
                    .format("Metadata attribute content type changed to %s while stored attribute definition have content type %s",
                            metadataAttribute.getContentType().getLabel(),
                            attributeDefinition.getContentType().getLabel()),
                    metadataAttribute.getUuid(), metadataAttribute.getName(), metadataAttribute.getType(),
                    connectorUuid == null ? null : connectorUuid.toString());
        }
        // The same metadata definition gets (re-)sent for every repeated operation but rarely changes.
        // Skip the write when nothing changed. The entity's protection level is compared explicitly:
        // rows written before the level was persisted have it unset even though the serialized
        // definition already declares it, and those must fall through to be reconciled below.
        if (declarationChangesNothing(attributeDefinition, label, protectionLevel, definitionCopy)) {
            return attributeDefinition;
        }
        lockForUpdate(attributeDefinition);
        reconcileMetadataVersion(attributeDefinition);
        if (declarationChangesNothing(attributeDefinition, label, protectionLevel, definitionCopy)) {
            return attributeDefinition;
        }
        // Metadata may be declared in different versions, as global metadata is by the connectors sharing it. It keeps
        // the newest version and its definition, and content sent in an older version is moved up when it is stored.
        if (definitionCopy.getVersion() < attributeDefinition.getVersion()) {
            MetadataAttribute retained = ((MetadataAttribute) attributeDefinition.getDefinition()).copy();
            applyNormalizedProtectionLevel(retained, protectionLevel);
            retained.getProperties().setLabel(label);
            attributeDefinition.setDefinition(retained);
        } else {
            convertStoredContentVersion(attributeDefinition, definitionCopy.getVersion());
            attributeDefinition.setVersion(definitionCopy.getVersion());
            attributeDefinition.setDefinition(definitionCopy);
        }
        // Re-protect stored content when the declared level diverges from the persisted one. This also
        // heals definitions whose content was stored in plaintext before the metadata protection level
        // was persisted at all: the unset->ENCRYPTED transition encrypts every existing content item.
        encryptOrDecryptExistingContent(attributeDefinition, protectionLevel);
        attributeDefinition.setProtectionLevel(protectionLevel);
        attributeDefinition.setLabel(label);
        attributeDefinitionRepository.save(attributeDefinition);

        return attributeDefinition;
    }

    private void lockUnlessUnchanged(AttributeDefinition attributeDefinition, DataAttribute dataAttribute,
            String operation) throws AttributeException {
        if (!dataDeclarationChangesNothing(attributeDefinition, dataAttribute, operation)) {
            lockForUpdate(attributeDefinition);
        }
    }

    /**
     * Whether a data declaration leaves its stored definition as it is, so registering it again needs no lock on the
     * row. Connectors declare the same definitions on every use. Claiming an operation the definition has none for
     * writes the row too.
     */
    private static boolean dataDeclarationChangesNothing(AttributeDefinition attributeDefinition,
            DataAttribute dataAttribute, String operation) throws AttributeException {
        DataAttributeProperties properties = dataAttribute.getProperties();
        if (operation != null && attributeDefinition.getOperation() == null
                || attributeDefinition.getVersion() != dataAttribute.getVersion()
                || attributeDefinition.getContentType() != dataAttribute.getContentType()
                || !Objects.equals(attributeDefinition.getLabel(), properties.getLabel())
                || !Objects.equals(attributeDefinition.isRequired(), properties.isRequired())
                || !Objects.equals(attributeDefinition.isReadOnly(), properties.isReadOnly())
                || attributeDefinition.getProtectionLevel() != properties.getProtectionLevel()) {
            return false;
        }
        if (!Boolean.TRUE.equals(attributeDefinition.isReadOnly()) && properties.isExtensibleList()) {
            return AttributeDefinitionValues
                    .sameValue(attributeDefinition.getDefinition(), copyWithoutContent(dataAttribute));
        }
        return storedDefinitionMatches(attributeDefinition, dataAttribute);
    }

    /**
     * Metadata registered before its {@code version} column followed the declarations can hold a newer definition and
     * content than the column says. The column and the content are brought up to the stored definition's version, so a
     * declaration is compared with the version the definition really has.
     */
    private void reconcileMetadataVersion(AttributeDefinition attributeDefinition) {
        int definitionVersion = attributeDefinition.getDefinition().getVersion();
        if (definitionVersion > attributeDefinition.getVersion()) {
            convertStoredContentVersion(attributeDefinition, definitionVersion);
            attributeDefinition.setVersion(definitionVersion);
        }
    }

    /**
     * Whether a metadata declaration leaves its stored definition as it is. A declaration in an older version than the
     * stored one only carries its label and protection level, since the definition keeps its newest version.
     */
    private static boolean declarationChangesNothing(AttributeDefinition attributeDefinition, String label,
            ProtectionLevel protectionLevel, MetadataAttribute declaration) {
        boolean sameVersion = attributeDefinition.getVersion() == declaration.getVersion();
        return Objects.equals(attributeDefinition.getLabel(), label)
                && attributeDefinition.getProtectionLevel() == protectionLevel
                && (declaration.getVersion() < attributeDefinition.getVersion() || sameVersion
                        && AttributeDefinitionValues.sameValue(attributeDefinition.getDefinition(), declaration));
    }

    /**
     * Locks the definition's row and reloads it, so a registration decides on the version, protection level and content
     * that another registration committed meanwhile, and saves nothing over them. It runs before any change to the
     * entity, since reloading discards changes not yet written.
     */
    private void lockForUpdate(AttributeDefinition attributeDefinition) {
        entityManager.refresh(attributeDefinition, LockModeType.PESSIMISTIC_WRITE);
    }

    /**
     * Returns the content item as stored, or the decrypted item when the definition's protection level put ciphertext
     * alongside the stored placeholder. A ciphertext that cannot be decoded, decrypted or parsed (corrupt value, wrong
     * encryption key) degrades to the stored placeholder — whose {@code data} is null, so callers treat it as malformed
     * — instead of failing the whole read. Only those failure types are degraded; unexpected runtime errors propagate.
     */
    private static AttributeContent decryptedContentItem(AttributeContent contentItem, int version,
            AttributeContentType contentType, String encryptedContent, String context) {
        if (encryptedContent == null) {
            return contentItem;
        }
        try {
            return AttributeVersionHelper.decryptContent(contentItem, version, contentType, encryptedContent);
        } catch (IllegalArgumentException | IllegalStateException | DateTimeException e) {
            logger
                    .warn("Failed to decrypt content item with reference {} of {}; returning placeholder without data",
                            contentItem.getReference(), context, e);
            return contentItem;
        }
    }

    /**
     * Sets the normalized protection level on the persisted definition copy so the serialized definition always carries
     * the same level as the entity column (a connector may send null, which is persisted as {@code NONE}).
     * {@code copy()} shares {@code properties} by reference with the caller's instance, so the level is set on a
     * detached properties copy — the caller's object stays untouched.
     */
    private static void applyNormalizedProtectionLevel(MetadataAttribute definitionCopy,
            ProtectionLevel protectionLevel) {
        MetadataAttributeProperties normalizedProperties = ATTRIBUTES_OBJECT_MAPPER
                .convertValue(definitionCopy.getProperties(), MetadataAttributeProperties.class);
        normalizedProperties.setProtectionLevel(protectionLevel);
        switch (definitionCopy) {
            case MetadataAttributeV2 v2 -> v2.setProperties(normalizedProperties);
            case MetadataAttributeV3 v3 -> v3.setProperties(normalizedProperties);
            default ->
                throw new IllegalStateException("Unsupported MetadataAttribute version for properties normalization: "
                        + definitionCopy.getVersion());
        }
    }

    public void updateMetadataAttributes(List<MetadataAttribute> attributes,
            ObjectAttributeContentInfo objectAttributeContentInfo) throws AttributeException {
        if (objectAttributeContentInfo.connectorUuid() == null) {
            throw new AttributeException("Cannot update metadata without specifying connector UUID.");
        }
        if (attributes == null) {
            return;
        }

        List<MetadataAttribute> ordered = attributes.stream().sorted(METADATA_WRITE_ORDER).toList();
        for (MetadataAttribute metadataAttribute : ordered) {
            if (metadataAttribute.getType() != AttributeType.META) {
                continue;
            }

            updateMetadataAttribute(metadataAttribute, objectAttributeContentInfo);
        }
    }

    public void updateMetadataAttribute(MetadataAttribute metadataAttribute,
            ObjectAttributeContentInfo objectAttributeContentInfo) throws AttributeException {
        UUID connectorUuid = objectAttributeContentInfo.connectorUuid();
        List<AttributeContent> contentItems = metadataAttribute.getContent();
        AttributeDefinition attributeDefinition = updateMetadataAttributeDefinition(metadataAttribute, connectorUuid);

        if (objectAttributeContentInfo.connectorUuid() == null) {
            throw new AttributeException("Cannot update metadata content without specifying connector UUID.");
        }

        // delete content of metadata for this object as its content should be replaced;
        if (metadataAttribute.getProperties().isOverwrite()) {
            deleteObjectAttributeDefinitionContent(attributeDefinition.getUuid(),
                    objectAttributeContentInfo.objectType(), objectAttributeContentInfo.objectUuid(),
                    objectAttributeContentInfo.objectVersion());
        }
        createObjectAttributeContent(attributeDefinition, objectAttributeContentInfo, contentItems);
    }

    public List<DataAttribute> getDefinitionObjectAttributeContent(AttributeType attributeType, UUID connectorUuid,
            String operation, Resource objectType, UUID objectUuid) {
        logger
                .debug("Getting the {} attributes for {} with UUID: {}", attributeType.getLabel(),
                        objectType.getLabel(), objectUuid);
        List<ObjectAttributeDefinitionContent> objectDefinitionContents = attributeContent2ObjectRepository
                .getObjectAttributeDefinitionContent(attributeType, connectorUuid, operation, objectType, objectUuid,
                        null, null, null);

        Map<String, DataAttribute> mapping = new HashMap<>();
        for (ObjectAttributeDefinitionContent objectDefinitionContent : objectDefinitionContents) {
            String uuid = objectDefinitionContent.uuid().toString();
            AttributeContent contentItem = decryptedContentItem(objectDefinitionContent.contentItem(),
                    objectDefinitionContent.definition().getVersion(),
                    ((DataAttribute) objectDefinitionContent.definition()).getContentType(),
                    objectDefinitionContent.encryptedContent(),
                    contentContext(objectDefinitionContent.definition().getName(), objectType, objectUuid));
            // skip malformed items, including undecryptable ciphertext degraded to the placeholder
            if (contentItem.getData() == null) {
                continue;
            }
            if (objectDefinitionContent.definition().getVersion() == 2) {
                DataAttributeV2 attribute;
                if ((attribute = (DataAttributeV2) mapping.get(uuid)) == null) {
                    attribute = (DataAttributeV2) objectDefinitionContent.definition();
                    attribute.setContent(new ArrayList<>());
                    mapping.put(uuid, attribute);
                }
                attribute.getContent().add((BaseAttributeContentV2<?>) contentItem);
            }
            if (objectDefinitionContent.definition().getVersion() == 3) {
                DataAttributeV3 attribute;
                if ((attribute = (DataAttributeV3) mapping.get(uuid)) == null) {
                    attribute = (DataAttributeV3) objectDefinitionContent.definition();
                    attribute.setContent(new ArrayList<>());
                    mapping.put(uuid, attribute);
                }
                attribute
                        .getContent()
                        .add((BaseAttributeContentV3<?>) AttributeVersionHelper
                                .toVersion(contentItem, 3, attribute.getContentType()));
            }
        }

        return mapping.values().stream().toList();
    }

    public List<ResponseAttribute> loadResponseAttributes(AttributeType attributeType, UUID connectorUuid,
            List<RequestAttribute> requestAttributes) {
        List<UUID> attributeUuids = new ArrayList<>();
        List<String> attributeNames = new ArrayList<>();
        for (RequestAttribute requestAttribute : requestAttributes) {
            attributeUuids.add(requestAttribute.getUuid());
            attributeNames.add(requestAttribute.getName());
        }

        Map<DefinitionReference, AttributeDefinition> definitionsMapping = attributeDefinitionRepository
                .findByTypeAndConnectorUuidAndAttributeUuidInAndNameIn(attributeType, connectorUuid, attributeUuids,
                        attributeNames)
                .stream()
                .collect(Collectors
                        .toMap(definition -> new DefinitionReference(definition.getAttributeUuid(),
                                definition.getName()), definition -> definition));

        List<ResponseAttribute> responseAttributes = new ArrayList<>();
        for (RequestAttribute requestAttribute : requestAttributes) {
            AttributeDefinition attributeDefinition = definitionsMapping.get(DefinitionReference.of(requestAttribute));
            if (attributeDefinition == null) {
                continue;
            }

            if (requestAttribute.getVersion() == AttributeVersion.V2) {
                ResponseAttributeV2 responseAttribute = getResponseAttributeV2(attributeType, requestAttribute,
                        attributeDefinition);
                responseAttributes.add(responseAttribute);
            } else if (requestAttribute.getVersion() == AttributeVersion.V3) {
                ResponseAttributeV3 responseAttribute = getResponseAttributeV3(attributeType, requestAttribute,
                        attributeDefinition);
                responseAttributes.add(responseAttribute);
            }
        }

        return responseAttributes;
    }

    /**
     * Custom attribute values an object keeps on itself rather than in the content tables, as the caller may read them:
     * under the ATTRIBUTE/MEMBERS permission that decides an object's own custom attributes.
     */
    public List<ResponseAttribute> loadReadableCustomAttributes(List<RequestAttribute> storedAttributes) {
        return loadReadableCustomAttributes(storedAttributes, filterForStoredAttributes(storedAttributes));
    }

    public List<ResponseAttribute> loadReadableCustomAttributes(List<RequestAttribute> storedAttributes,
            SecurityResourceFilter securityResourceFilter) {
        List<RequestAttribute> readable = partitionByReadability(storedAttributes, securityResourceFilter).get(true);
        return loadResponseAttributes(AttributeType.CUSTOM, null, readable);
    }

    /** The stored values the caller may not read, which an edit by that caller has to leave in place. */
    public List<RequestAttribute> unreadableCustomAttributes(List<RequestAttribute> storedAttributes) {
        return unreadableCustomAttributes(storedAttributes, filterForStoredAttributes(storedAttributes));
    }

    public List<RequestAttribute> unreadableCustomAttributes(List<RequestAttribute> storedAttributes,
            SecurityResourceFilter securityResourceFilter) {
        return partitionByReadability(storedAttributes, securityResourceFilter).get(false);
    }

    private SecurityResourceFilter filterForStoredAttributes(List<RequestAttribute> storedAttributes) {
        return storedAttributes == null || storedAttributes.isEmpty()
                ? null
                : loadCustomAttributesSecurityResourceFilter();
    }

    private Map<Boolean, List<RequestAttribute>> partitionByReadability(List<RequestAttribute> storedAttributes,
            SecurityResourceFilter securityResourceFilter) {
        List<RequestAttribute> attributes = storedAttributes == null ? List.of() : storedAttributes;
        if (attributes.isEmpty() || securityResourceFilter == null) {
            return Map.of(true, attributes, false, List.of());
        }
        // The two IN lists match independently, so a definition is told apart by both its UUID and its name.
        Map<DefinitionReference, UUID> definitionUuids = attributeDefinitionRepository
                .findByTypeAndConnectorUuidAndAttributeUuidInAndNameIn(AttributeType.CUSTOM, null,
                        attributes.stream().map(RequestAttribute::getUuid).toList(),
                        attributes.stream().map(RequestAttribute::getName).toList())
                .stream()
                .collect(Collectors
                        .toMap(definition -> new DefinitionReference(definition.getAttributeUuid(),
                                definition.getName()), AttributeDefinition::getUuid));
        return attributes
                .stream()
                .collect(Collectors
                        .partitioningBy(attribute -> isReadable(securityResourceFilter,
                                definitionUuids.get(DefinitionReference.of(attribute)))));
    }

    private static boolean isReadable(SecurityResourceFilter securityResourceFilter, UUID definitionUuid) {
        // A value whose definition is gone has no permission to protect and is never returned: not kept as hidden.
        if (definitionUuid == null) {
            return true;
        }
        return securityResourceFilter.areOnlySpecificObjectsAllowed()
                ? securityResourceFilter.getAllowedObjects().contains(definitionUuid)
                : !securityResourceFilter.getForbiddenObjects().contains(definitionUuid);
    }

    private static ResponseAttributeV2 getResponseAttributeV2(AttributeType attributeType,
            RequestAttribute requestAttribute, AttributeDefinition attributeDefinition) {
        ResponseAttributeV2 responseAttribute = new ResponseAttributeV2();
        responseAttribute.setUuid(requestAttribute.getUuid());
        responseAttribute.setName(requestAttribute.getName());
        responseAttribute.setContentType(requestAttribute.getContentType());
        responseAttribute.setContent(((RequestAttributeV2) requestAttribute).getContent());
        responseAttribute.setLabel(attributeDefinition.getLabel());
        responseAttribute.setType(attributeType);
        return responseAttribute;
    }

    private static ResponseAttributeV3 getResponseAttributeV3(AttributeType attributeType,
            RequestAttribute requestAttribute, AttributeDefinition attributeDefinition) {
        ResponseAttributeV3 responseAttribute = new ResponseAttributeV3();
        responseAttribute.setUuid(requestAttribute.getUuid());
        responseAttribute.setName(requestAttribute.getName());
        responseAttribute.setContentType(requestAttribute.getContentType());
        responseAttribute.setContent(((RequestAttributeV3) requestAttribute).getContent());
        responseAttribute.setLabel(attributeDefinition.getLabel());
        responseAttribute.setType(attributeType);
        return responseAttribute;
    }

    public List<ResponseAttribute> getObjectCustomAttributesContent(Resource objectType, UUID objectUuid) {
        logger.debug("Getting the custom attributes for {} with UUID: {}", objectType.getLabel(), objectUuid);
        SecurityResourceFilter securityResourceFilter = loadCustomAttributesSecurityResourceFilter();

        return getObjectCustomAttributesContent(objectType, objectUuid, securityResourceFilter);
    }

    /**
     * For code paths where there is no authenticated user (JMS listeners, scheduled jobs, etc.), and that any code
     * reached from a controller must use the auth-checked variant
     */
    public List<ResponseAttribute> getObjectCustomAttributesContentForSystemContext(Resource objectType,
            UUID objectUuid) {
        List<ObjectAttributeContent> objectContents = attributeContent2ObjectRepository
                .getObjectCustomAttributesContent(AttributeType.CUSTOM, objectType, objectUuid, null, null);
        return AttributeVersionHelper.toResponseAttributes(objectContents);
    }

    public List<ResponseAttribute> getObjectCustomAttributesContent(Resource objectType, UUID objectUuid,
            SecurityResourceFilter securityResourceFilter) {
        CustomAttributeContentFilter contentFilter = toContentFilter(securityResourceFilter);

        List<ObjectAttributeContent> objectContents = attributeContent2ObjectRepository
                .getObjectCustomAttributesContent(AttributeType.CUSTOM, objectType, objectUuid,
                        contentFilter.allowedDefinitionUuids(), contentFilter.forbiddenDefinitionUuids());
        return AttributeVersionHelper.toResponseAttributes(objectContents);
    }

    /**
     * The custom-attribute definition uuids a caller may and may not read, in the form the content queries take: a
     * {@code null} list means "no restriction on this side", which is how both predicates are written.
     *
     * @param allowedDefinitionUuids the only definitions readable, or {@code null} when the caller is not restricted to
     * a set
     * @param forbiddenDefinitionUuids definitions explicitly withheld, or {@code null} when none are
     */
    public record CustomAttributeContentFilter(List<UUID> allowedDefinitionUuids, List<UUID> forbiddenDefinitionUuids) {

        /**
         * Whether the caller may read content of this definition, as the content queries decide it: they match no
         * {@code null} uuid, which is also the value an empty allow-list holds.
         */
        public boolean permits(UUID definitionUuid) {
            return definitionUuid != null
                    && (allowedDefinitionUuids == null || allowedDefinitionUuids.contains(definitionUuid))
                    && (forbiddenDefinitionUuids == null || !forbiddenDefinitionUuids.contains(definitionUuid));
        }
    }

    /**
     * The current caller's custom-attribute content permissions. Exposed so that a reader outside this class - the
     * listing column projector - applies the same rule as the per-object reads here, rather than a copy of it.
     */
    public CustomAttributeContentFilter loadCustomAttributeContentFilter() {
        return toContentFilter(loadCustomAttributesSecurityResourceFilter());
    }

    /** The same permissions behind a supplier that resolves them on first use and then reuses the answer. */
    public Supplier<CustomAttributeContentFilter> customAttributeContentFilterOnce() {
        return SingletonSupplier.of(this::loadCustomAttributeContentFilter);
    }

    private static CustomAttributeContentFilter toContentFilter(SecurityResourceFilter securityResourceFilter) {
        List<UUID> allowedAttributes = null;
        List<UUID> forbiddenAttributes = null;
        if (securityResourceFilter != null) {
            if (securityResourceFilter.areOnlySpecificObjectsAllowed()) {
                allowedAttributes = securityResourceFilter.getAllowedObjects();
                if (allowedAttributes.isEmpty()) {
                    // An empty allow-list must still restrict, and `IN ()` is not valid SQL, so a value no definition
                    // can carry stands in for "nothing is allowed".
                    allowedAttributes.add(null);
                }
            } else if (!securityResourceFilter.getForbiddenObjects().isEmpty()) {
                forbiddenAttributes = securityResourceFilter.getForbiddenObjects();
            }
        }
        return new CustomAttributeContentFilter(allowedAttributes, forbiddenAttributes);
    }

    public List<ResponseAttribute> getObjectDataAttributesContentUnversioned(Resource objectType, UUID objectUuid) {
        List<ObjectAttributeContent> objectContents = attributeContent2ObjectRepository
                .getObjectDataAttributesContentUnversioned(objectType, objectUuid);
        return AttributeVersionHelper.toResponseAttributes(objectContents);
    }

    public List<ResponseAttribute> getObjectDataAttributesContent(ObjectAttributeContentInfo info) {
        logger
                .debug("Getting the data attributes for {} with UUID {} from connector {} and operation {} for purpose {} version {}.",
                        info.objectType().getLabel(), info.objectUuid(), info.connectorUuid(), info.operation(),
                        info.purpose(), info.objectVersion());
        List<ObjectAttributeContent> objectContents = loadDataAttributesContent(info);
        return AttributeVersionHelper.toResponseAttributes(objectContents);
    }

    public List<RequestAttribute> getRequestObjectDataAttributesContent(ObjectAttributeContentInfo info) {
        logger
                .debug("Getting the request data attributes for {} with UUID {} from connector {} and operation {} version {}.",
                        info.objectType().getLabel(), info.objectUuid(), info.connectorUuid(), info.operation(),
                        info.objectVersion());
        List<ObjectAttributeContent> objectContents = loadDataAttributesContent(info);
        return AttributeVersionHelper.toRequestAttributes(objectContents);
    }

    /**
     * Secret content stays encrypted in these rows. A caller that keeps them maps them with
     * {@link AttributeVersionHelper#toRequestAttributes} for each request.
     */
    public List<ObjectAttributeContent> getStoredObjectDataAttributesContent(ObjectAttributeContentInfo info) {
        return List.copyOf(loadDataAttributesContent(info));
    }

    /**
     * Reads an operation's data attributes under whichever connector stored them. Each stored row keeps its owner, so
     * content stays readable after the object that named the owner, such as a key, is gone.
     */
    public List<ResponseAttribute> getOperationDataAttributesContent(ObjectAttributeContentInfo info) {
        return AttributeVersionHelper.toResponseAttributes(loadOperationDataAttributesContent(info));
    }

    /** Same as {@link #getOperationDataAttributesContent}, as request attributes to submit again. */
    public List<RequestAttribute> getRequestOperationDataAttributesContent(ObjectAttributeContentInfo info) {
        return AttributeVersionHelper.toRequestAttributes(loadOperationDataAttributesContent(info));
    }

    private List<ObjectAttributeContent> loadOperationDataAttributesContent(ObjectAttributeContentInfo info) {
        Objects.requireNonNull(info.operation(), "An operation is required to read content of any connector.");
        return attributeContent2ObjectRepository
                .getObjectDataAttributesContentAnyConnector(AttributeType.DATA, info.operation(), info.purpose(),
                        info.objectType(), info.objectUuid(), info.objectVersion());
    }

    public List<DataAttribute> getDataAttributesByContent(UUID connectorUuid, List<RequestAttribute> requestAttributes)
            throws AttributeException {
        List<DataAttribute> dataAttributes = new ArrayList<>();
        for (RequestAttribute requestAttribute : requestAttributes) {
            AttributeDefinition definition = requireDataAttributeDefinition(connectorUuid, requestAttribute);
            validateAttributeContent(definition, requestAttribute.getContent());
            DataAttribute dataAttribute = AttributeVersionHelper
                    .copyDataAttribute((DataAttribute) definition.getDefinition());
            dataAttribute.setContent(requestAttribute.getContent());
            dataAttributes.add(dataAttribute);
        }

        return dataAttributes;
    }

    private List<ObjectAttributeContent> loadDataAttributesContent(ObjectAttributeContentInfo info) {
        List<ObjectAttributeContent> objectContents;
        if (info.operation() != null && info.connectorUuid() != null) {
            objectContents = attributeContent2ObjectRepository
                    .getObjectDataAttributesContent(AttributeType.DATA, info.connectorUuid(), info.operation(),
                            info.purpose(), info.objectType(), info.objectUuid(), info.objectVersion());
        } else if (info.operation() != null) {
            objectContents = attributeContent2ObjectRepository
                    .getObjectDataAttributesContentNoConnector(AttributeType.DATA, info.operation(), info.purpose(),
                            info.objectType(), info.objectUuid(), info.objectVersion());
        } else if (info.connectorUuid() != null) {
            objectContents = attributeContent2ObjectRepository
                    .getObjectDataAttributesContentNoOperation(AttributeType.DATA, info.connectorUuid(),
                            info.objectType(), info.objectUuid(), info.objectVersion());
        } else {
            objectContents = attributeContent2ObjectRepository
                    .getObjectDataAttributesContentNoConnectorNoOperation(AttributeType.DATA, info.objectType(),
                            info.objectUuid(), info.objectVersion());
        }

        return objectContents;
    }

    /**
     * Stores data attribute content for an object that has none yet, such as one created in the same transaction. It
     * skips the delete {@link #updateObjectDataAttributesContent} runs first, and with no attributes it sends no SQL.
     */
    public List<ResponseAttribute> createObjectDataAttributesContent(ObjectAttributeContentInfo info,
            List<RequestAttribute> requestAttributes) throws ValidationException, AttributeException {
        if (requestAttributes == null || requestAttributes.isEmpty()) {
            return List.of();
        }
        logger
                .debug("Creating the content of data attributes for resource {} with UUID: {} version: {}",
                        info.objectType().getLabel(), info.objectUuid(), info.objectVersion());
        writeObjectDataAttributesContent(info, requestAttributes);
        return getObjectDataAttributesContent(info);
    }

    public List<ResponseAttribute> updateObjectDataAttributesContent(ObjectAttributeContentInfo info,
            List<RequestAttribute> requestAttributes) throws ValidationException, AttributeException {
        logger
                .debug("Updating the content of data attributes for resource {} with UUID: {} version: {}",
                        info.objectType().getLabel(), info.objectUuid(), info.objectVersion());
        deleteOperationObjectAttributesContent(AttributeType.DATA, info);
        if (requestAttributes != null) {
            writeObjectDataAttributesContent(info, requestAttributes);
        }
        return getObjectDataAttributesContent(info);
    }

    private void writeObjectDataAttributesContent(ObjectAttributeContentInfo info,
            List<RequestAttribute> requestAttributes) throws ValidationException, AttributeException {
        for (var write : inDefinitionOrder(contentWrites(info, requestAttributes))) {
            createObjectAttributeContent(write.definition(), info, write.content());
        }
    }

    private List<ContentWrite> contentWrites(ObjectAttributeContentInfo info,
            List<RequestAttribute> requestAttributes) {
        List<ContentWrite> writes = new ArrayList<>();
        for (RequestAttribute requestAttribute : requestAttributes) {
            AttributeDefinition attributeDefinition = requireDataAttributeDefinition(info.connectorUuid(),
                    requestAttribute);
            writes.add(new ContentWrite(attributeDefinition, requestAttribute.getContent()));
        }
        return writes;
    }

    /**
     * Atomically replaces attribute content for the given versioned object, operation, and purpose, regardless of which
     * connector originally stored the rows.
     *
     * <p>
     * Use this method instead of {@link #updateObjectDataAttributesContent} when <em>both</em> of the following
     * conditions hold:
     * <ol>
     * <li>{@code info.objectVersion()} is non-null (versioned objects only).</li>
     * <li>The connector contributing attributes for the operation may have changed since the version was last written —
     * for example, when a versioned resource is updated in-place (no version bump) and the resource can also change
     * from connector A to connector B.</li>
     * </ol>
     *
     * <p>
     * Callers where the connector is guaranteed not to change between writes (e.g. first-time creation of a resource
     * version) may continue to use {@link #updateObjectDataAttributesContent}.
     */
    public List<ResponseAttribute> replaceObjectDataAttributesContent(ObjectAttributeContentInfo info,
            List<RequestAttribute> requestAttributes) throws ValidationException, AttributeException {
        if (info.objectVersion() == null) {
            throw new IllegalArgumentException("replaceObjectDataAttributesContent requires a non-null objectVersion; "
                    + "use updateObjectDataAttributesContent for unversioned objects");
        }
        if (info.operation() == null) {
            throw new IllegalArgumentException("replaceObjectDataAttributesContent requires a non-null operation");
        }
        logger
                .debug("Replacing object data attribute content for resource {} UUID {} version {} operation {}.",
                        info.objectType().getLabel(), info.objectUuid(), info.objectVersion(), info.operation());

        if (requestAttributes == null) {
            requestAttributes = new ArrayList<>();
        }

        // Wide pre-delete: removes every row for this (objectType, objectUuid, objectVersion, operation, purpose)
        // tuple irrespective of connectorUuid, preventing stale rows when the connector changes between in-place
        // overwrites
        // of the same version.
        Long deleted = attributeContent2ObjectRepository
                .deleteAllOperationAttributesByVersion(AttributeType.DATA, info.operation(), info.purpose(),
                        info.objectType(), info.objectUuid(), info.objectVersion());
        logger
                .debug("Removed {} stale attribute row(s) before replace for resource {} UUID {} version {} operation {} purpose {}.",
                        deleted, info.objectType().getLabel(), info.objectUuid(), info.objectVersion(),
                        info.operation(), info.purpose());

        for (var write : inDefinitionOrder(contentWrites(info, requestAttributes))) {
            createObjectAttributeContent(write.definition(), info, write.content());
        }

        return getObjectDataAttributesContent(info);
    }

    @Transactional(rollbackFor = {NotFoundException.class, AttributeException.class})
    public List<ResponseAttribute> updateObjectCustomAttributesContent(Resource objectType, UUID objectUuid,
            List<RequestAttribute> requestAttributes)
            throws ValidationException, NotFoundException, AttributeException {
        SecurityResourceFilter securityResourceFilter = loadCustomAttributesSecurityResourceFilter();
        return updateObjectCustomAttributesContent(objectType, objectUuid, requestAttributes, securityResourceFilter);
    }

    @Transactional(rollbackFor = {NotFoundException.class, AttributeException.class})
    public List<ResponseAttribute> updateObjectCustomAttributesContent(Resource objectType, UUID objectUuid,
            List<RequestAttribute> requestAttributes, SecurityResourceFilter securityResourceFilter)
            throws ValidationException, NotFoundException, AttributeException {
        logger
                .debug("Updating the content of custom attributes for resource {} with UUID: {}", objectType.getLabel(),
                        objectUuid);
        if (requestAttributes == null) {
            requestAttributes = new ArrayList<>();
        }

        validateWritableCustomAttributesContent(objectType, requestAttributes, securityResourceFilter);

        // if protocol user or has all permissions for attributes
        if (securityResourceFilter == null || (!securityResourceFilter.areOnlySpecificObjectsAllowed()
                && securityResourceFilter.getForbiddenObjects().isEmpty())) {
            // custom attributes content is automatically replaced
            deleteObjectAttributeContentByType(AttributeType.CUSTOM, objectType, objectUuid);
            List<ContentWrite> writes = new ArrayList<>();
            for (RequestAttribute requestAttribute : requestAttributes) {
                AttributeDefinition attributeDefinition = attributeDefinitionRepository
                        .findByTypeAndName(AttributeType.CUSTOM, requestAttribute.getName())
                        .orElseThrow(
                                () -> new NotFoundException(AttributeDefinition.class, requestAttribute.getName()));
                List<? extends AttributeContent> attributeContent = requestAttribute.getVersion() == AttributeVersion.V3
                        ? ((RequestAttributeV3) requestAttribute).getContent()
                        : ((RequestAttributeV2) requestAttribute)
                                .getContent()
                                .stream()
                                .map(ac -> AttributeVersionHelper
                                        .convertAttributeContentToV3(ac, requestAttribute.getContentType()))
                                .toList();
                writes.add(new ContentWrite(attributeDefinition, attributeContent));
            }
            for (var write : inDefinitionOrder(writes)) {
                createObjectAttributeContent(write.definition(),
                        ObjectAttributeContentInfo.builder(objectType, objectUuid).build(), write.content());
            }
        } else {
            // delete only content of allowed attributes
            deleteObjectAllowedCustomAttributeContent(securityResourceFilter, objectType, objectUuid);

            List<ContentWrite> writes = new ArrayList<>();
            for (RequestAttribute requestAttribute : requestAttributes) {
                AttributeDefinition attributeDefinition = attributeDefinitionRepository
                        .findByTypeAndName(AttributeType.CUSTOM, requestAttribute.getName())
                        .orElseThrow(
                                () -> new NotFoundException(AttributeDefinition.class, requestAttribute.getName()));
                checkCustomAttributeUpdatePermissions(securityResourceFilter, attributeDefinition);
                writes.add(new ContentWrite(attributeDefinition, requestAttribute.getContent()));
            }
            for (var write : inDefinitionOrder(writes)) {
                createObjectAttributeContent(write.definition(),
                        ObjectAttributeContentInfo.builder(objectType, objectUuid).build(), write.content());
            }
        }

        return getObjectCustomAttributesContent(objectType, objectUuid, securityResourceFilter);
    }

    /** One attribute's content in a write of several, which may be null for an attribute the request leaves unset. */
    private record ContentWrite(AttributeDefinition definition, List<? extends AttributeContent> content) {
    }

    /** Orders the writes by definition, so concurrent writes lock shared new values in one order. */
    private static List<ContentWrite> inDefinitionOrder(List<ContentWrite> writes) {
        return writes.stream().sorted(Comparator.comparing(write -> write.definition().getUuid())).toList();
    }

    /**
     * Runs the per-attribute update permission check without writing anything, so a caller that submits an attribute it
     * may not edit can be refused before it reaches a side effect. The write applies the same check, but only after it
     * has already cleared the content it is allowed to replace.
     */
    public void validateCustomAttributesUpdatePermissions(List<RequestAttribute> requestAttributes)
            throws NotFoundException, AttributeException {
        SecurityResourceFilter securityResourceFilter = loadCustomAttributesSecurityResourceFilter();
        if (requestAttributes == null || securityResourceFilter == null
                || (!securityResourceFilter.areOnlySpecificObjectsAllowed()
                        && securityResourceFilter.getForbiddenObjects().isEmpty())) {
            return;
        }
        for (RequestAttribute requestAttribute : requestAttributes) {
            AttributeDefinition attributeDefinition = attributeDefinitionRepository
                    .findByTypeAndName(AttributeType.CUSTOM, requestAttribute.getName())
                    .orElseThrow(() -> new NotFoundException(AttributeDefinition.class, requestAttribute.getName()));
            // Content validation filters on the submitted uuid while the write resolves by name, so an attribute
            // carrying one definition's uuid under another's name slips past validation and is written anyway.
            if (!attributeDefinition.getUuid().equals(requestAttribute.getUuid())) {
                throw new AttributeException(String
                        .format("Custom attribute `%s` does not match the submitted attribute UUID",
                                requestAttribute.getName()));
            }
            checkCustomAttributeUpdatePermissions(securityResourceFilter, attributeDefinition);
        }
    }

    private static void checkCustomAttributeUpdatePermissions(SecurityResourceFilter securityResourceFilter,
            AttributeDefinition attributeDefinition) throws AttributeException {
        if ((securityResourceFilter.areOnlySpecificObjectsAllowed())) {
            if (!securityResourceFilter.getAllowedObjects().contains(attributeDefinition.getUuid())) {
                throw new AttributeException(
                        String.format("Updating custom attribute `%s` is not allowed", attributeDefinition.getName()));
            }
        } else {
            if (securityResourceFilter.getForbiddenObjects().contains(attributeDefinition.getUuid())) {
                throw new AttributeException(
                        String.format("Updating custom attribute `%s` is not allowed", attributeDefinition.getName()));
            }
        }
    }

    // Permission denials precede writes; a trigger must still commit its failure history.
    @Transactional(noRollbackFor = ValidationException.class)
    public void updateObjectCustomAttributeContent(Resource objectType, UUID objectUuid, UUID definitionUuid,
            String attributeName, List<? extends AttributeContent> attributeContentItems,
            SecurityResourceFilter securityResourceFilter) throws NotFoundException, AttributeException {
        AttributeDefinition attributeDefinition;
        if (definitionUuid != null) {
            attributeDefinition = attributeDefinitionRepository
                    .findByUuid(definitionUuid)
                    .orElseThrow(() -> new NotFoundException(AttributeDefinition.class, definitionUuid.toString()));
        } else {
            attributeDefinition = attributeDefinitionRepository
                    .findByTypeAndName(AttributeType.CUSTOM, attributeName)
                    .orElseThrow(() -> new NotFoundException(AttributeDefinition.class, attributeName));
        }
        if (attributeDefinition.getType() != AttributeType.CUSTOM) {
            throw new AttributeException(
                    "Cannot update content of attribute. Only custom attributes are allowed to be updated directly.",
                    attributeDefinition.getUuid().toString(), attributeDefinition.getName(),
                    attributeDefinition.getType(), null);
        }
        if (!Boolean.TRUE.equals(attributeDefinition.isEnabled())) {
            throw new AttributeException("Cannot update content of disabled attribute.",
                    attributeDefinition.getUuid().toString(), attributeDefinition.getName(),
                    attributeDefinition.getType(), null);
        }

        // Check if attribute is associated with a resource
        attributeRelationRepository
                .findByResourceAndAttributeDefinitionUuidAndAttributeDefinitionTypeAndAttributeDefinitionEnabled(
                        objectType, attributeDefinition.getUuid(), AttributeType.CUSTOM, true)
                .orElseThrow(() -> new AttributeException(
                        "Cannot update content of attribute since it is not associated with resource "
                                + objectType.getLabel(),
                        attributeDefinition.getUuid().toString(), attributeDefinition.getName(),
                        attributeDefinition.getType(), null));

        // filter out updating
        processSecurityFilter(securityResourceFilter, attributeDefinition);

        // Validated before the stored content goes: a rejection is a checked AttributeException, which rolls nothing
        // back, so a rejection after the delete would leave the object without its previous value.
        List<BaseAttributeContentV3<?>> contentV3s = null;
        if (attributeContentItems != null && !attributeContentItems.isEmpty()) {
            contentV3s = AttributeVersionHelper.getBaseAttributeContentV3s(attributeContentItems, attributeDefinition);
            validateAttributeContent(attributeDefinition, contentV3s);
        }

        deleteObjectAttributeDefinitionContent(attributeDefinition.getUuid(), objectType, objectUuid);
        if (contentV3s != null) {
            createObjectAttributeContent(attributeDefinition,
                    ObjectAttributeContentInfo.builder(objectType, objectUuid).build(), contentV3s);
        }
    }

    private static void processSecurityFilter(SecurityResourceFilter securityResourceFilter,
            AttributeDefinition attributeDefinition) {
        if (securityResourceFilter != null) {
            UUID resolvedUuid = attributeDefinition.getUuid();
            boolean forbidden = securityResourceFilter.areOnlySpecificObjectsAllowed()
                    ? !securityResourceFilter.getAllowedObjects().contains(resolvedUuid)
                    : securityResourceFilter.getForbiddenObjects().contains(resolvedUuid);
            if (forbidden) {
                throw new ValidationException(ValidationError
                        .create("Not allowed to set custom attributes: {}", attributeDefinition.getName()));
            }
        }
    }

    private static void validateAttributeDefinition(BaseAttribute attribute, UUID connectorUuid)
            throws AttributeException {
        String connectorUuidStr = connectorUuid == null ? null : connectorUuid.toString();
        if (attribute.getUuid() == null || !UUID_REGEX.matcher(attribute.getUuid()).matches()) {
            throw new AttributeException("Attribute does not have valid UUID", attribute.getUuid(), attribute.getName(),
                    attribute.getType(), connectorUuidStr);
        }
        if (attribute.getName() == null || attribute.getName().isBlank()) {
            throw new AttributeException("Attribute does not have valid name", attribute.getUuid(), attribute.getName(),
                    attribute.getType(), connectorUuidStr);
        }

        if (attribute.getType() == AttributeType.GROUP) {
            AttributeCallback callback = AttributeVersionHelper.getGroupAttributeCallback(attribute);
            if (callback == null) {
                throw new AttributeException("Group attribute does not have callback", attribute.getUuid(),
                        attribute.getName(), attribute.getType(), connectorUuidStr);
            }
            validateCallbackDeclaration(attribute, callback, connectorUuidStr);
        } else if (attribute.getType() == AttributeType.CUSTOM || attribute.getType() == AttributeType.DATA) {
            validateAttributeProperties(attribute, connectorUuidStr);
            if (attribute instanceof DataAttribute dataAttribute) {
                validateCallbackDeclaration(dataAttribute, dataAttribute.getAttributeCallback(), connectorUuidStr);
            }
        }
    }

    /**
     * Declaration validity for the NG ({@code dependsOn}) callback shape at the ingest choke point.
     *
     * <p>
     * <b>Empty list is still NG.</b> A non-null {@code dependsOn} — including an empty list ("fire once on form open")
     * — is an NG declaration, so the guards below must run for the empty case too.
     *
     * <p>
     * <b>Mutual exclusion.</b> {@code dependsOn} (NG, scope-resolved) and {@code callbackContext} (legacy, body-mapped)
     * cannot both be set; that lets the dispatch path gate NG on {@code dependsOn != null}.
     *
     * <p>
     * <b>RESOURCE is rejected.</b> {@code dependsOn} on a RESOURCE-content attribute is refused — RESOURCE content
     * resolves through the core resource path, not an NG callback.
     */
    private static void validateCallbackDeclaration(BaseAttribute attribute, AttributeCallback callback,
            String connectorUuidStr) throws AttributeException {
        if (callback == null || callback.getDependsOn() == null) {
            return;
        }
        if (callback.getCallbackContext() != null) {
            throw new AttributeException("Attribute callback cannot declare both dependsOn and callbackContext",
                    attribute.getUuid(), attribute.getName(), attribute.getType(), connectorUuidStr);
        }
        if (attribute instanceof DataAttribute dataAttribute
                && dataAttribute.getContentType() == AttributeContentType.RESOURCE) {
            throw new AttributeException("Attribute with Resource Content Type cannot declare a dependsOn callback",
                    attribute.getUuid(), attribute.getName(), attribute.getType(), connectorUuidStr);
        }
    }

    private static void validateAttributeProperties(BaseAttribute attribute, String connectorUuidStr)
            throws AttributeException {
        String label;
        boolean readOnly;
        boolean list;
        boolean multiSelect;
        boolean hasCallback;
        boolean hasContent;
        boolean extensibleList;
        AttributeResource attributeResource = null;
        if (attribute.getType() == AttributeType.CUSTOM) {
            CustomAttributeV3 customAttribute = (CustomAttributeV3) attribute;
            if (customAttribute.getProperties() == null) {
                throw new AttributeException("Attribute does not have properties", attribute.getUuid(),
                        attribute.getName(), attribute.getType(), connectorUuidStr);
            }
            label = customAttribute.getProperties().getLabel();
            readOnly = customAttribute.getProperties().isReadOnly();
            list = customAttribute.getProperties().isList();
            multiSelect = customAttribute.getProperties().isMultiSelect();
            hasCallback = false;
            hasContent = customAttribute.getContent() != null && !customAttribute.getContent().isEmpty();
            extensibleList = customAttribute.getProperties().isExtensibleList();
        } else {
            DataAttribute dataAttribute = (DataAttribute) attribute;
            if (dataAttribute.getProperties() == null) {
                throw new AttributeException("Attribute does not have properties", attribute.getUuid(),
                        attribute.getName(), attribute.getType(), connectorUuidStr);
            }
            label = dataAttribute.getProperties().getLabel();
            readOnly = dataAttribute.getProperties().isReadOnly();
            list = dataAttribute.getProperties().isList();
            multiSelect = dataAttribute.getProperties().isMultiSelect();
            hasCallback = dataAttribute.getAttributeCallback() != null;
            hasContent = dataAttribute.getContent() != null
                    && !((List<? extends AttributeContent>) dataAttribute.getContent()).isEmpty();
            attributeResource = dataAttribute.getProperties().getResource();
            extensibleList = dataAttribute.getProperties().isExtensibleList();
        }

        if (label == null || label.isBlank()) {
            throw new AttributeException("Attribute does not have label", attribute.getUuid(), attribute.getName(),
                    attribute.getType(), connectorUuidStr);
        }

        if (multiSelect && !list) {
            throw new AttributeException("Attribute has to be defined as list to be multiselect", attribute.getUuid(),
                    attribute.getName(), attribute.getType(), connectorUuidStr);
        }

        if (extensibleList && !list) {
            throw new AttributeException("Attribute has to be defined as list to be extensible list",
                    attribute.getUuid(), attribute.getName(), attribute.getType(), connectorUuidStr);
        }
        validateResourceAttributeProperties(attribute, connectorUuidStr, attributeResource, hasCallback);

        validateReadOnlyAttributeProperties(attribute, connectorUuidStr, readOnly, hasCallback, hasContent, list);
    }

    private static void validateReadOnlyAttributeProperties(BaseAttribute attribute, String connectorUuidStr,
            boolean readOnly, boolean hasCallback, boolean hasContent, boolean list) throws AttributeException {
        if (readOnly) {
            if (hasCallback) {
                throw new AttributeException("Read only attribute cannot have callback", attribute.getUuid(),
                        attribute.getName(), attribute.getType(), connectorUuidStr);
            }
            if (!hasContent) {
                throw new AttributeException("Read only attribute must define its content", attribute.getUuid(),
                        attribute.getName(), attribute.getType(), connectorUuidStr);
            }
            if (list) {
                throw new AttributeException("Read only attribute cannot be list", attribute.getUuid(),
                        attribute.getName(), attribute.getType(), connectorUuidStr);
            }
        }
    }

    private static void validateResourceAttributeProperties(BaseAttribute attribute, String connectorUuidStr,
            AttributeResource attributeResource, boolean hasCallback) throws AttributeException {
        if (attribute instanceof DataAttribute dataAttribute
                && dataAttribute.getContentType() == AttributeContentType.RESOURCE) {
            if (attributeResource == null) {
                throw new AttributeException(
                        "Attribute with Resource Content Type is missing resource type in properties",
                        attribute.getUuid(), attribute.getName(), attribute.getType(), connectorUuidStr);
            }
            // A Core-side valueSource (anything other than NONE / CONNECTOR_CALLBACK) resolves content without a
            // connector callback
            boolean hasCoreValueSource = attribute instanceof DataAttributeV3 v3 && v3.getValueSource() != null
                    && v3.getValueSource().getKind() != null && v3.getValueSource().getKind() != ValueSourceType.NONE
                    && v3.getValueSource().getKind() != ValueSourceType.CONNECTOR_CALLBACK;
            if (!hasCallback && !hasCoreValueSource) {
                throw new AttributeException("Attribute with Resource Content Type is missing callback",
                        attribute.getUuid(), attribute.getName(), attribute.getType(), connectorUuidStr);
            }
            // Deleting the referenced object looks for its stored references, which only a plain value shows.
            if (dataAttribute.getProperties().getProtectionLevel() == ProtectionLevel.ENCRYPTED) {
                throw new AttributeException("Attribute with Resource Content Type cannot be encrypted",
                        attribute.getUuid(), attribute.getName(), attribute.getType(), connectorUuidStr);
            }
        }
    }

    private static Supplier<Map<String, String>> lazyCodeToOidMap() {
        return new Supplier<>() {
            private Map<String, String> cached;

            @Override
            public Map<String, String> get() {
                if (cached == null) {
                    cached = OidHandler.getCodeToOidMap();
                }
                return cached;
            }
        };
    }

    private static void validateFieldMapping(DataAttributeV3 attribute, String connectorUuidStr,
            Supplier<Map<String, String>> codeToOidMap, boolean rejectStructuredOpaque) throws AttributeException {
        if (attribute.getContentType() != AttributeContentType.STRING
                && attribute.getContentType() != AttributeContentType.TEXT) {
            throw new AttributeException("fieldMapping is only valid for attributes with STRING or TEXT content type",
                    attribute.getUuid(), attribute.getName(), attribute.getType(), connectorUuidStr);
        }
        FieldMapping fieldMapping = attribute.getFieldMapping();
        if (fieldMapping.getObjectType() == null) {
            throw new AttributeException("fieldMapping.objectType is required", attribute.getUuid(),
                    attribute.getName(), attribute.getType(), connectorUuidStr);
        }
        if (fieldMapping.getFields() == null || fieldMapping.getFields().isEmpty()) {
            throw new AttributeException("fieldMapping.fields must not be empty", attribute.getUuid(),
                    attribute.getName(), attribute.getType(), connectorUuidStr);
        }
        for (MappedField field : fieldMapping.getFields()) {
            validateMappedField(attribute, field, connectorUuidStr, codeToOidMap, rejectStructuredOpaque);
        }
        rejectDuplicateExtensionOids(attribute, fieldMapping, connectorUuidStr);
    }

    /**
     * Rejects a single mapping that declares the same extension OID on more than one EXTENSION field.
     * <p>
     * Scope is deliberately narrow: extension-vs-extension collisions within one {@link FieldMapping}. At definition
     * time we cannot know whether both a SAN field and an explicit {@code subjectAltName}-OID extension field will
     * actually be populated, nor whether two separate definitions will project onto the same request, so those
     * collisions are intentionally deferred to request time in {@code CertificateRequestAttributeProjector}.
     */
    private static void rejectDuplicateExtensionOids(DataAttributeV3 attribute, FieldMapping fieldMapping,
            String connectorUuidStr) throws AttributeException {
        Set<String> seenExtensionOids = new HashSet<>();
        for (MappedField field : fieldMapping.getFields()) {
            // A structured target claims its implied OID here too, or a definition declaring the same
            // structured target twice would save cleanly and then fail every projection.
            String extensionOid = field instanceof ExtensionMappedField ext
                    ? ext.getExtensionOid()
                    : StructuredExtensionCodec.oidFor(field);
            if (extensionOid != null && !seenExtensionOids.add(extensionOid)) {
                throw new AttributeException(
                        "fieldMapping declares certificate extension OID '%s' more than once; an extension may appear only once (RFC 5280)"
                                .formatted(extensionOid),
                        attribute.getUuid(), attribute.getName(), attribute.getType(), connectorUuidStr);
            }
        }
    }

    private static void validateMappedField(DataAttributeV3 attribute, MappedField field, String connectorUuidStr,
            Supplier<Map<String, String>> codeToOidMap, boolean rejectStructuredOpaque) throws AttributeException {
        if (field.getFieldType() == null) {
            throw new AttributeException("fieldMapping field is missing fieldType", attribute.getUuid(),
                    attribute.getName(), attribute.getType(), connectorUuidStr);
        }
        String structuredOid = StructuredExtensionCodec.oidFor(field);
        if (structuredOid != null) {
            validateStructuredMappedField(attribute, connectorUuidStr, structuredOid);
            return;
        }
        switch (field) {
            case RdnMappedField rdn -> validateRdnMappedField(attribute, connectorUuidStr, codeToOidMap, rdn);
            case SanMappedField san -> {
                if (san.getGeneralNameType() == null) {
                    throw new AttributeException("fieldMapping SAN field is missing generalNameType",
                            attribute.getUuid(), attribute.getName(), attribute.getType(), connectorUuidStr);
                }
                if (san.getGeneralNameType() == GeneralNameType.OTHER_NAME
                        && !OidHandler.isOid(san.getOtherNameOid())) {
                    throw new AttributeException(
                            "fieldMapping SAN field of type OTHER_NAME is missing otherNameOid or it is not a valid OID",
                            attribute.getUuid(), attribute.getName(), attribute.getType(), connectorUuidStr);
                }
            }
            case ExtensionMappedField ext ->
                validateExtensionMappedField(attribute, connectorUuidStr, ext, rejectStructuredOpaque);
            default ->
                throw new AttributeException("Unexpected MappedField subtype: " + field.getClass().getSimpleName(),
                        attribute.getUuid(), attribute.getName(), attribute.getType(), connectorUuidStr);
        }
    }

    private static void validateExtensionMappedField(DataAttributeV3 attribute, String connectorUuidStr,
            ExtensionMappedField ext, boolean rejectStructuredOpaque) throws AttributeException {
        String extOid = ext.getExtensionOid();
        if (extOid == null || extOid.isBlank()) {
            throw new AttributeException("fieldMapping EXTENSION field is missing extensionOid", attribute.getUuid(),
                    attribute.getName(), attribute.getType(), connectorUuidStr);
        }

        // SAN is parsed out of the extension list into subjectAltNames, so an extension mapping on it
        // would silently never match.
        if (Extension.subjectAlternativeName.getId().equals(extOid)) {
            throw new AttributeException(
                    "fieldMapping EXTENSION OID '%s' is the Subject Alternative Name; use the SAN mapping target instead"
                            .formatted(extOid),
                    attribute.getUuid(), attribute.getName(), attribute.getType(), connectorUuidStr);
        }

        // Once a structured target exists for an extension, the base64-DER route to it is closed for
        // authoring - the same treatment subjectAltName gets above.
        String structuredTarget = StructuredExtensionCodec.structuredTargetName(extOid);
        if (rejectStructuredOpaque && structuredTarget != null) {
            throw new AttributeException(
                    "fieldMapping EXTENSION OID '%s' has a structured mapping target; use the %s mapping target instead"
                            .formatted(extOid, structuredTarget),
                    attribute.getUuid(), attribute.getName(), attribute.getType(), connectorUuidStr);
        }

        SystemOid systemOid = SystemOid.fromOID(extOid);
        boolean systemExtension = systemOid != null && systemOid.getCategory() == OidCategory.CERTIFICATE_EXTENSION;

        // Extension OID must be registered so the platform knows defaultCritical and valueEncoding
        Map<String, OidRecord> registry = OidHandler.getOidCache(OidCategory.CERTIFICATE_EXTENSION);
        if (!systemExtension && (registry == null || registry.get(extOid) == null)) {
            throw new AttributeException(
                    "fieldMapping EXTENSION OID '%s' is not registered in the OID registry".formatted(extOid),
                    attribute.getUuid(), attribute.getName(), attribute.getType(), connectorUuidStr);
        }
    }

    /**
     * Validates a structured mapping target: the attribute must be a list, must declare the items it permits (or opt
     * out with an extensible list), and every declared item must be one the target accepts.
     *
     * <p>
     * A structured target is therefore always a <em>permitted</em> set and never a pinned one: {@code readOnly} would
     * express "exactly these", but a read-only attribute cannot be a list, and a set-valued target must be.
     */
    private static void validateStructuredMappedField(DataAttributeV3 attribute, String connectorUuidStr,
            String extensionOid) throws AttributeException {
        String target = StructuredExtensionCodec.structuredTargetName(extensionOid);
        DataAttributeProperties properties = attribute.getProperties();
        if (properties == null || !properties.isList()) {
            throw new AttributeException(
                    "fieldMapping %s target requires a list attribute; its value is a set of items".formatted(target),
                    attribute.getUuid(), attribute.getName(), attribute.getType(), connectorUuidStr);
        }
        List<String> items = StructuredExtensionCodec.permittedItems(attribute);
        if (items.isEmpty() && !properties.isExtensibleList()) {
            throw new AttributeException(
                    "fieldMapping %s target declares no permitted items; declare the allowed content or set extensibleList"
                            .formatted(target),
                    attribute.getUuid(), attribute.getName(), attribute.getType(), connectorUuidStr);
        }
        for (String item : items) {
            String rejection = rejectStructuredItem(extensionOid, item);
            if (rejection != null) {
                throw new AttributeException("fieldMapping %s target %s".formatted(target, rejection),
                        attribute.getUuid(), attribute.getName(), attribute.getType(), connectorUuidStr);
            }
        }
    }

    /**
     * Why {@code item} is not something the target accepts, or {@code null} when it is. The three cases are worth
     * distinguishing: an operator who types an extended-key-usage code where an OID belongs, and one who names a
     * purpose nobody registered, need different things done about it.
     */
    private static String rejectStructuredItem(String extensionOid, String item) {
        if (StructuredExtensionCodec.KEY_USAGE_OID.equals(extensionOid)) {
            try {
                CertificateKeyUsage.fromCode(item);
                return null;
            } catch (IllegalArgumentException e) {
                return "declares '%s', which is not a key usage".formatted(item);
            }
        }
        if (!OidHandler.isOid(item)) {
            return "declares '%s', which is not a dotted-decimal OID; extended key usage purposes are identified by OID"
                    .formatted(item);
        }
        if (!isRegisteredExtendedKeyUsagePurpose(item)) {
            return "declares '%s', which is not registered as an extended key usage purpose; register it under the %s OID category first"
                    .formatted(item, OidCategory.EXTENDED_KEY_USAGE.getLabel());
        }
        return null;
    }

    /** A purpose is valid when it is a system EXTENDED_KEY_USAGE OID or a row registered under that category. */
    private static boolean isRegisteredExtendedKeyUsagePurpose(String purposeOid) {
        SystemOid systemOid = SystemOid.fromOID(purposeOid);
        if (systemOid != null && systemOid.getCategory() == OidCategory.EXTENDED_KEY_USAGE) {
            return true;
        }
        Map<String, OidRecord> registry = OidHandler.getOidCache(OidCategory.EXTENDED_KEY_USAGE);
        return registry != null && registry.get(purposeOid) != null;
    }

    private static void validateRdnMappedField(DataAttributeV3 attribute, String connectorUuidStr,
            Supplier<Map<String, String>> codeToOidMap, RdnMappedField rdn) throws AttributeException {
        if (rdn.getRdn() == null || rdn.getRdn().isBlank()) {
            throw new AttributeException("fieldMapping RDN field is missing rdn", attribute.getUuid(),
                    attribute.getName(), attribute.getType(), connectorUuidStr);
        }
        // Dotted-decimal OIDs are always valid; short codes must resolve via OidHandler at build time
        String rdnValue = rdn.getRdn();
        boolean isOid = OidHandler.isOid(rdnValue);
        if (!isOid && !codeToOidMap.get().containsKey(rdnValue)) {
            throw new AttributeException("fieldMapping RDN code '%s' is not a known RDN code".formatted(rdnValue),
                    attribute.getUuid(), attribute.getName(), attribute.getType(), connectorUuidStr);
        }
    }

    public static void validateRequestDataAttributes(List<? extends BaseAttribute> definitions,
            List<? extends RequestAttribute> requestAttributes, boolean strict) throws ValidationException {
        if (definitions == null) {
            definitions = new ArrayList<>();
        }
        if (requestAttributes == null) {
            requestAttributes = new ArrayList<>();
        }

        Map<UUID, DataAttributeV2> mappedDefinitions = definitions
                .stream()
                .filter(d -> d.getType() == AttributeType.DATA)
                .collect(Collectors
                        .toMap(baseAttribute -> UUID.fromString(baseAttribute.getUuid()), a -> (DataAttributeV2) a));
        Map<String, RequestAttribute> mappedRequestAttributes = requestAttributes
                .stream()
                .collect(Collectors.toMap(requestAttribute -> requestAttribute.getUuid().toString(), a -> a));

        if (strict) {
            for (RequestAttribute requestAttribute : requestAttributes) {
                if (mappedDefinitions.get(requestAttribute.getUuid()) == null) {
                    throw new ValidationException(
                            "Request attribute '%s' does not have definition".formatted(requestAttribute.getName()));
                }
            }
        }

        for (DataAttributeV2 definition : mappedDefinitions.values()) {
            RequestAttribute requestAttribute = mappedRequestAttributes.get(definition.getUuid());
            if (requestAttribute == null) {
                if (definition.getProperties().isRequired()) {
                    throw new ValidationException(
                            "Missing Request attribute for required attribute '%s'".formatted(definition.getName()));
                }
                continue;
            }

            // compare name and content type
            if (!definition.getName().equals(requestAttribute.getName())) {
                throw new ValidationException(
                        "Data attribute with UUID '%s' and name '%s' has different name in request attribute: '%s'"
                                .formatted(definition.getUuid(), definition.getName(), requestAttribute.getName()));
            }
            if (!definition.getContentType().equals(requestAttribute.getContentType())) {
                throw new ValidationException(
                        "Data attribute '%s' of content type '%s' has different content type in request attribute: '%s'"
                                .formatted(definition.getName(), definition.getContentType().getLabel(),
                                        requestAttribute.getContentType().getLabel()));
            }
        }
    }

    public List<ResponseAttribute> getRequestDataAttributesContent(List<BaseAttribute> definitions,
            List<? extends RequestAttribute> requestAttributes) throws ValidationException {
        if (definitions == null) {
            definitions = new ArrayList<>();
        }
        if (requestAttributes == null) {
            requestAttributes = new ArrayList<>();
        }

        List<ResponseAttribute> responseAttributes = new ArrayList<>();
        Map<String, DataAttribute> mappedDefinitions = definitions
                .stream()
                .filter(d -> d.getType() == AttributeType.DATA)
                .collect(Collectors.toMap(BaseAttribute::getUuid, a -> (DataAttribute) a));
        for (RequestAttribute requestAttribute : requestAttributes) {
            DataAttribute definition = mappedDefinitions.get(requestAttribute.getUuid().toString());
            if (definition == null) {
                continue;
            }
            responseAttributes
                    .add(AttributeVersionHelper
                            .getResponseAttribute(requestAttribute.getUuid(), requestAttribute.getName(),
                                    definition.getProperties().getLabel(), requestAttribute.getContent(),
                                    requestAttribute.getContentType(), definition.getType(),
                                    requestAttribute.getVersion().getVersion()));
        }
        return responseAttributes;
    }

    public List<RequestAttribute> applySecurityFilterForRequestAttributes(List<RequestAttribute> requestAttributes) {
        SecurityResourceFilter securityResourceFilter = loadCustomAttributesSecurityResourceFilter();
        if (securityResourceFilter == null) {
            return requestAttributes;
        }

        if (securityResourceFilter.areOnlySpecificObjectsAllowed()) {
            return requestAttributes
                    .stream()
                    .filter(a -> securityResourceFilter.getAllowedObjects().contains(a.getUuid()))
                    .toList();
        } else {
            return requestAttributes
                    .stream()
                    .filter(a -> !securityResourceFilter.getForbiddenObjects().contains(a.getUuid()))
                    .toList();
        }
    }

    public void validateCustomAttributesContent(Resource resource, List<RequestAttribute> attributes)
            throws ValidationException {
        logger.debug("Validating custom attributes: {}", attributes);
        SecurityResourceFilter securityResourceFilter = loadCustomAttributesSecurityResourceFilter();
        validateCustomAttributesContent(resource, attributes, securityResourceFilter);
    }

    public void validateWritableCustomAttributesContent(Resource resource, List<RequestAttribute> attributes,
            SecurityResourceFilter securityResourceFilter) throws ValidationException {
        List<RequestAttribute> requestedAttributes = attributes == null ? List.of() : attributes;
        if (securityResourceFilter != null && !requestedAttributes.isEmpty()) {
            Map<String, UUID> definitionUuidsByName = attributeRelationRepository
                    .findByResourceAndAttributeDefinitionType(resource, AttributeType.CUSTOM)
                    .stream()
                    .collect(Collectors
                            .toMap(relation -> relation.getAttributeDefinition().getName(),
                                    relation -> relation.getAttributeDefinition().getUuid()));
            List<ValidationError> unknownAttributes = requestedAttributes
                    .stream()
                    .filter(attribute -> !definitionUuidsByName.containsKey(attribute.getName()))
                    .map(attribute -> ValidationError
                            .create("Content for custom attribute {} is provided but resource {} is not associated with it",
                                    attribute.getName(), resource.getLabel()))
                    .toList();
            if (!unknownAttributes.isEmpty()) {
                throw new ValidationException(unknownAttributes);
            }
            List<String> forbiddenNames = requestedAttributes.stream().filter(attribute -> {
                UUID definitionUuid = definitionUuidsByName.get(attribute.getName());
                return securityResourceFilter.areOnlySpecificObjectsAllowed()
                        ? !securityResourceFilter.getAllowedObjects().contains(definitionUuid)
                        : securityResourceFilter.getForbiddenObjects().contains(definitionUuid);
            }).map(RequestAttribute::getName).distinct().toList();
            if (!forbiddenNames.isEmpty()) {
                throw new ValidationException(ValidationError
                        .create("Not allowed to set custom attributes: {}", String.join(", ", forbiddenNames)));
            }
        }
        validateCustomAttributesContent(resource, requestedAttributes, securityResourceFilter);
    }

    public void validateCustomAttributesContent(Resource resource, List<RequestAttribute> attributes,
            SecurityResourceFilter securityResourceFilter) throws ValidationException {
        if (attributes == null) {
            attributes = new ArrayList<>();
        }

        List<AttributeRelation> relations = attributeRelationRepository
                .findByResourceAndAttributeDefinitionType(resource, AttributeType.CUSTOM);
        Set<String> relatedNames = relations
                .stream()
                .map(relation -> relation.getAttributeDefinition().getName())
                .collect(Collectors.toSet());

        // filter definitions that are not allowed for user
        Map<String, AttributeDefinition> definitionsMapping;
        if (securityResourceFilter != null) {
            if (securityResourceFilter.areOnlySpecificObjectsAllowed()) {
                definitionsMapping = relations
                        .stream()
                        .filter(r -> securityResourceFilter
                                .getAllowedObjects()
                                .contains(r.getAttributeDefinition().getUuid()))
                        .collect(Collectors
                                .toMap(r -> r.getAttributeDefinition().getName(),
                                        AttributeRelation::getAttributeDefinition));
                attributes = attributes
                        .stream()
                        .filter(a -> !relatedNames.contains(a.getName()) || definitionsMapping.containsKey(a.getName()))
                        .toList();
            } else {
                definitionsMapping = relations
                        .stream()
                        .filter(r -> !securityResourceFilter
                                .getForbiddenObjects()
                                .contains(r.getAttributeDefinition().getUuid()))
                        .collect(Collectors
                                .toMap(r -> r.getAttributeDefinition().getName(),
                                        AttributeRelation::getAttributeDefinition));
                attributes = attributes
                        .stream()
                        .filter(a -> !relatedNames.contains(a.getName()) || definitionsMapping.containsKey(a.getName()))
                        .toList();
            }
        } else {
            definitionsMapping = relations
                    .stream()
                    .collect(Collectors
                            .toMap(r -> r.getAttributeDefinition().getName(),
                                    AttributeRelation::getAttributeDefinition));
        }

        // no attributes to validate
        if (definitionsMapping.isEmpty() && attributes.isEmpty()) {
            return;
        }

        // check for custom attributes specific validation
        List<ValidationError> errors = new ArrayList<>();
        for (RequestAttribute attribute : attributes) {
            AttributeDefinition definition = definitionsMapping.get(attribute.getName());
            if (definition == null) {
                errors
                        .add(ValidationErrorWithProblemCause
                                .naming(attribute.getName(),
                                        "Content for custom attribute {} is provided but resource {} is not associated with it",
                                        attribute.getName(), resource.getLabel()));
                continue;
            }
            if (!Boolean.TRUE.equals(definition.isEnabled())) {
                errors
                        .add(ValidationErrorWithProblemCause
                                .naming(attribute.getName(),
                                        "Content for custom attribute {} is provided but attribute is disabled",
                                        attribute.getName()));
            }
        }

        // check for general attributes validation
        if (errors.isEmpty()) {
            errors = validateAttributesContent(definitionsMapping, attributes);
        }
        if (!errors.isEmpty()) {
            throw new ValidationException(errors);
        }
    }

    /**
     * A filter that allows only the custom attributes of the resource that the request names, for a caller without
     * attribute permissions. Refuses content of another type than its attribute declares.
     */
    public SecurityResourceFilter createFilterOfSentCustomAttributes(Resource resource,
            List<RequestAttribute> attributes) throws ValidationException {
        List<String> sentDefinitionUuids = new ArrayList<>();
        List<ValidationError> errors = new ArrayList<>();
        if (attributes != null && !attributes.isEmpty()) {
            Map<String, AttributeDefinition> definitions = attributeRelationRepository
                    .findByResourceAndAttributeDefinitionType(resource, AttributeType.CUSTOM)
                    .stream()
                    .map(AttributeRelation::getAttributeDefinition)
                    .collect(Collectors.toMap(AttributeDefinition::getName, Function.identity()));
            // the content validation refuses the attributes that the resource does not have
            for (RequestAttribute attribute : attributes) {
                if (attribute == null) {
                    errors.add(ValidationError.create("Custom attribute must not be null"));
                    continue;
                }
                AttributeDefinition definition = definitions.get(attribute.getName());
                if (definition != null) {
                    sentDefinitionUuids.add(definition.getUuid().toString());
                    if (!isContentOfType(definition.getContentType(), attribute)) {
                        errors
                                .add(ValidationErrorWithProblemCause
                                        .naming(attribute.getName(),
                                                "Content for custom attribute {} is not of type {}",
                                                attribute.getName(), definition.getContentType().getLabel()));
                    }
                }
            }
        }
        if (!errors.isEmpty()) {
            throw new ValidationException(errors);
        }
        return new SecurityResourceFilter(sentDefinitionUuids, List.of(), true);
    }

    private static boolean isContentOfType(AttributeContentType declaredType, RequestAttribute attribute) {
        if (attribute.getContentType() != null && attribute.getContentType() != declaredType) {
            return false;
        }
        List<? extends AttributeContent> content = attribute.getContent();
        return content == null || content.stream().allMatch(item -> isItemOfType(declaredType, item));
    }

    private static boolean isItemOfType(AttributeContentType declaredType, AttributeContent item) {
        if (item == null) {
            return false;
        }
        if (!(item instanceof BaseAttributeContentV2<?>)) {
            return item.getContentType() == declaredType;
        }
        // a v2 item does not name its type and holds the plain JSON value, which the mapper would coerce
        Object data = item.getData();
        if (!jsonValueClass(declaredType).isInstance(data)) {
            return false;
        }
        try {
            ATTRIBUTES_OBJECT_MAPPER.convertValue(data, declaredType.getContentDataClass());
            return true;
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    private static Class<?> jsonValueClass(AttributeContentType contentType) {
        return switch (contentType) {
            case STRING, TEXT, DATE, TIME, DATETIME -> String.class;
            case INTEGER -> Integer.class;
            case FLOAT -> Number.class;
            case BOOLEAN -> Boolean.class;
            default -> Object.class;
        };
    }

    public void deleteConnectorAttributeDefinitionsContent(UUID connectorUuid) {
        // delete data attributes with content
        logger.debug("Deleting data attribute definitions for connector with UUID {}", connectorUuid);
        attributeContent2ObjectRepository
                .deleteByAttributeContentItemAttributeDefinitionTypeAndConnectorUuid(AttributeType.DATA, connectorUuid);
        attributeContentItemRepository
                .deleteByAttributeDefinitionTypeAndAttributeDefinitionConnectorUuid(AttributeType.DATA, connectorUuid);
        Long deletedDefinitions = attributeDefinitionRepository
                .deleteByTypeAndConnectorUuid(AttributeType.DATA, connectorUuid);
        logger
                .debug("Deleted {} data attribute definitions for connector with UUID {}", deletedDefinitions,
                        connectorUuid);

        // delete group attributes; since attribute content items are never created for GROUP attributes, it is enough
        // to delete the attribute definitions
        logger.debug("Deleting group attribute definitions for connector with UUID {}", connectorUuid);
        Long deletedGroupDefinitions = attributeDefinitionRepository
                .deleteByTypeAndConnectorUuid(AttributeType.GROUP, connectorUuid);
        logger
                .debug("Deleted {} group attribute definitions for connector with UUID {}", deletedGroupDefinitions,
                        connectorUuid);

        // remove connector reference from metadata definitions and content
        // WARNING: connector uuid is removed from all content disregarding attribute type since connector data
        // attributes content was already removed in step before and custom attributes are not linked to connector so it
        // is safe
        attributeDefinitionRepository.removeConnectorByTypeAndConnectorUuid(AttributeType.META, connectorUuid);
        attributeContent2ObjectRepository.removeConnectorByConnectorUuid(connectorUuid);
        attributeSearchFieldCatalogue.evictAll();
    }

    public void deleteAttributeDefinition(AttributeType attributeType, UUID definitionUuid) throws NotFoundException {
        AttributeDefinition definition = attributeDefinitionRepository
                .findByUuidAndType(definitionUuid, attributeType)
                .orElseThrow(() -> new NotFoundException(AttributeDefinition.class, definitionUuid.toString()));
        deleteAllAttributeDefinitionContent(definitionUuid);
        attributeDefinitionRepository.delete(definition);
    }

    public void deleteAttributeDefinition(AttributeType attributeType, UUID connectorUuid, UUID attributeUuid,
            String name) throws NotFoundException {
        AttributeDefinition definition = attributeDefinitionRepository
                .findByTypeAndConnectorUuidAndAttributeUuidAndName(attributeType, connectorUuid, attributeUuid, name)
                .orElseThrow(() -> new NotFoundException(AttributeDefinition.class, attributeUuid));
        deleteAllAttributeDefinitionContent(definition.getUuid());
        attributeDefinitionRepository.delete(definition);
    }

    /**
     * Deletes <em>all</em> attribute content rows for the given object across every version, including unversioned
     * rows.
     *
     * <p>
     * This is the correct method when the owning entity is being permanently removed and its entire attribute history
     * should be purged. To delete only the attribute content that belongs to one specific version (e.g. when pruning
     * old version history), use {@link #deleteObjectAttributeContentForVersion} instead.
     */
    public void deleteObjectAttributeContent(Resource objectType, UUID objectUuid) {
        logger.debug("Deleting the attribute content for resource {} with UUID: {}", objectType.getLabel(), objectUuid);
        Long deletedCount = attributeContent2ObjectRepository.deleteByObjectTypeAndObjectUuid(objectType, objectUuid);
        logger
                .debug("Deleted {} attribute content items for {} with UUID {}", deletedCount, objectType.getLabel(),
                        objectUuid);
    }

    /**
     * Deletes all attribute content rows that belong to a single version of a versioned object, leaving every other
     * version (and any unversioned rows) untouched.
     *
     * <p>
     * This is the version-scoped complement of {@link #deleteObjectAttributeContent}. Use it when you want to prune
     * attribute data for one specific version without affecting the rest of the object's attribute history — for
     * example, when rolling back or expiring an old resource version.
     *
     * <p>
     * {@link #deleteObjectAttributeContent} remains the correct choice for full object deletion, because it removes
     * every attribute row regardless of version.
     */
    public void deleteObjectAttributeContentForVersion(Resource objectType, UUID objectUuid, Integer version) {
        if (version == null) {
            throw new IllegalArgumentException("deleteObjectAttributeContentForVersion requires a non-null version; "
                    + "use deleteObjectAttributeContent to remove content across all versions");
        }
        logger
                .debug("Deleting attribute content for resource {} with UUID: {} version: {}", objectType.getLabel(),
                        objectUuid, version);
        Long deletedCount = attributeContent2ObjectRepository
                .deleteByObjectTypeAndObjectUuidAndObjectVersion(objectType, objectUuid, version);
        logger
                .debug("Deleted {} attribute content items for {} with UUID {} version {}", deletedCount,
                        objectType.getLabel(), objectUuid, version);
    }

    /**
     * Maps the attribute values of one object to another object of the same type as well. The values are not validated
     * again: the target takes over what the source was given.
     */
    public void copyObjectAttributeContent(Resource objectType, UUID sourceObjectUuid, UUID targetObjectUuid) {
        copyMappings(attributeContent2ObjectRepository.findByObjectTypeAndObjectUuid(objectType, sourceObjectUuid),
                targetObjectUuid);
    }

    /** Copies stored custom mappings without resolving their values or applying caller visibility. */
    public void copyObjectCustomAttributeContent(Resource objectType, UUID sourceObjectUuid, UUID targetObjectUuid) {
        copyMappings(attributeContent2ObjectRepository
                .findByObjectTypeAndObjectUuidAndAttributeContentItemAttributeDefinitionType(objectType,
                        sourceObjectUuid, AttributeType.CUSTOM),
                targetObjectUuid);
    }

    private void copyMappings(List<AttributeContent2Object> mappings, UUID targetObjectUuid) {
        List<AttributeContent2Object> copies = mappings
                .stream()
                .map(mapping -> copyMapping(mapping, targetObjectUuid))
                .toList();
        attributeContent2ObjectRepository.saveAll(copies);
    }

    private static AttributeContent2Object copyMapping(AttributeContent2Object mapping, UUID objectUuid) {
        AttributeContent2Object copy = new AttributeContent2Object();
        copy.setConnectorUuid(mapping.getConnectorUuid());
        copy.setAttributeContentItemUuid(mapping.getAttributeContentItemUuid());
        copy.setObjectType(mapping.getObjectType());
        copy.setObjectUuid(objectUuid);
        copy.setSourceObjectType(mapping.getSourceObjectType());
        copy.setSourceObjectUuid(mapping.getSourceObjectUuid());
        copy.setSourceObjectName(mapping.getSourceObjectName());
        copy.setOrder(mapping.getOrder());
        copy.setPurpose(mapping.getPurpose());
        copy.setObjectVersion(mapping.getObjectVersion());
        return copy;
    }

    public void bulkDeleteObjectAttributeContent(Resource objectType, List<UUID> objectUuids) {
        logger
                .debug("Deleting the attribute content for resource {} with UUIDs: {}", objectType.getLabel(),
                        objectUuids);
        int deletedCount = attributeContent2ObjectRepository.deleteByObjectTypeAndObjectUuidIn(objectType, objectUuids);
        logger
                .debug("Deleted {} attribute content items for {} with UUIDs {}", deletedCount, objectType.getLabel(),
                        objectUuids);
    }

    public void deleteObjectAttributesContent(AttributeType attributeType, ObjectAttributeContentInfo contentInfo) {
        logger
                .debug("Deleting the {} attribute content for resource {} with UUID {}. Info: {}",
                        attributeType.getLabel(), contentInfo.objectType().getLabel(), contentInfo.objectUuid(),
                        contentInfo);
        Long deletedCount = attributeContent2ObjectRepository
                .deleteByAttributeContentItemAttributeDefinitionTypeAndConnectorUuidAndObjectTypeAndObjectUuidAndSourceObjectTypeAndSourceObjectUuid(
                        attributeType, contentInfo.connectorUuid(), contentInfo.objectType(), contentInfo.objectUuid(),
                        contentInfo.sourceObjectType(), contentInfo.sourceObjectUuid());
        logger
                .debug("Deleted {} attribute content items for {} with UUID {}", deletedCount,
                        contentInfo.objectType().getLabel(), contentInfo.objectUuid());
    }

    public void deleteObjectAttributesContentBySource(AttributeType attributeType, UUID connectorUuid,
            Resource objectType, Resource sourceObjectType, UUID sourceObjectUuid) {
        logger
                .debug("Deleting {} attribute content for all {} objects with source {} {}", attributeType.getLabel(),
                        objectType.getLabel(), sourceObjectType.getLabel(), sourceObjectUuid);
        Long deletedCount = attributeContent2ObjectRepository
                .deleteByAttributeContentItemAttributeDefinitionTypeAndConnectorUuidAndObjectTypeAndSourceObjectTypeAndSourceObjectUuid(
                        attributeType, connectorUuid, objectType, sourceObjectType, sourceObjectUuid);
        logger
                .debug("Deleted {} attribute content items for {} objects with source {} {}", deletedCount,
                        objectType.getLabel(), sourceObjectType.getLabel(), sourceObjectUuid);
    }

    public void deleteOperationObjectAttributesContent(AttributeType attributeType,
            ObjectAttributeContentInfo contentInfo) {
        logger
                .debug("Deleting the {} attribute content of operation {} for resource {} with UUID {} version {}. Info: {}",
                        attributeType.getLabel(), contentInfo.operation(), contentInfo.objectType().getLabel(),
                        contentInfo.objectUuid(), contentInfo.objectVersion(), contentInfo);
        Long deletedCount;
        if (contentInfo.objectVersion() != null) {
            // Versioned: target only the specified version's rows via the @Modifying @Query.
            deletedCount = attributeContent2ObjectRepository
                    .deleteOperationObjectAttributesByVersion(attributeType, contentInfo.operation(),
                            contentInfo.purpose(), contentInfo.connectorUuid(), contentInfo.objectType(),
                            contentInfo.objectUuid(), contentInfo.objectVersion(), contentInfo.sourceObjectType(),
                            contentInfo.sourceObjectUuid());
        } else {
            // Unversioned (with or without purpose): use the explicit @Modifying @Query that
            // (a) handles null operation via IS NULL matching instead of equality,
            // (b) is scoped to objectVersion IS NULL so it cannot accidentally remove versioned rows.
            deletedCount = attributeContent2ObjectRepository
                    .deleteOperationObjectAttributesUnversioned(attributeType, contentInfo.operation(),
                            contentInfo.purpose(), contentInfo.connectorUuid(), contentInfo.objectType(),
                            contentInfo.objectUuid(), contentInfo.sourceObjectType(), contentInfo.sourceObjectUuid());
        }
        logger
                .debug("Deleted {} attribute content items for {} with UUID {} version {}", deletedCount,
                        contentInfo.objectType().getLabel(), contentInfo.objectUuid(), contentInfo.objectVersion());
    }

    private void createObjectAttributeContent(AttributeDefinition attributeDefinition,
            ObjectAttributeContentInfo objectAttributeContentInfo,
            List<? extends AttributeContent> attributeContentItems) throws AttributeException {
        logger
                .debug("Creating the attribute content for attribute {} of type {}. Info: {}",
                        attributeDefinition.getName(), attributeDefinition.getType().getLabel(),
                        objectAttributeContentInfo);

        List<AttributeContent> contentItems = attributeContentItems == null
                ? null
                : inDefinitionVersion(attributeDefinition, attributeContentItems);
        validateAttributeContent(attributeDefinition, contentItems);
        storeUnvalidatedObjectAttributeContent(attributeDefinition, objectAttributeContentInfo, contentItems);
    }

    private void storeUnvalidatedObjectAttributeContent(AttributeDefinition attributeDefinition,
            ObjectAttributeContentInfo objectAttributeContentInfo,
            List<? extends AttributeContent> attributeContentItems) throws AttributeException {
        if (attributeContentItems == null || attributeContentItems.isEmpty()) {
            return;
        }

        // Encrypted content cannot be deduplicated by its stored json (the placeholder is identical
        // for every item and the ciphertext is salted) — dedup by comparing plaintext against the
        // items already mapped to this object, fetched and decrypted once for the whole batch.
        List<Map.Entry<AttributeContentItem, AttributeContent>> decryptedMappedItems = attributeDefinition
                .getProtectionLevel() == ProtectionLevel.ENCRYPTED
                        ? loadDecryptedMappedItems(attributeDefinition, objectAttributeContentInfo)
                        : List.of();
        Map<String, AttributeContentItem> plaintextRows = attributeDefinition
                .getProtectionLevel() == ProtectionLevel.ENCRYPTED
                        ? Map.of()
                        : findOrCreateContentItems(attributeDefinition.getUuid(), attributeContentItems);

        for (int i = 0; i < attributeContentItems.size(); i++) {
            AttributeContent attributeContentItem = attributeContentItems.get(i);
            final AttributeContent plaintextItem = attributeContentItem;
            AttributeContentItem contentItemEntity = null;
            String encryptedData = null;
            if (attributeDefinition.getProtectionLevel() == ProtectionLevel.ENCRYPTED) {
                contentItemEntity = findEqualDecryptedItem(decryptedMappedItems, plaintextItem);
                if (contentItemEntity == null) {
                    encryptedData = encryptAttributeContent(attributeDefinition, plaintextItem);
                    attributeContentItem = AttributeVersionHelper
                            .createEncryptedContent(plaintextItem.getReference(), attributeDefinition.getContentType(),
                                    attributeDefinition.getVersion());
                }
            } else {
                contentItemEntity = plaintextRows.get(AttributeContentJson.canonical(attributeContentItem));
            }

            // an existing row may already be mapped to this object; only an encrypted value reaches the insert below
            if (contentItemEntity != null) {
                // check if that content item is not already assigned to same object+version for meta attribute
                // TODO: do we need to allow duplicate content items for one attribute definition? Maybe if attribute is
                // list or do this check just for META attributes?
                var aco = attributeContent2ObjectRepository
                        .findExistingContentMapping(objectAttributeContentInfo.connectorUuid(),
                                contentItemEntity.getUuid(), objectAttributeContentInfo.objectType(),
                                objectAttributeContentInfo.objectUuid(), objectAttributeContentInfo.objectVersion(),
                                objectAttributeContentInfo.sourceObjectType(),
                                objectAttributeContentInfo.sourceObjectUuid(), objectAttributeContentInfo.purpose());
                if (!aco.isEmpty()) {
                    continue;
                }
            } else {
                contentItemEntity = new AttributeContentItem();
                contentItemEntity.setJson(attributeContentItem);
                contentItemEntity.setAttributeDefinitionUuid(attributeDefinition.getUuid());
                contentItemEntity.setEncryptedData(encryptedData);
                contentItemEntity = attributeContentItemRepository.save(contentItemEntity);
                if (encryptedData != null) {
                    // keep within-batch dedup: later equal items in this list must find this one
                    decryptedMappedItems.add(Map.entry(contentItemEntity, plaintextItem));
                }
            }

            final AttributeContent2Object objectContentItem = new AttributeContent2Object();
            objectContentItem.setObjectUuid(objectAttributeContentInfo.objectUuid());
            objectContentItem.setObjectType(objectAttributeContentInfo.objectType());
            objectContentItem.setConnectorUuid(objectAttributeContentInfo.connectorUuid());
            objectContentItem.setSourceObjectUuid(objectAttributeContentInfo.sourceObjectUuid());
            objectContentItem.setSourceObjectType(objectAttributeContentInfo.sourceObjectType());
            objectContentItem.setSourceObjectName(objectAttributeContentInfo.sourceObjectName());
            objectContentItem.setPurpose(objectAttributeContentInfo.purpose());
            objectContentItem.setObjectVersion(objectAttributeContentInfo.objectVersion());
            objectContentItem.setOrder(i);
            objectContentItem.setAttributeContentItem(contentItemEntity);
            attributeContent2ObjectRepository.save(objectContentItem);
        }
    }

    /**
     * Stores the plaintext values a page of discovered metadata carries.
     *
     * <p>
     * The caller must commit them before importing the page's rows in parallel. The imports then find these rows
     * instead of inserting them, so they never wait on each other over a shared new value. An encrypted definition's
     * values are left to the import, which stores them encrypted, one row per object. Values are stored in canonical
     * order, so two registrations sharing values lock them in the same order.
     */
    public void registerAttributeContentItems(AttributeDefinition attributeDefinition,
            Collection<AttributeContent> attributeContentItems) {
        if (attributeContentItems == null || attributeDefinition.getProtectionLevel() == ProtectionLevel.ENCRYPTED) {
            return;
        }
        inDefinitionVersion(attributeDefinition, List.copyOf(attributeContentItems))
                .stream()
                .sorted(Comparator.comparing(AttributeContentJson::canonical))
                .forEach(content -> attributeContentItemWriter.insertIfAbsent(attributeDefinition.getUuid(), content));
    }

    /**
     * The definition's row for each plaintext value, keyed by the value's {@link AttributeContentJson#canonical
     * canonical} rendering. A plaintext value has one row per definition, shared by every object holding it. Values the
     * definition does not hold yet are stored in the order {@link #registerAttributeContentItems} uses, so two writes
     * storing the same new values wait on each other in that order instead of each holding one value the other needs.
     */
    private Map<String, AttributeContentItem> findOrCreateContentItems(UUID definitionUuid,
            List<? extends AttributeContent> contents) {
        Map<String, AttributeContent> byRendering = new TreeMap<>();
        contents.forEach(content -> byRendering.putIfAbsent(AttributeContentJson.canonical(content), content));
        Map<String, AttributeContentItem> rows = new HashMap<>();
        byRendering
                .forEach((rendering, content) -> rows.put(rendering, findOrCreateContentItem(definitionUuid, content)));
        return rows;
    }

    /**
     * The definition's row for a plaintext value, stored first when the definition does not hold it yet. Writers racing
     * to store the same new value converge on one row: the insert yields to {@code uq_attribute_content_item_value}
     * instead of failing, and the row is read back.
     */
    private AttributeContentItem findOrCreateContentItem(UUID definitionUuid, AttributeContent content) {
        AttributeContentItem existing = attributeContentItemWriter.findPlaintext(definitionUuid, content);
        if (existing != null) {
            return existing;
        }
        attributeContentItemWriter.insertIfAbsent(definitionUuid, content);
        AttributeContentItem stored = attributeContentItemWriter.findPlaintext(definitionUuid, content);
        if (stored == null) {
            throw new IllegalStateException(
                    "An attribute value of definition %s was stored but cannot be read back".formatted(definitionUuid));
        }
        return stored;
    }

    /**
     * Loads and decrypts the definition's content items already mapped to the target object, as (entity, plaintext)
     * pairs — fetched once per write so the per-item deduplication below runs in memory. Scoped to the object so the
     * number of decryptions stays bounded by the object's own content, not by every object sharing the definition.
     * Returns a mutable list; the caller appends items it inserts so equal values later in the same batch deduplicate
     * too.
     */
    private List<Map.Entry<AttributeContentItem, AttributeContent>> loadDecryptedMappedItems(
            AttributeDefinition attributeDefinition, ObjectAttributeContentInfo info) {
        List<Map.Entry<AttributeContentItem, AttributeContent>> decryptedItems = new ArrayList<>();
        for (AttributeContentItem mappedItem : attributeContent2ObjectRepository
                .findMappedContentItems(attributeDefinition.getUuid(), info.objectType(), info.objectUuid())) {
            if (mappedItem.getEncryptedData() == null) {
                continue;
            }
            decryptedItems
                    .add(Map
                            .entry(mappedItem,
                                    decryptedContentItem(mappedItem.getJson(), attributeDefinition.getVersion(),
                                            attributeDefinition.getContentType(), mappedItem.getEncryptedData(),
                                            contentContext(attributeDefinition.getName(), info.objectType(),
                                                    info.objectUuid()))));
        }
        return decryptedItems;
    }

    /**
     * Returns the mapped content item equal to the incoming one — equality requires matching data, reference and
     * content type, so deduplication only ever merges exact-value resubmissions.
     */
    private static AttributeContentItem findEqualDecryptedItem(
            List<Map.Entry<AttributeContentItem, AttributeContent>> decryptedMappedItems,
            AttributeContent attributeContentItem) {
        for (Map.Entry<AttributeContentItem, AttributeContent> decryptedItem : decryptedMappedItems) {
            if (attributeContentEquals(decryptedItem.getValue(), attributeContentItem)) {
                return decryptedItem.getKey();
            }
        }
        return null;
    }

    private static String contentContext(String attributeName, Resource objectType, UUID objectUuid) {
        return "attribute " + attributeName + " for " + objectType + " " + objectUuid;
    }

    public static String encryptAttributeContent(AttributeDefinition attributeDefinition,
            AttributeContent attributeContentItem) throws AttributeException {
        String plaintext = plaintextOf(attributeDefinition, attributeContentItem);
        return SecretsUtil.encryptAndEncodeSecretString(plaintext, SecretEncodingVersion.V1);
    }

    private static String plaintextOf(AttributeDefinition attributeDefinition, AttributeContent attributeContentItem)
            throws AttributeException {
        if (!AttributeContentData.class.isAssignableFrom(attributeDefinition.getContentType().getContentDataClass())) {
            return attributeContentItem.getData().toString();
        }
        try {
            return ATTRIBUTES_OBJECT_MAPPER.writeValueAsString(attributeContentItem.getData());
        } catch (JsonProcessingException e) {
            throw new AttributeException("Error encrypting attribute content data: " + e.getMessage(),
                    Objects.toString(attributeDefinition.getUuid(), null), attributeDefinition.getName(),
                    attributeDefinition.getType(),
                    attributeDefinition.getConnectorUuid() == null
                            ? null
                            : attributeDefinition.getConnectorUuid().toString());
        }
    }

    /**
     * Content is stored in its definition's version and read back as that version's classes, so an attribute sent in
     * another version passes every content check and then fails on the first read. A client that leaves out
     * {@code "version"} sends exactly that, since the wire format defaults it to v2.
     */
    private static List<ValidationError> validateVersionsMatch(Map<String, AttributeDefinition> definitionsMapping,
            List<RequestAttribute> requestAttributes) {
        List<ValidationError> errors = new ArrayList<>();
        for (RequestAttribute attribute : requestAttributes) {
            AttributeDefinition definition = definitionsMapping.get(attribute.getName());
            if (definition == null || attribute.getVersion() == null
                    || attribute.getVersion().getVersion() == definition.getVersion()) {
                continue;
            }
            String expected = AttributeVersion.fromIntVersion(definition.getVersion()).getCode();
            errors
                    .add(ValidationErrorWithProblemCause
                            .naming(attribute.getName(),
                                    "Attribute {} is defined in version {} and must be sent with \"version\": \"{}\"",
                                    attribute.getName(), expected, expected));
        }
        return errors;
    }

    private List<ValidationError> validateAttributesContent(Map<String, AttributeDefinition> definitionsMapping,
            List<RequestAttribute> attributes) {
        List<ValidationError> errors = new ArrayList<>();
        for (RequestAttribute attribute : attributes) {
            AttributeDefinition definition = definitionsMapping.get(attribute.getName());
            if (definition == null) {
                errors
                        .add(attribute.getUuid() == null
                                ? ValidationErrorWithProblemCause
                                        .naming(attribute.getName(),
                                                "Attribute {} has no uuid and its name does not match any definition; "
                                                        + "provide the uuid of the attribute",
                                                attribute.getName())
                                : ValidationErrorWithProblemCause
                                        .naming(attribute.getName(),
                                                "Content for attribute {} is provided but definition is not found",
                                                attribute.getName()));
                continue;
            }
            try {
                validateAttributeContent(definition, attribute.getContent());
            } catch (AttributeException e) {
                errors
                        .add(new ValidationErrorWithProblemCause(
                                new ProblemCauseDto(attribute.getName(), e.getReason())));
            }

            definitionsMapping.remove(attribute.getName());
        }

        // check if there are remaining required attribute definitions that are required but not set
        for (AttributeDefinition definition : definitionsMapping.values()) {
            if (Boolean.TRUE.equals(definition.isRequired())) {
                errors
                        .add(ValidationErrorWithProblemCause
                                .naming(definition.getName(), "Content for required {} attribute {} is not provided.",
                                        definition.getType().getLabel(), definition.getName()));
            }
        }

        return errors;
    }

    private void validateAttributeContent(AttributeDefinition attributeDefinition,
            List<? extends AttributeContent> attributeContent) throws AttributeException {
        String connectorUuidStr = attributeDefinition.getConnectorUuid() == null
                ? null
                : attributeDefinition.getConnectorUuid().toString();
        boolean noContent = attributeContent == null || attributeContent.isEmpty();

        if (Boolean.TRUE.equals(attributeDefinition.isRequired()) && noContent) {
            throw new AttributeException("Attribute is required and no content is sent",
                    attributeDefinition.getUuid().toString(), attributeDefinition.getName(),
                    attributeDefinition.getType(), connectorUuidStr);
        }

        // validate read only content to equal to definition content
        validateReadOnlyContent(attributeDefinition, attributeContent, connectorUuidStr);

        if (!noContent) {
            // check for malformed content
            for (AttributeContent contentItem : attributeContent) {
                if (contentItem.getData() == null) {
                    throw new AttributeException("Attribute content is malformed and does not contain data",
                            attributeDefinition.getUuid().toString(), attributeDefinition.getName(),
                            attributeDefinition.getType(), connectorUuidStr);
                }

                validateExtensibleList(attributeDefinition, contentItem, connectorUuidStr);
                validateContentData(attributeDefinition, contentItem, connectorUuidStr);

                List<ValidationError> constraintsValidationErrors = AttributeDefinitionUtils
                        .validateConstraints(attributeDefinition.getDefinition(), attributeContent);
                if (!constraintsValidationErrors.isEmpty()) {
                    throw new AttributeException(
                            constraintsValidationErrors
                                    .stream()
                                    .map(ValidationError::getErrorDescription)
                                    .collect(Collectors.joining(" \n")),
                            attributeDefinition.getUuid().toString(), attributeDefinition.getName(),
                            attributeDefinition.getType(), connectorUuidStr);
                }

                // convert content items to its respective content classes
                validateConvertingContentItemsToClasses(attributeDefinition, contentItem, connectorUuidStr);
            }
        }
    }

    private static void validateExtensibleList(AttributeDefinition attributeDefinition, AttributeContent contentItem,
            String connectorUuidStr) throws AttributeException {
        boolean extensibleList;
        ProtectionLevel protectionLevel;
        List<AttributeContent> defaultContentItems = attributeDefinition.getDefinition().getContent();
        if (defaultContentItems == null || defaultContentItems.isEmpty()) {
            return;
        }
        if (attributeDefinition.getDefinition() instanceof CustomAttribute customAttribute) {
            if (!customAttribute.getProperties().isList()) {
                return;
            }
            extensibleList = customAttribute.getProperties().isExtensibleList();
            protectionLevel = customAttribute.getProperties().getProtectionLevel();
        } else if (attributeDefinition.getDefinition() instanceof DataAttribute dataAttribute) {
            if (!dataAttribute.getProperties().isList()) {
                return;
            }
            extensibleList = dataAttribute.getProperties().isExtensibleList();
            protectionLevel = dataAttribute.getProperties().getProtectionLevel();
        } else {
            // Other attribute types are not supported for extensible list
            return;
        }

        if (!extensibleList) {
            List<AttributeContent> decryptedContentItems;
            if (protectionLevel == ProtectionLevel.ENCRYPTED) {
                decryptedContentItems = IntStream
                        .range(0, defaultContentItems.size())
                        .mapToObj(i -> AttributeVersionHelper
                                .decryptContent(defaultContentItems.get(i), attributeDefinition.getVersion(),
                                        attributeDefinition.getContentType(),
                                        attributeDefinition.getEncryptedData().get(i)))
                        .toList();
            } else {
                decryptedContentItems = new ArrayList<>(defaultContentItems);
            }
            if (decryptedContentItems.stream().noneMatch(aci -> attributeContentEquals(aci, contentItem))) {
                throw new AttributeException("Attribute content item is not part of predefined list",
                        attributeDefinition.getUuid().toString(), attributeDefinition.getName(),
                        attributeDefinition.getType(), connectorUuidStr);
            }
        }
    }

    private static boolean attributeContentEquals(AttributeContent content1, AttributeContent content2) {
        return Objects.equals(content1.getReference(), content2.getReference())
                && Objects.equals(content1.getData(), content2.getData())
                && Objects.equals(content1.getContentType(), content2.getContentType());
    }

    private static void validateConvertingContentItemsToClasses(AttributeDefinition attributeDefinition,
            AttributeContent contentItem, String connectorUuidStr) throws AttributeException {
        try {
            Class<?> contentTypeClass = attributeDefinition.getVersion() == 3
                    ? contentItem.getClass()
                    : attributeDefinition.getContentType().getContentV2Class();
            ATTRIBUTES_OBJECT_MAPPER.convertValue(contentItem, contentTypeClass);
        } catch (IllegalArgumentException e) {
            throw new AttributeException(
                    "Wrong content for attribute of content type " + attributeDefinition.getContentType().getLabel(),
                    attributeDefinition.getUuid().toString(), attributeDefinition.getName(),
                    attributeDefinition.getType(), connectorUuidStr);
        }
    }

    private static void validateContentData(AttributeDefinition attributeDefinition, AttributeContent contentItem,
            String connectorUuidStr) throws AttributeException {
        if (AttributeContentData.class.isAssignableFrom(attributeDefinition.getContentType().getContentDataClass())) {
            try {
                AttributeContentData data = (AttributeContentData) ATTRIBUTES_OBJECT_MAPPER
                        .convertValue(contentItem.getData(),
                                attributeDefinition.getContentType().getContentDataClass());
                data.validate();
            } catch (ValidationException e) {
                throw new AttributeException(e.getMessage(), attributeDefinition.getUuid().toString(),
                        attributeDefinition.getName(), attributeDefinition.getType(), connectorUuidStr);
            } catch (IllegalArgumentException e) {
                throw new AttributeException("Malformed attribute content data: " + e.getMessage(),
                        attributeDefinition.getUuid().toString(), attributeDefinition.getName(),
                        attributeDefinition.getType(), connectorUuidStr);
            }
        }
    }

    private static void validateReadOnlyContent(AttributeDefinition attributeDefinition,
            List<? extends AttributeContent> attributeContent, String connectorUuidStr) throws AttributeException {
        if (Boolean.TRUE.equals(attributeDefinition.isReadOnly())) {
            Object definitionContent = attributeDefinition.getDefinition().getContent();
            if (attributeContent == null || !attributeContent.equals(definitionContent)) {
                throw new AttributeException("Wrong value of read only attribute " + attributeDefinition.getLabel(),
                        attributeDefinition.getUuid().toString(), attributeDefinition.getName(),
                        attributeDefinition.getType(), connectorUuidStr);
            }
        }
    }

    public void deleteObjectAttributeContentByType(AttributeType attributeType, Resource objectType, UUID objectUuid) {
        logger
                .debug("Deleting the {} attributes content for {} with UUID: {}", attributeType.getLabel(),
                        objectType.getLabel(), objectUuid);
        Long deletedCount = attributeContent2ObjectRepository
                .deleteByAttributeContentItemAttributeDefinitionTypeAndObjectTypeAndObjectUuid(attributeType,
                        objectType, objectUuid);
        logger
                .debug("Deleted {} attribute content items for {} with UUID {}", deletedCount, objectType.getLabel(),
                        objectUuid);
    }

    public void deleteObjectAllowedCustomAttributeContent(SecurityResourceFilter securityResourceFilter,
            Resource objectType, UUID objectUuid) {
        Long deletedCount;
        if ((securityResourceFilter.areOnlySpecificObjectsAllowed())) {
            logger
                    .debug("Deleting allowed custom attributes content for {} with UUID: {}", objectType.getLabel(),
                            objectUuid);
            deletedCount = attributeContent2ObjectRepository
                    .deleteByAttributeContentItemAttributeDefinitionTypeAndAttributeContentItemAttributeDefinitionUuidInAndObjectTypeAndObjectUuid(
                            AttributeType.CUSTOM, securityResourceFilter.getAllowedObjects(), objectType, objectUuid);
        } else {
            logger
                    .debug("Deleting not forbidden custom attributes content for {} with UUID: {}",
                            objectType.getLabel(), objectUuid);
            deletedCount = attributeContent2ObjectRepository
                    .deleteByAttributeContentItemAttributeDefinitionTypeAndAttributeContentItemAttributeDefinitionUuidNotInAndObjectTypeAndObjectUuid(
                            AttributeType.CUSTOM, securityResourceFilter.getForbiddenObjects(), objectType, objectUuid);
        }
        logger
                .debug("Deleted {} attribute content items for {} with UUID {}", deletedCount, objectType.getLabel(),
                        objectUuid);
    }

    private void deleteAllAttributeDefinitionContent(UUID definitionUuid) {
        Long deletedCount = attributeContent2ObjectRepository
                .deleteByAttributeContentItemAttributeDefinitionUuid(definitionUuid);
        attributeRelationRepository.deleteByAttributeDefinitionUuid(definitionUuid);
        attributeContentItemRepository.deleteByAttributeDefinitionUuid(definitionUuid);
        logger.debug("Deleted {} attribute content items for attribute with UUID {}", deletedCount, definitionUuid);
        attributeSearchFieldCatalogue.evictAll();
    }

    private void deleteObjectAttributeDefinitionContent(UUID definitionUuid, Resource objectType, UUID objectUuid) {
        Long deletedCount = attributeContent2ObjectRepository
                .deleteByObjectTypeAndObjectUuidAndAttributeContentItemAttributeDefinitionUuid(objectType, objectUuid,
                        definitionUuid);
        logger
                .debug("Deleted {} attribute content items for {} with UUID {} for attribute {}", deletedCount,
                        objectType.getLabel(), objectUuid, definitionUuid);
    }

    /**
     * Version-scoped variant: when {@code objectVersion} is non-null, deletes only the rows belonging to that specific
     * version. Falls back to the unversioned (all-versions) delete when {@code objectVersion} is null.
     */
    private void deleteObjectAttributeDefinitionContent(UUID definitionUuid, Resource objectType, UUID objectUuid,
            Integer objectVersion) {
        Long deletedCount;
        if (objectVersion != null) {
            deletedCount = attributeContent2ObjectRepository
                    .deleteByObjectTypeAndObjectUuidAndObjectVersionAndAttributeContentItemAttributeDefinitionUuid(
                            objectType, objectUuid, objectVersion, definitionUuid);
            logger
                    .debug("Deleted {} attribute content items for {} with UUID {} version {} for attribute {}",
                            deletedCount, objectType.getLabel(), objectUuid, objectVersion, definitionUuid);
        } else {
            deletedCount = attributeContent2ObjectRepository
                    .deleteByObjectTypeAndObjectUuidAndAttributeContentItemAttributeDefinitionUuid(objectType,
                            objectUuid, definitionUuid);
            logger
                    .debug("Deleted {} attribute content items for {} with UUID {} for attribute {}", deletedCount,
                            objectType.getLabel(), objectUuid, definitionUuid);
        }
    }

    @Transactional(propagation = org.springframework.transaction.annotation.Propagation.NOT_SUPPORTED)
    public SecurityResourceFilter loadCustomAttributesSecurityResourceFilter() {
        // if user is anonymous or protocol user, allow all custom attribute content for sake of system processes and
        // protocol operations
        boolean loadAllContent;
        try {
            loadAllContent = AuthHelper.isLoggedProtocolUser();
        } catch (ValidationException ex) {
            // anonymous user
            // NOTE: subject to change in case of anonymous user needs custom attributes content
            loadAllContent = false;
        }

        return loadAllContent ? null : authHelper.loadObjectPermissions(Resource.ATTRIBUTE, ResourceAction.MEMBERS);
    }
}
