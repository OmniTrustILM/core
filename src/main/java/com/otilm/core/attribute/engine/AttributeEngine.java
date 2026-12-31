package com.otilm.core.attribute.engine;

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
import com.otilm.core.service.store.AttributeContentScope;
import com.otilm.core.service.store.AttributeWriteSet;
import com.otilm.core.service.writer.AttributeContentItemWriter;
import com.otilm.core.service.writer.AttributeContentWriter;
import com.otilm.core.service.writer.AttributeDefinitionWriter;
import com.otilm.core.util.AttributeDefinitionUtils;
import com.otilm.core.util.AuthHelper;
import com.otilm.core.util.ConstraintSchemas;
import com.otilm.core.util.SearchHelper;
import com.otilm.core.util.SecretEncodingVersion;
import com.otilm.core.util.SecretsUtil;
import com.otilm.core.util.StructuredExtensionCodec;
import jakarta.persistence.EntityManager;
import jakarta.persistence.EntityNotFoundException;
import jakarta.persistence.LockModeType;
import jakarta.persistence.PersistenceContext;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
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
import java.util.UUID;
import java.util.function.Function;
import java.util.function.Supplier;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import org.apache.commons.lang3.StringUtils;
import org.bouncycastle.asn1.x509.Extension;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.OptimisticLockingFailureException;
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

    /** The order of the database's {@code COLLATE "C"}, in which statements lock definitions by name. */
    private static final Comparator<String> NAME_ORDER = Comparator
            .comparing(name -> name.getBytes(StandardCharsets.UTF_8), Arrays::compareUnsigned);

    /**
     * The order metadata is written in, so two writes of the same definitions lock them and their new values alike.
     * Name first, then UUID, whatever the scope: a global definition is unique by name, while a global and a
     * connector's own definition can collide on the connector's key, so two writers that disagree on which definitions
     * are global still take them in one order. A connector's own definition goes before another connector's global one
     * with the same name and UUID.
     */
    static final Comparator<MetadataAttribute> METADATA_WRITE_ORDER = metadataWriteOrder(AttributeEngine::uuidKey);

    /**
     * The order connector and platform definitions are registered in, so two registrations of the same new definitions
     * insert them in one order and the second waits on the first rather than deadlocking.
     */
    static final Comparator<BaseAttribute> DEFINITION_WRITE_ORDER = Comparator
            .comparing(BaseAttribute::getType, Comparator.nullsLast(Comparator.naturalOrder()))
            .thenComparing(AttributeEngine::uuidKey, Comparator.nullsLast(Comparator.naturalOrder()))
            .thenComparing(BaseAttribute::getName, Comparator.nullsLast(NAME_ORDER));

    private static Comparator<MetadataAttribute> metadataWriteOrder(Function<MetadataAttribute, String> uuidKey) {
        return Comparator
                .comparing(MetadataAttribute::getName, Comparator.nullsLast(NAME_ORDER))
                .thenComparing(uuidKey, Comparator.nullsLast(Comparator.naturalOrder()))
                .thenComparing(AttributeEngine::isGlobal);
    }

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
    private AttributeContentPreparer attributeContentPreparer;
    private DataAttributeDefinitionLookup dataAttributeDefinitionLookup;
    private CustomAttributeValidation customAttributeValidation;
    private AttributeContentWriter attributeContentWriter;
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
    public void setAttributeContentPreparer(AttributeContentPreparer attributeContentPreparer) {
        this.attributeContentPreparer = attributeContentPreparer;
    }

    @Autowired
    public void setDataAttributeDefinitionLookup(DataAttributeDefinitionLookup dataAttributeDefinitionLookup) {
        this.dataAttributeDefinitionLookup = dataAttributeDefinitionLookup;
    }

    @Autowired
    public void setCustomAttributeValidation(CustomAttributeValidation customAttributeValidation) {
        this.customAttributeValidation = customAttributeValidation;
    }

    @Autowired
    public void setAttributeContentWriter(AttributeContentWriter attributeContentWriter) {
        this.attributeContentWriter = attributeContentWriter;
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
            AttributeContent contentItem = AttributeContentProtection
                    .decryptedContentItem(objectDefinitionContent.contentItem(), definition.getVersion(),
                            definition.getContentType(), objectDefinitionContent.encryptedContent(),
                            AttributeContentProtection
                                    .contentContext(definition.getName(), contentInfo.objectType(),
                                            contentInfo.objectUuid()));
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
            AttributeContent contentItem = AttributeContentProtection
                    .decryptedContentItem(objectMetadataContent.contentItem(), objectMetadataContent.version(),
                            objectMetadataContent.contentType(), objectMetadataContent.encryptedContent(),
                            AttributeContentProtection
                                    .contentContext(objectMetadataContent.name(), contentInfo.objectType(),
                                            contentInfo.objectUuid()));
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
            lockForUpdate(attributeDefinition);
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
                    String encryptedContent = AttributeContentProtection
                            .encryptAttributeContent(attributeDefinition, contentItem.getJson());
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
    private static void refuseVersionDowngrade(int storedVersion, DataAttribute dataAttribute, UUID connectorUuid)
            throws AttributeException {
        if (dataAttribute.getVersion() < storedVersion) {
            throw new AttributeException(String
                    .format("Connector attribute version changed to %d while stored attribute definition has version %d",
                            dataAttribute.getVersion(), storedVersion),
                    dataAttribute.getUuid(), dataAttribute.getName(), dataAttribute.getType(),
                    connectorUuid == null ? null : connectorUuid.toString());
        }
    }

    private static List<AttributeContent> encryptDefaultAttributeContent(BaseAttribute baseAttribute,
            AttributeDefinition attributeDefinition, ProtectionLevel protectionLevel) throws AttributeException {
        if (protectionLevel == ProtectionLevel.ENCRYPTED && baseAttribute.getContent() != null) {
            List<String> encryptedContents = new ArrayList<>();
            for (AttributeContent contentItem : (List<AttributeContent>) baseAttribute.getContent()) {
                encryptedContents
                        .add(AttributeContentProtection.encryptAttributeContent(attributeDefinition, contentItem));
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
                                reference -> dataAttributeDefinitionLookup.find(connectorUuid, value));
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
                AttributeContentValidation.requireWellFormed(definition, value);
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

    /**
     * Stores the values a connector reports about an object it holds, in place of the object's data attribute content.
     * They are stored as reported, so they must come from a {@link ReportedValuesChecker}.
     */
    @Transactional(rollbackFor = AttributeException.class)
    public void updateObjectReportedDataAttributesContent(ObjectAttributeContentInfo info,
            List<RequestAttribute> values) throws AttributeException {
        attributeContentWriter
                .persist(info,
                        attributeContentPreparer
                                .prepareReportedData(info.connectorUuid(), values,
                                        new AttributeContentScope.OfOperation(AttributeType.DATA)));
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
                errors.add(dataAttributeDefinitionLookup.mismatchError(connectorUuid, requestAttribute));
            }
        }

        // no attributes to validate
        if (definitionsMapping.isEmpty() && requestAttributes.isEmpty()) {
            return;
        }

        // JSON extension values first: validateAttributesContent removes each matched definition from the
        // mapping as it goes (it uses the leftovers to find missing required attributes), so running after it
        // would see no definition for any attribute that actually carried content.
        errors.addAll(AttributeContentValidation.validateVersionsMatch(definitionsMapping, matchedRequestAttributes));
        errors.addAll(validateJsonExtensionValues(definitionsMapping, matchedRequestAttributes));
        errors
                .addAll(AttributeContentValidation
                        .validateAttributesContent(definitionsMapping, matchedRequestAttributes));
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
        Optional<AttributeDefinition> found = dataAttributeDefinitionLookup.find(connectorUuid, requestAttribute);
        found.ifPresent(definition -> {
            claimUnknownOperation(definition, operation);
            definitionsMapping.put(requestAttribute.getName(), definition);
        });
        return found.isPresent();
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
        List<? extends BaseAttribute> ordered = attributes.stream().sorted(DEFINITION_WRITE_ORDER).toList();
        registerDataDefinitions(connectorUuid, operation, dataAttributesOf(ordered));
        registerGroupDefinitions(connectorUuid, ordered);
    }

    public void updateAttributeDefinitionsWithCallback(UUID connectorUuid, List<? extends BaseAttribute> attributes)
            throws AttributeException {
        List<? extends BaseAttribute> ordered = attributes.stream().sorted(DEFINITION_WRITE_ORDER).toList();
        List<DataAttribute> withCallback = dataAttributesOf(ordered)
                .stream()
                .filter(attribute -> attribute.getAttributeCallback() != null)
                .toList();
        registerDataDefinitions(connectorUuid, null, withCallback);
        registerGroupDefinitions(connectorUuid, ordered);
    }

    private static List<DataAttribute> dataAttributesOf(List<? extends BaseAttribute> attributes) {
        return attributes
                .stream()
                .filter(attribute -> attribute.getType() == AttributeType.DATA)
                .map(DataAttribute.class::cast)
                .toList();
    }

    /**
     * Registers data definitions in the given order, up to the first refused one. When one of them is new or changed,
     * all are locked before any is updated: an update may convert stored content, and the transaction may go on to
     * write content of an unchanged one. Both need the definition locks first.
     */
    private void registerDataDefinitions(UUID connectorUuid, String operation, List<DataAttribute> dataAttributes)
            throws AttributeException {
        CheckedDeclarations checked = checkDeclarations(connectorUuid, operation, dataAttributes);
        if (checked.accepted().stream().anyMatch(DataDeclaration::newOrChanged)) {
            checked = storeAndLock(connectorUuid, operation, checked);
        }
        for (DataDeclaration declaration : checked.accepted()) {
            updateDataAttributeDefinition(declaration.stored(), connectorUuid, operation, declaration.attribute());
        }
        if (checked.refusal() != null) {
            throw checked.refusal();
        }
    }

    /**
     * Stores the new definitions and locks all of them, up to the first refused declaration. A repeated declaration is
     * compared with the one before it, which the definition will hold by then.
     */
    private CheckedDeclarations storeAndLock(UUID connectorUuid, String operation, CheckedDeclarations checked) {
        List<DataDeclaration> locked = new ArrayList<>();
        Map<UUID, DataAttribute> lastDeclarations = new HashMap<>();
        for (DataDeclaration declaration : checked.accepted()) {
            DataAttribute dataAttribute = declaration.attribute();
            AttributeDefinition definition = declaration.stored() == null
                    ? registerNewDataDefinition(connectorUuid, operation, dataAttribute)
                    : declaration.stored();
            lockForUpdate(definition);
            try {
                DataAttribute previous = lastDeclarations.put(definition.getUuid(), dataAttribute);
                if (previous == null) {
                    refuseIncompatibleDeclaration(definition, dataAttribute, connectorUuid);
                } else {
                    refuseContentTypeChange(previous.getContentType(), dataAttribute, connectorUuid);
                    refuseVersionDowngrade(previous.getVersion(), dataAttribute, connectorUuid);
                }
            } catch (AttributeException e) {
                return new CheckedDeclarations(locked, e);
            }
            locked.add(new DataDeclaration(dataAttribute, definition, declaration.newOrChanged()));
        }
        return new CheckedDeclarations(locked, checked.refusal());
    }

    /** Compares the declarations with their stored definitions, up to the first refused one. */
    private CheckedDeclarations checkDeclarations(UUID connectorUuid, String operation,
            List<DataAttribute> dataAttributes) {
        Supplier<Map<String, String>> codeToOidMap = lazyCodeToOidMap();
        List<DataDeclaration> accepted = new ArrayList<>();
        for (DataAttribute dataAttribute : dataAttributes) {
            try {
                validateDataDeclaration(dataAttribute, connectorUuid, codeToOidMap);
                AttributeDefinition stored = findDataDefinition(connectorUuid, dataAttribute).orElse(null);
                boolean newOrChanged = stored == null
                        || !dataDeclarationChangesNothing(stored, dataAttribute, operation);
                accepted.add(new DataDeclaration(dataAttribute, stored, newOrChanged));
            } catch (AttributeException e) {
                return new CheckedDeclarations(accepted, e);
            }
        }
        return new CheckedDeclarations(accepted, null);
    }

    /** The declarations before the first refused one, and its refusal or {@code null}. */
    private record CheckedDeclarations(List<DataDeclaration> accepted, AttributeException refusal) {
    }

    /** A declared data attribute with its stored definition, which is {@code null} for a new one. */
    private record DataDeclaration(DataAttribute attribute, AttributeDefinition stored, boolean newOrChanged) {
    }

    private void registerGroupDefinitions(UUID connectorUuid, List<? extends BaseAttribute> attributes)
            throws AttributeException {
        for (BaseAttribute attribute : attributes) {
            if (attribute.getType() == AttributeType.GROUP) {
                updateGroupAttributeDefinition(connectorUuid, attribute);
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

    private static void validateDataDeclaration(DataAttribute dataAttribute, UUID connectorUuid,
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
    }

    private Optional<AttributeDefinition> findDataDefinition(UUID connectorUuid, DataAttribute dataAttribute) {
        // find by connector uuid and name only because attribute uuid could be generated when data attribute was
        // migrated from RequestAttribute
        return attributeDefinitionRepository
                .findByTypeAndConnectorUuidAndAttributeUuidAndName(AttributeType.DATA, connectorUuid,
                        UUID.fromString(dataAttribute.getUuid()), dataAttribute.getName());
    }

    private AttributeDefinition registerNewDataDefinition(UUID connectorUuid, String operation,
            DataAttribute dataAttribute) {
        logger
                .debug("Registering new data attribute with UUID {} and name {} for connector {}",
                        dataAttribute.getUuid(), dataAttribute.getName(), connectorUuid);
        return registerNew(newDataDefinition(connectorUuid, operation, dataAttribute),
                () -> findDataDefinition(connectorUuid, dataAttribute));
    }

    private void updateDataAttributeDefinition(AttributeDefinition attributeDefinition, UUID connectorUuid,
            String operation, DataAttribute dataAttribute) throws AttributeException {
        refuseIncompatibleDeclaration(attributeDefinition, dataAttribute, connectorUuid);
        if (isMigratedFromRequestAttribute(attributeDefinition)) {
            attributeDefinition.setContentType(dataAttribute.getContentType());
            attributeDefinition.setAttributeUuid(UUID.fromString(dataAttribute.getUuid()));
        }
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

    private static void refuseIncompatibleDeclaration(AttributeDefinition attributeDefinition,
            DataAttribute dataAttribute, UUID connectorUuid) throws AttributeException {
        if (!isMigratedFromRequestAttribute(attributeDefinition)) {
            refuseContentTypeChange(attributeDefinition.getContentType(), dataAttribute, connectorUuid);
        }
        refuseVersionDowngrade(attributeDefinition.getVersion(), dataAttribute, connectorUuid);
    }

    private static void refuseContentTypeChange(AttributeContentType storedType, DataAttribute dataAttribute,
            UUID connectorUuid) throws AttributeException {
        if (storedType != dataAttribute.getContentType()) {
            throw new AttributeException(String
                    .format("Connector attribute content type changed to %s while stored attribute definition have content type %s",
                            dataAttribute.getContentType().getLabel(), storedType.getLabel()),
                    dataAttribute.getUuid(), dataAttribute.getName(), dataAttribute.getType(),
                    connectorUuid == null ? null : connectorUuid.toString());
        }
    }

    /** A migrated definition takes its content type from its first declaration. */
    private static boolean isMigratedFromRequestAttribute(AttributeDefinition attributeDefinition) {
        return attributeDefinition.getLabel().isEmpty()
                && attributeDefinition.getDefinition().getDescription().equals(ATTRIBUTE_DEFINITION_FORCE_UPDATE_LABEL);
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
            plaintexts.add(AttributeContentProtection.plaintextOf(attributeDefinition, contentItem));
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
        return updateMetadataAttributeDefinition(metadataAttribute, connectorUuid, false);
    }

    /**
     * Registers metadata as {@link #updateMetadataAttributeDefinition(MetadataAttribute, UUID)} does. With
     * {@code lockUnchanged}, the definition is locked for update even when this declaration leaves it as it is, for a
     * batch that changes it later ({@link #redeclaredNames}).
     */
    public AttributeDefinition updateMetadataAttributeDefinition(MetadataAttribute metadataAttribute,
            UUID connectorUuid, boolean lockUnchanged) throws AttributeException {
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
        MetadataAttribute definitionCopy = withoutContent(metadataAttribute);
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
        if (!lockUnchanged && declarationChangesNothing(attributeDefinition, label, protectionLevel, definitionCopy)) {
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

        List<MetadataAttribute> ordered = inWriteOrder(
                attributes.stream().filter(attribute -> attribute.getType() == AttributeType.META).toList());
        Set<String> redeclaredNames = redeclaredNames(ordered);
        for (MetadataAttribute metadataAttribute : ordered) {
            updateMetadataAttribute(metadataAttribute, objectAttributeContentInfo,
                    redeclaredNames.contains(metadataAttribute.getName()));
        }
    }

    /**
     * Sorts metadata by {@link #METADATA_WRITE_ORDER}, with a global definition placed by its stored UUID. Connectors
     * may report it under other UUIDs, and their writes must still lock it in the same order. The UUID decides only
     * between declarations of one name, so only those are looked up.
     */
    public List<MetadataAttribute> inWriteOrder(List<MetadataAttribute> attributes) {
        Map<String, List<MetadataAttribute>> byName = attributes
                .stream()
                .filter(attribute -> attribute.getName() != null)
                .collect(Collectors.groupingBy(MetadataAttribute::getName));
        Map<String, String> storedGlobalUuids = new HashMap<>();
        byName.forEach((name, declarations) -> {
            if (declarations.size() > 1 && declarations.stream().anyMatch(AttributeEngine::isGlobal)) {
                attributeDefinitionRepository
                        .findByTypeAndNameAndGlobal(AttributeType.META, name, true)
                        .ifPresent(stored -> storedGlobalUuids.put(name, stored.getAttributeUuid().toString()));
            }
        });
        return attributes
                .stream()
                .sorted(metadataWriteOrder(attribute -> isGlobal(attribute)
                        ? storedGlobalUuids.getOrDefault(attribute.getName(), uuidKey(attribute))
                        : uuidKey(attribute)))
                .toList();
    }

    private static boolean isGlobal(MetadataAttribute attribute) {
        return attribute.getProperties() != null && attribute.getProperties().isGlobal();
    }

    /**
     * The names a batch declares in more than one way. Writing content share-locks its definition, so a definition that
     * a later declaration changes is locked for update before its first content: two batches would otherwise each hold
     * the share lock the other waits on.
     */
    public static Set<String> redeclaredNames(List<MetadataAttribute> attributes) {
        Map<String, MetadataAttribute> firstDeclarations = new HashMap<>();
        Set<String> redeclared = new HashSet<>();
        for (MetadataAttribute attribute : attributes) {
            MetadataAttribute first = firstDeclarations.putIfAbsent(attribute.getName(), attribute);
            if (first != null
                    && !AttributeDefinitionValues.sameValue(withoutContent(first), withoutContent(attribute))) {
                redeclared.add(attribute.getName());
            }
        }
        return redeclared;
    }

    private static MetadataAttribute withoutContent(MetadataAttribute attribute) {
        MetadataAttribute copy = attribute.copy();
        copy.setContent(List.of());
        return copy;
    }

    public void updateMetadataAttribute(MetadataAttribute metadataAttribute,
            ObjectAttributeContentInfo objectAttributeContentInfo) throws AttributeException {
        updateMetadataAttribute(metadataAttribute, objectAttributeContentInfo, false);
    }

    private void updateMetadataAttribute(MetadataAttribute metadataAttribute,
            ObjectAttributeContentInfo objectAttributeContentInfo, boolean lockUnchanged) throws AttributeException {
        UUID connectorUuid = objectAttributeContentInfo.connectorUuid();
        List<AttributeContent> contentItems = metadataAttribute.getContent();
        AttributeDefinition attributeDefinition = updateMetadataAttributeDefinition(metadataAttribute, connectorUuid,
                lockUnchanged);

        if (objectAttributeContentInfo.connectorUuid() == null) {
            throw new AttributeException("Cannot update metadata content without specifying connector UUID.");
        }

        attributeContentWriter
                .persist(objectAttributeContentInfo,
                        attributeContentPreparer
                                .prepareMetadata(attributeDefinition, contentItems,
                                        metadataAttribute.getProperties().isOverwrite()));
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
            AttributeContent contentItem = AttributeContentProtection
                    .decryptedContentItem(objectDefinitionContent.contentItem(),
                            objectDefinitionContent.definition().getVersion(),
                            ((DataAttribute) objectDefinitionContent.definition()).getContentType(),
                            objectDefinitionContent.encryptedContent(),
                            AttributeContentProtection
                                    .contentContext(objectDefinitionContent.definition().getName(), objectType,
                                            objectUuid));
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
            AttributeDefinition definition = dataAttributeDefinitionLookup.require(connectorUuid, requestAttribute);
            AttributeContentValidation.validateAttributeContent(definition, requestAttribute.getContent());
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
        writeDataContent(info, requestAttributes, new AttributeContentScope.Nothing());
        return getObjectDataAttributesContent(info);
    }

    public List<ResponseAttribute> updateObjectDataAttributesContent(ObjectAttributeContentInfo info,
            List<RequestAttribute> requestAttributes) throws ValidationException, AttributeException {
        logger
                .debug("Updating the content of data attributes for resource {} with UUID: {} version: {}",
                        info.objectType().getLabel(), info.objectUuid(), info.objectVersion());
        writeDataContent(info, requestAttributes, new AttributeContentScope.OfOperation(AttributeType.DATA));
        return getObjectDataAttributesContent(info);
    }

    /**
     * Atomically replaces attribute content for the given versioned object, operation, and purpose, regardless of which
     * connector or source object the rows came from.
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

        writeDataContent(info, requestAttributes, new AttributeContentScope.OfOperationOfAnySource(AttributeType.DATA));

        return getObjectDataAttributesContent(info);
    }

    private void writeDataContent(ObjectAttributeContentInfo info, List<RequestAttribute> requestAttributes,
            AttributeContentScope replaced) throws AttributeException {
        attributeContentWriter
                .persist(info, attributeContentPreparer.prepareData(info.connectorUuid(), requestAttributes, replaced));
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

        attributeContentWriter
                .persist(ObjectAttributeContentInfo.builder(objectType, objectUuid).build(),
                        attributeContentPreparer.prepareCustom(objectType, requestAttributes, securityResourceFilter));

        return getObjectCustomAttributesContent(objectType, objectUuid, securityResourceFilter);
    }

    /**
     * Runs the per-attribute update permission check without writing anything, so a caller that submits an attribute it
     * may not edit can be refused before it reaches a side effect.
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
            CustomAttributeValidation.requireUpdatePermission(securityResourceFilter, attributeDefinition);
        }
    }

    // Permission denials precede writes; a trigger must still commit its failure history.
    @Transactional(noRollbackFor = ValidationException.class)
    public void updateObjectCustomAttributeContent(Resource objectType, UUID objectUuid, UUID definitionUuid,
            String attributeName, List<? extends AttributeContent> attributeContentItems,
            SecurityResourceFilter securityResourceFilter) throws NotFoundException, AttributeException {
        AttributeWriteSet writeSet = attributeContentPreparer
                .prepareCustomAttribute(objectType, definitionUuid, attributeName, attributeContentItems,
                        securityResourceFilter);
        attributeContentWriter.persist(ObjectAttributeContentInfo.builder(objectType, objectUuid).build(), writeSet);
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

    public void validateWritableCustomAttributesContent(Resource resource, List<RequestAttribute> attributes,
            SecurityResourceFilter securityResourceFilter) throws ValidationException {
        customAttributeValidation.validateWritableContent(resource, attributes, securityResourceFilter);
    }

    public void validateCustomAttributesContent(Resource resource, List<RequestAttribute> attributes)
            throws ValidationException {
        logger.debug("Validating custom attributes: {}", attributes);
        SecurityResourceFilter securityResourceFilter = loadCustomAttributesSecurityResourceFilter();
        validateCustomAttributesContent(resource, attributes, securityResourceFilter);
    }

    public void validateCustomAttributesContent(Resource resource, List<RequestAttribute> attributes,
            SecurityResourceFilter securityResourceFilter) throws ValidationException {
        customAttributeValidation.validateContent(resource, attributes, securityResourceFilter);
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
        logger.debug("Deleting attribute definitions of connector with UUID {}", connectorUuid);
        attributeDefinitionWriter.removeConnector(connectorUuid);
        attributeSearchFieldCatalogue.evictAll();
    }

    public void deleteAttributeDefinition(AttributeType attributeType, UUID definitionUuid) throws NotFoundException {
        AttributeDefinition definition = attributeDefinitionRepository
                .findByUuidAndType(definitionUuid, attributeType)
                .orElseThrow(() -> new NotFoundException(AttributeDefinition.class, definitionUuid.toString()));
        deleteWithContent(definition);
    }

    public void deleteAttributeDefinition(AttributeType attributeType, UUID connectorUuid, UUID attributeUuid,
            String name) throws NotFoundException {
        AttributeDefinition definition = attributeDefinitionRepository
                .findByTypeAndConnectorUuidAndAttributeUuidAndName(attributeType, connectorUuid, attributeUuid, name)
                .orElseThrow(() -> new NotFoundException(AttributeDefinition.class, attributeUuid));
        deleteWithContent(definition);
    }

    /** A content write locks the definition before its content, so a delete takes its locks in the same order. */
    private void deleteWithContent(AttributeDefinition definition) {
        try {
            lockForUpdate(definition);
        } catch (EntityNotFoundException e) {
            throw new OptimisticLockingFailureException(
                    "Attribute definition %s was deleted meanwhile".formatted(definition.getName()), e);
        }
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
        long deletedCount = deleteContent(objectType, objectUuid, new AttributeContentScope.Everything());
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
        long deletedCount = deleteContent(objectType, objectUuid, new AttributeContentScope.OfVersion(version));
        logger
                .debug("Deleted {} attribute content items for {} with UUID {} version {}", deletedCount,
                        objectType.getLabel(), objectUuid, version);
    }

    /**
     * Maps the attribute values of one object to another object of the same type as well. The values are not validated
     * again: the target takes over what the source was given.
     */
    public void copyObjectAttributeContent(Resource objectType, UUID sourceObjectUuid, UUID targetObjectUuid) {
        attributeContentWriter.copy(objectType, sourceObjectUuid, targetObjectUuid);
    }

    /** Copies stored custom mappings without resolving their values or applying caller visibility. */
    public void copyObjectCustomAttributeContent(Resource objectType, UUID sourceObjectUuid, UUID targetObjectUuid) {
        attributeContentWriter.copyOfType(AttributeType.CUSTOM, objectType, sourceObjectUuid, targetObjectUuid);
    }

    public void bulkDeleteObjectAttributeContent(Resource objectType, List<UUID> objectUuids) {
        logger
                .debug("Deleting the attribute content for resource {} with UUIDs: {}", objectType.getLabel(),
                        objectUuids);
        int deletedCount = attributeContentWriter.deleteMappingsOfObjects(objectType, objectUuids);
        logger
                .debug("Deleted {} attribute content items for {} with UUIDs {}", deletedCount, objectType.getLabel(),
                        objectUuids);
    }

    public void deleteObjectAttributesContent(AttributeType attributeType, ObjectAttributeContentInfo contentInfo) {
        logger
                .debug("Deleting the {} attribute content for resource {} with UUID {}. Info: {}",
                        attributeType.getLabel(), contentInfo.objectType().getLabel(), contentInfo.objectUuid(),
                        contentInfo);
        long deletedCount = attributeContentWriter
                .delete(contentInfo, new AttributeContentScope.OfSource(attributeType));
        logger
                .debug("Deleted {} attribute content items for {} with UUID {}", deletedCount,
                        contentInfo.objectType().getLabel(), contentInfo.objectUuid());
    }

    public void deleteObjectAttributesContentBySource(AttributeType attributeType, UUID connectorUuid,
            Resource objectType, Resource sourceObjectType, UUID sourceObjectUuid) {
        logger
                .debug("Deleting {} attribute content for all {} objects with source {} {}", attributeType.getLabel(),
                        objectType.getLabel(), sourceObjectType.getLabel(), sourceObjectUuid);
        long deletedCount = attributeContentWriter
                .deleteMappingsOfSource(attributeType, connectorUuid, objectType, sourceObjectType, sourceObjectUuid);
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
        long deletedCount = attributeContentWriter
                .delete(contentInfo, new AttributeContentScope.OfOperation(attributeType));
        logger
                .debug("Deleted {} attribute content items for {} with UUID {} version {}", deletedCount,
                        contentInfo.objectType().getLabel(), contentInfo.objectUuid(), contentInfo.objectVersion());
    }

    /**
     * Stores the plaintext values a page of discovered metadata carries.
     *
     * <p>
     * The caller must commit them before importing the page's rows in parallel, so that the imports can reuse these
     * rows. An encrypted definition's values are left to the import, which stores them encrypted, one row per object.
     * Values are stored in canonical order, so two registrations sharing values lock them in the same order.
     */
    public void registerAttributeContentItems(AttributeDefinition attributeDefinition,
            Collection<AttributeContent> attributeContentItems) {
        if (attributeContentItems == null || attributeContentItems.isEmpty()
                || attributeDefinition.getProtectionLevel() == ProtectionLevel.ENCRYPTED) {
            return;
        }
        attributeContentWriter
                .storePlaintextWithoutObject(AttributeContentPreparer
                        .convertAndPreparePlaintext(attributeDefinition, List.copyOf(attributeContentItems)));
    }

    public void deleteObjectAttributeContentByType(AttributeType attributeType, Resource objectType, UUID objectUuid) {
        logger
                .debug("Deleting the {} attributes content for {} with UUID: {}", attributeType.getLabel(),
                        objectType.getLabel(), objectUuid);
        long deletedCount = deleteContent(objectType, objectUuid, new AttributeContentScope.OfType(attributeType));
        logger
                .debug("Deleted {} attribute content items for {} with UUID {}", deletedCount, objectType.getLabel(),
                        objectUuid);
    }

    public void deleteObjectAllowedCustomAttributeContent(SecurityResourceFilter securityResourceFilter,
            Resource objectType, UUID objectUuid) {
        logger
                .debug("Deleting custom attributes content the caller may change for {} with UUID: {}",
                        objectType.getLabel(), objectUuid);
        long deletedCount = deleteContent(objectType, objectUuid,
                AttributeContentPreparer.changeableCustomContent(securityResourceFilter));
        logger
                .debug("Deleted {} attribute content items for {} with UUID {}", deletedCount, objectType.getLabel(),
                        objectUuid);
    }

    private void deleteAllAttributeDefinitionContent(UUID definitionUuid) {
        long deletedCount = attributeContentWriter.deleteValuesAndMappingsOfDefinition(definitionUuid);
        attributeRelationRepository.deleteByAttributeDefinitionUuid(definitionUuid);
        logger.debug("Deleted {} attribute content items for attribute with UUID {}", deletedCount, definitionUuid);
        attributeSearchFieldCatalogue.evictAll();
    }

    private long deleteContent(Resource objectType, UUID objectUuid, AttributeContentScope scope) {
        return attributeContentWriter.delete(ObjectAttributeContentInfo.builder(objectType, objectUuid).build(), scope);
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
