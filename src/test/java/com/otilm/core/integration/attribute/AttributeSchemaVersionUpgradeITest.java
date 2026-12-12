package com.otilm.core.integration.attribute;

import com.otilm.api.exception.AttributeException;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.model.client.attribute.RequestAttribute;
import com.otilm.api.model.client.attribute.RequestAttributeV2;
import com.otilm.api.model.client.attribute.RequestAttributeV3;
import com.otilm.api.model.client.attribute.ResponseAttribute;
import com.otilm.api.model.client.connector.v2.ConnectorVersion;
import com.otilm.api.model.client.metadata.MetadataResponseDto;
import com.otilm.api.model.client.metadata.ResponseMetadata;
import com.otilm.api.model.common.attribute.common.AttributeContent;
import com.otilm.api.model.common.attribute.common.AttributeType;
import com.otilm.api.model.common.attribute.common.DataAttribute;
import com.otilm.api.model.common.attribute.common.MetadataAttribute;
import com.otilm.api.model.common.attribute.common.content.AttributeContentType;
import com.otilm.api.model.common.attribute.common.content.data.ProtectionLevel;
import com.otilm.api.model.common.attribute.common.properties.DataAttributeProperties;
import com.otilm.api.model.common.attribute.common.properties.MetadataAttributeProperties;
import com.otilm.api.model.common.attribute.v2.DataAttributeV2;
import com.otilm.api.model.common.attribute.v2.MetadataAttributeV2;
import com.otilm.api.model.common.attribute.v2.content.StringAttributeContentV2;
import com.otilm.api.model.common.attribute.v3.DataAttributeV3;
import com.otilm.api.model.common.attribute.v3.MetadataAttributeV3;
import com.otilm.api.model.common.attribute.v3.content.StringAttributeContentV3;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.connector.ConnectorStatus;
import com.otilm.core.attribute.engine.AttributeEngine;
import com.otilm.core.attribute.engine.records.ObjectAttributeContentInfo;
import com.otilm.core.dao.entity.AttributeContent2Object;
import com.otilm.core.dao.entity.AttributeContentItem;
import com.otilm.core.dao.entity.AttributeDefinition;
import com.otilm.core.dao.entity.Connector;
import com.otilm.core.dao.repository.AttributeContent2ObjectRepository;
import com.otilm.core.dao.repository.AttributeContentItemRepository;
import com.otilm.core.dao.repository.AttributeDefinitionRepository;
import com.otilm.core.dao.repository.ConnectorRepository;
import com.otilm.core.service.writer.AttributeContentItemWriter;
import com.otilm.core.util.BaseSpringBootTest;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

/**
 * A connector starts serving an attribute it already declared under schema v2 with the same UUID and name under schema
 * v3. Content stored before the upgrade stays v2 items; content stored after it is v3 items. Both must stay readable.
 */
class AttributeSchemaVersionUpgradeITest extends BaseSpringBootTest {

    private static final String OPERATION = "discover";
    private static final String ATTRIBUTE_NAME = "discoveryKind";
    private static final String METADATA_NAME = "discoverySource";

    @Autowired
    private AttributeEngine attributeEngine;

    @Autowired
    private ConnectorRepository connectorRepository;

    @Autowired
    private AttributeDefinitionRepository attributeDefinitionRepository;

    @Autowired
    private AttributeContentItemRepository attributeContentItemRepository;

    @Autowired
    private AttributeContent2ObjectRepository attributeContent2ObjectRepository;

    @Autowired
    private AttributeContentItemWriter attributeContentItemWriter;

    private UUID connectorUuid;
    private final String attributeUuid = UUID.randomUUID().toString();

    @BeforeEach
    void setUp() {
        Connector connector = new Connector();
        connector.setName("DiscoveryConnector_" + UUID.randomUUID());
        connector.setUrl("http://localhost:9999");
        connector.setVersion(ConnectorVersion.V2);
        connector.setStatus(ConnectorStatus.CONNECTED);
        connectorUuid = connectorRepository.save(connector).getUuid();
    }

    @Test
    void dataContentStoredBeforeAndAfterUpgradeIsReadable() throws AttributeException, NotFoundException {
        UUID oldObject = UUID.randomUUID();
        UUID newObject = UUID.randomUUID();

        attributeEngine.updateDataAttributeDefinitions(connectorUuid, OPERATION, List.of(dataAttributeV2()));
        attributeEngine.updateObjectDataAttributesContent(dataInfo(oldObject), List.of(requestV2("old")));

        attributeEngine.updateDataAttributeDefinitions(connectorUuid, OPERATION, List.of(dataAttributeV3()));
        attributeEngine.updateObjectDataAttributesContent(dataInfo(newObject), List.of(requestV3("new")));

        Assertions
                .assertEquals("old",
                        onlyResponseValue(attributeEngine.getObjectDataAttributesContent(dataInfo(oldObject))));
        Assertions
                .assertEquals("new",
                        onlyResponseValue(attributeEngine.getObjectDataAttributesContent(dataInfo(newObject))));
        Assertions
                .assertEquals("old",
                        onlyRequestValue(attributeEngine.getRequestObjectDataAttributesContent(dataInfo(oldObject))));
        Assertions
                .assertEquals("old",
                        onlyDefinitionValue(attributeEngine
                                .getDefinitionObjectAttributeContent(AttributeType.DATA, connectorUuid, OPERATION,
                                        Resource.DISCOVERY, oldObject)));
    }

    @Test
    void dataDefinitionRefusesAMoveBackToV2() throws AttributeException, NotFoundException {
        UUID object = UUID.randomUUID();
        attributeEngine.updateDataAttributeDefinitions(connectorUuid, OPERATION, List.of(dataAttributeV3()));
        attributeEngine.updateObjectDataAttributesContent(dataInfo(object), List.of(requestV3("stored")));
        List<DataAttributeV2> downgraded = List.of(dataAttributeV2());

        AttributeException refusal = Assertions
                .assertThrows(AttributeException.class,
                        () -> attributeEngine.updateDataAttributeDefinitions(connectorUuid, OPERATION, downgraded));

        Assertions.assertTrue(refusal.getMessage().contains("version changed to 2"), refusal.getMessage());
        Assertions
                .assertEquals("stored",
                        onlyResponseValue(attributeEngine.getObjectDataAttributesContent(dataInfo(object))));
    }

    @Test
    void encryptedDataContentStoredBeforeUpgradeIsReadable() throws AttributeException, NotFoundException {
        UUID object = UUID.randomUUID();
        DataAttributeV2 definitionV2 = dataAttributeV2();
        definitionV2.getProperties().setProtectionLevel(ProtectionLevel.ENCRYPTED);
        attributeEngine.updateDataAttributeDefinitions(connectorUuid, OPERATION, List.of(definitionV2));
        attributeEngine.updateObjectDataAttributesContent(dataInfo(object), List.of(requestV2("secret")));

        DataAttributeV3 definitionV3 = dataAttributeV3();
        definitionV3.getProperties().setProtectionLevel(ProtectionLevel.ENCRYPTED);
        attributeEngine.updateDataAttributeDefinitions(connectorUuid, OPERATION, List.of(definitionV3));

        Assertions
                .assertEquals("secret",
                        onlyResponseValue(attributeEngine.getObjectDataAttributesContent(dataInfo(object))));
        List<AttributeContentItem> stored = storedItems(AttributeType.DATA, ATTRIBUTE_NAME);
        Assertions.assertEquals(1, stored.size());
        AttributeContent placeholder = stored.getFirst().getJson();
        Assertions.assertEquals(AttributeContentType.STRING, placeholder.getContentType());
    }

    @Test
    void metadataContentStoredBeforeAndAfterUpgradeIsReadable() throws AttributeException {
        UUID oldObject = UUID.randomUUID();
        UUID newObject = UUID.randomUUID();

        attributeEngine.updateMetadataAttributes(List.of(metadataAttributeV2("old")), metadataInfo(oldObject));
        attributeEngine.updateMetadataAttributes(List.of(metadataAttributeV3("new")), metadataInfo(newObject));

        Assertions
                .assertEquals("old",
                        onlyMetadataValue(attributeEngine.getMappedMetadataContent(metadataInfo(oldObject))));
        Assertions
                .assertEquals("new",
                        onlyMetadataValue(attributeEngine.getMappedMetadataContent(metadataInfo(newObject))));
        Assertions
                .assertEquals("old", onlyDefinitionContentValue(
                        attributeEngine.getMetadataAttributesDefinitionContent(metadataInfo(oldObject))));
        Assertions
                .assertEquals("new", onlyDefinitionContentValue(
                        attributeEngine.getMetadataAttributesDefinitionContent(metadataInfo(newObject))));
    }

    @Test
    void metadataStaysV3WhenAnotherSenderStillDeclaresV2() throws AttributeException {
        UUID newObject = UUID.randomUUID();
        UUID laterV2Object = UUID.randomUUID();
        attributeEngine.updateMetadataAttributes(List.of(metadataAttributeV3("new")), metadataInfo(newObject));

        attributeEngine.updateMetadataAttributes(List.of(metadataAttributeV2("late")), metadataInfo(laterV2Object));

        Assertions
                .assertEquals("new",
                        onlyMetadataValue(attributeEngine.getMappedMetadataContent(metadataInfo(newObject))));
        Assertions
                .assertEquals("late",
                        onlyMetadataValue(attributeEngine.getMappedMetadataContent(metadataInfo(laterV2Object))));
        Assertions.assertEquals(3, metadataDefinition().getVersion());
        Assertions.assertEquals(3, metadataDefinition().getDefinition().getVersion());
    }

    @Test
    void olderMetadataDeclarationStillChangesProtection() throws AttributeException {
        attributeEngine.updateMetadataAttributes(List.of(metadataAttributeV3("new")), metadataInfo(UUID.randomUUID()));
        MetadataAttributeV2 encryptedV2 = metadataAttributeV2("secret");
        encryptedV2.getProperties().setProtectionLevel(ProtectionLevel.ENCRYPTED);
        UUID object = UUID.randomUUID();

        attributeEngine.updateMetadataAttributes(List.of(encryptedV2), metadataInfo(object));

        AttributeDefinition definition = metadataDefinition();
        Assertions.assertEquals(ProtectionLevel.ENCRYPTED, definition.getProtectionLevel());
        Assertions.assertEquals(3, definition.getVersion());
        Assertions
                .assertTrue(storedItems(AttributeType.META, METADATA_NAME)
                        .stream()
                        .allMatch(item -> item.getEncryptedData() != null));
        Assertions
                .assertEquals("secret",
                        onlyMetadataValue(attributeEngine.getMappedMetadataContent(metadataInfo(object))));
    }

    /**
     * A definition read as v2 that already holds a v3 copy of a value, as metadata whose version column was never
     * updated can.
     */
    @Test
    void upgradeFoldsAValueAlreadyStoredInV3() throws AttributeException {
        UUID v2Object = UUID.randomUUID();
        UUID v3Object = UUID.randomUUID();
        attributeEngine.updateMetadataAttributes(List.of(metadataAttributeV2("same")), metadataInfo(v2Object));
        AttributeDefinition definition = metadataDefinition();
        attributeContentItemWriter.insertIfAbsent(definition.getUuid(), new StringAttributeContentV3("same", "same"));
        AttributeContentItem v3Item = attributeContentItemWriter
                .findPlaintext(definition.getUuid(), new StringAttributeContentV3("same", "same"));
        AttributeContent2Object mapping = new AttributeContent2Object();
        mapping.setConnectorUuid(connectorUuid);
        mapping.setAttributeContentItemUuid(v3Item.getUuid());
        mapping.setObjectType(Resource.CERTIFICATE);
        mapping.setObjectUuid(v3Object);
        attributeContent2ObjectRepository.save(mapping);

        attributeEngine
                .updateMetadataAttributes(List.of(metadataAttributeV3("other")), metadataInfo(UUID.randomUUID()));

        Assertions
                .assertEquals("same",
                        onlyMetadataValue(attributeEngine.getMappedMetadataContent(metadataInfo(v2Object))));
        Assertions
                .assertEquals("same",
                        onlyMetadataValue(attributeEngine.getMappedMetadataContent(metadataInfo(v3Object))));
        Assertions
                .assertEquals(1,
                        storedItems(AttributeType.META, METADATA_NAME)
                                .stream()
                                .filter(item -> "same".equals(item.getJson().getData()))
                                .count());
    }

    private RequestAttributeV2 requestV2(String value) {
        return new RequestAttributeV2(UUID.fromString(attributeUuid), ATTRIBUTE_NAME, AttributeContentType.STRING,
                List.of(new StringAttributeContentV2(value)));
    }

    private RequestAttributeV3 requestV3(String value) {
        return new RequestAttributeV3(UUID.fromString(attributeUuid), ATTRIBUTE_NAME, AttributeContentType.STRING,
                List.of(new StringAttributeContentV3(value)));
    }

    private AttributeDefinition metadataDefinition() {
        return attributeDefinitionRepository
                .findByTypeAndConnectorUuidAndAttributeUuidAndName(AttributeType.META, connectorUuid,
                        UUID.fromString(attributeUuid), METADATA_NAME)
                .orElseThrow();
    }

    private List<AttributeContentItem> storedItems(AttributeType type, String name) {
        AttributeDefinition definition = attributeDefinitionRepository
                .findByTypeAndConnectorUuidAndAttributeUuidAndName(type, connectorUuid, UUID.fromString(attributeUuid),
                        name)
                .orElseThrow();
        return attributeContentItemRepository.findByAttributeDefinitionUuid(definition.getUuid());
    }

    private ObjectAttributeContentInfo dataInfo(UUID objectUuid) {
        return ObjectAttributeContentInfo
                .builder(Resource.DISCOVERY, objectUuid)
                .connector(connectorUuid)
                .operation(OPERATION)
                .build();
    }

    private ObjectAttributeContentInfo metadataInfo(UUID objectUuid) {
        return ObjectAttributeContentInfo.builder(Resource.CERTIFICATE, objectUuid).connector(connectorUuid).build();
    }

    private DataAttributeV2 dataAttributeV2() {
        DataAttributeV2 attribute = new DataAttributeV2();
        attribute.setUuid(attributeUuid);
        attribute.setName(ATTRIBUTE_NAME);
        attribute.setType(AttributeType.DATA);
        attribute.setContentType(AttributeContentType.STRING);
        attribute.setProperties(dataProperties());
        return attribute;
    }

    private DataAttributeV3 dataAttributeV3() {
        DataAttributeV3 attribute = new DataAttributeV3();
        attribute.setUuid(attributeUuid);
        attribute.setName(ATTRIBUTE_NAME);
        attribute.setType(AttributeType.DATA);
        attribute.setContentType(AttributeContentType.STRING);
        attribute.setProperties(dataProperties());
        return attribute;
    }

    private static DataAttributeProperties dataProperties() {
        DataAttributeProperties properties = new DataAttributeProperties();
        properties.setLabel(ATTRIBUTE_NAME);
        return properties;
    }

    private MetadataAttributeV2 metadataAttributeV2(String value) {
        MetadataAttributeV2 attribute = new MetadataAttributeV2();
        attribute.setUuid(attributeUuid);
        attribute.setName(METADATA_NAME);
        attribute.setType(AttributeType.META);
        attribute.setContentType(AttributeContentType.STRING);
        attribute.setProperties(metadataProperties());
        attribute.setContent(List.of(new StringAttributeContentV2(value, value)));
        return attribute;
    }

    private MetadataAttributeV3 metadataAttributeV3(String value) {
        MetadataAttributeV3 attribute = new MetadataAttributeV3();
        attribute.setUuid(attributeUuid);
        attribute.setName(METADATA_NAME);
        attribute.setType(AttributeType.META);
        attribute.setContentType(AttributeContentType.STRING);
        attribute.setProperties(metadataProperties());
        attribute.setContent(List.of(new StringAttributeContentV3(value, value)));
        return attribute;
    }

    private static MetadataAttributeProperties metadataProperties() {
        MetadataAttributeProperties properties = new MetadataAttributeProperties();
        properties.setLabel(METADATA_NAME);
        return properties;
    }

    private static Object onlyResponseValue(List<ResponseAttribute> attributes) {
        Assertions.assertEquals(1, attributes.size());
        return onlyItem(attributes.getFirst().getContent()).getData();
    }

    private static Object onlyRequestValue(List<RequestAttribute> attributes) {
        Assertions.assertEquals(1, attributes.size());
        return onlyItem(attributes.getFirst().getContent()).getData();
    }

    private static Object onlyDefinitionValue(List<DataAttribute> attributes) {
        Assertions.assertEquals(1, attributes.size());
        return onlyItem(attributes.getFirst().getContent()).getData();
    }

    private static Object onlyDefinitionContentValue(List<MetadataAttribute> attributes) {
        Assertions.assertEquals(1, attributes.size());
        return onlyItem(attributes.getFirst().getContent()).getData();
    }

    private static Object onlyMetadataValue(List<MetadataResponseDto> responses) {
        Assertions.assertEquals(1, responses.size());
        List<ResponseMetadata> items = responses.getFirst().getItems();
        Assertions.assertEquals(1, items.size());
        return onlyItem(items.getFirst().getContent()).getData();
    }

    private static AttributeContent onlyItem(List<? extends AttributeContent> content) {
        Assertions.assertEquals(1, content.size());
        return content.getFirst();
    }
}
