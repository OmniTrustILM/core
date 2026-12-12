package com.otilm.core.integration.attribute;

import com.otilm.api.exception.AttributeException;
import com.otilm.api.model.client.attribute.RequestAttribute;
import com.otilm.api.model.client.attribute.RequestAttributeV2;
import com.otilm.api.model.client.attribute.RequestAttributeV3;
import com.otilm.api.model.client.attribute.ResponseAttribute;
import com.otilm.api.model.client.attribute.metadata.GlobalMetadataDefinitionDetailDto;
import com.otilm.api.model.client.attribute.metadata.GlobalMetadataUpdateRequestDto;
import com.otilm.api.model.client.metadata.MetadataResponseDto;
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
import com.otilm.core.attribute.engine.AttributeEngine;
import com.otilm.core.attribute.engine.records.ObjectAttributeContentInfo;
import com.otilm.core.dao.entity.AttributeContent2Object;
import com.otilm.core.dao.entity.AttributeContentItem;
import com.otilm.core.dao.entity.AttributeDefinition;
import com.otilm.core.dao.repository.AttributeContent2ObjectRepository;
import com.otilm.core.dao.repository.AttributeContentItemRepository;
import com.otilm.core.dao.repository.AttributeDefinitionRepository;
import com.otilm.core.dao.repository.ConnectorRepository;
import com.otilm.core.service.AttributeExternalService;
import com.otilm.core.service.writer.AttributeContentItemWriter;
import com.otilm.core.util.BaseSpringBootTest;
import com.otilm.core.util.LockContention;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.Future;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

import static com.otilm.core.util.builders.ConnectorBuilder.aConnector;
import static com.otilm.core.util.builders.DataAttributeV3Builder.aDataAttribute;
import static com.otilm.core.util.builders.RequestAttributeV3Builder.aDataAttributeValue;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * A connector declares an attribute it already declared under schema v2, with the same UUID and name, under schema v3.
 * Content stored before the promotion is converted to v3, and content that still arrives in v2 is stored as v3.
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

    @Autowired
    private LockContention lockContention;

    @Autowired
    private AttributeExternalService attributeService;

    private UUID connectorUuid;
    private final String attributeUuid = UUID.randomUUID().toString();

    @BeforeEach
    void createDiscoveryConnector() {
        connectorUuid = connectorRepository
                .save(aConnector().withGeneratedUuid().withName("discovery-" + UUID.randomUUID()).build())
                .getUuid();
    }

    // ── DataAttributes ────────────────────────────────────────────────────────

    @Nested
    class DataAttributes {

        @Test
        void readsContentStoredInV2_whenDefinitionMovedToV3() throws Exception {
            // given
            var storedBeforePromotion = "stored before promotion";
            UUID object = UUID.randomUUID();
            attributeEngine.updateDataAttributeDefinitions(connectorUuid, OPERATION, List.of(dataAttributeV2()));
            attributeEngine
                    .updateObjectDataAttributesContent(dataInfo(object), List.of(requestV2(storedBeforePromotion)));

            // when
            attributeEngine.updateDataAttributeDefinitions(connectorUuid, OPERATION, List.of(dataAttributeV3()));

            // then
            List<ResponseAttribute> response = attributeEngine.getObjectDataAttributesContent(dataInfo(object));
            assertThat((Object) onlyContent(response.getFirst().getContent()).getData())
                    .isEqualTo(storedBeforePromotion);
            List<RequestAttribute> request = attributeEngine.getRequestObjectDataAttributesContent(dataInfo(object));
            assertThat((Object) onlyContent(request.getFirst().getContent()).getData())
                    .isEqualTo(storedBeforePromotion);
            List<DataAttribute> definitions = attributeEngine
                    .getDefinitionObjectAttributeContent(AttributeType.DATA, connectorUuid, OPERATION,
                            Resource.DISCOVERY, object);
            assertThat((Object) onlyContent(definitions.getFirst().getContent()).getData())
                    .isEqualTo(storedBeforePromotion);
            assertThat(onlyItem(storedItems(AttributeType.DATA, ATTRIBUTE_NAME)).getJson().getContentType())
                    .isEqualTo(AttributeContentType.STRING);
        }

        @Test
        void convertsRowInPlace_whenValueIsNotStoredInV3() throws Exception {
            // given
            UUID object = UUID.randomUUID();
            attributeEngine.updateDataAttributeDefinitions(connectorUuid, OPERATION, List.of(dataAttributeV2()));
            attributeEngine
                    .updateObjectDataAttributesContent(dataInfo(object), List.of(requestV2("stored before promotion")));
            UUID rowBeforePromotion = onlyItem(storedItems(AttributeType.DATA, ATTRIBUTE_NAME)).getUuid();

            // when
            attributeEngine.updateDataAttributeDefinitions(connectorUuid, OPERATION, List.of(dataAttributeV3()));

            // then
            AttributeContentItem rowAfterPromotion = onlyItem(storedItems(AttributeType.DATA, ATTRIBUTE_NAME));
            assertThat(rowAfterPromotion.getUuid()).isEqualTo(rowBeforePromotion);
            assertThat(rowAfterPromotion.getJson().getContentType()).isEqualTo(AttributeContentType.STRING);
        }

        @Test
        void storesContentInV3_whenWrittenAfterPromotion() throws Exception {
            // given
            var storedAfterPromotion = "stored after promotion";
            UUID object = UUID.randomUUID();
            attributeEngine.updateDataAttributeDefinitions(connectorUuid, OPERATION, List.of(dataAttributeV2()));
            attributeEngine.updateDataAttributeDefinitions(connectorUuid, OPERATION, List.of(dataAttributeV3()));

            // when
            attributeEngine
                    .updateObjectDataAttributesContent(dataInfo(object), List.of(requestV3(storedAfterPromotion)));

            // then
            List<ResponseAttribute> response = attributeEngine.getObjectDataAttributesContent(dataInfo(object));
            assertThat((Object) onlyContent(response.getFirst().getContent()).getData())
                    .isEqualTo(storedAfterPromotion);
        }

        @Test
        void keepsCiphertextAndConvertsPlaceholder_whenEncryptedDefinitionMovedToV3() throws Exception {
            // given
            var secret = "secret";
            UUID object = UUID.randomUUID();
            DataAttributeV2 encryptedV2 = dataAttributeV2();
            encryptedV2.getProperties().setProtectionLevel(ProtectionLevel.ENCRYPTED);
            attributeEngine.updateDataAttributeDefinitions(connectorUuid, OPERATION, List.of(encryptedV2));
            attributeEngine.updateObjectDataAttributesContent(dataInfo(object), List.of(requestV2(secret)));
            DataAttributeV3 encryptedV3 = dataAttributeV3();
            encryptedV3.getProperties().setProtectionLevel(ProtectionLevel.ENCRYPTED);

            // when
            attributeEngine.updateDataAttributeDefinitions(connectorUuid, OPERATION, List.of(encryptedV3));

            // then
            List<ResponseAttribute> response = attributeEngine.getObjectDataAttributesContent(dataInfo(object));
            assertThat((Object) onlyContent(response.getFirst().getContent()).getData()).isEqualTo(secret);
            AttributeContentItem stored = onlyItem(storedItems(AttributeType.DATA, ATTRIBUTE_NAME));
            assertThat(stored.getEncryptedData()).isNotNull();
            assertThat(stored.getJson().getContentType()).isEqualTo(AttributeContentType.STRING);
        }

        @Test
        void refusesDeclaration_whenDefinitionMovesBackToV2() throws Exception {
            // given
            var storedInV3 = "stored in v3";
            UUID object = UUID.randomUUID();
            attributeEngine.updateDataAttributeDefinitions(connectorUuid, OPERATION, List.of(dataAttributeV3()));
            attributeEngine.updateObjectDataAttributesContent(dataInfo(object), List.of(requestV3(storedInV3)));
            List<DataAttributeV2> downgraded = List.of(dataAttributeV2());

            // when
            ThrowingCallable declareInV2 = () -> attributeEngine
                    .updateDataAttributeDefinitions(connectorUuid, OPERATION, downgraded);

            // then
            assertThatThrownBy(declareInV2)
                    .isInstanceOf(AttributeException.class)
                    .hasMessageContaining("version changed to 2");
            List<ResponseAttribute> response = attributeEngine.getObjectDataAttributesContent(dataInfo(object));
            assertThat((Object) onlyContent(response.getFirst().getContent()).getData()).isEqualTo(storedInV3);
        }

        @Test
        void storesReportedValueInV3_whenReportedInV2() throws Exception {
            // given
            var reportedInV2 = "reported in v2";
            UUID object = UUID.randomUUID();
            attributeEngine.updateDataAttributeDefinitions(connectorUuid, OPERATION, List.of(dataAttributeV3()));

            // when
            attributeEngine
                    .updateObjectReportedDataAttributesContent(dataInfo(object), List.of(requestV2(reportedInV2)));

            // then
            AttributeContent stored = onlyItem(storedItems(AttributeType.DATA, ATTRIBUTE_NAME)).getJson();
            assertThat(stored.getContentType()).isEqualTo(AttributeContentType.STRING);
            assertThat((Object) stored.getData()).isEqualTo(reportedInV2);
        }

        @Test
        void readsResidualV2Content_whenDefinitionIsV3() throws Exception {
            // given
            var residualV2 = "residual v2";
            UUID object = UUID.randomUUID();
            attributeEngine.updateDataAttributeDefinitions(connectorUuid, OPERATION, List.of(dataAttributeV3()));
            mapStoredValue(definition(AttributeType.DATA, ATTRIBUTE_NAME), new StringAttributeContentV2(residualV2),
                    Resource.DISCOVERY, object);

            // when
            List<ResponseAttribute> response = attributeEngine.getObjectDataAttributesContent(dataInfo(object));

            // then
            AttributeContent responseItem = onlyContent(response.getFirst().getContent());
            assertThat((Object) responseItem.getData()).isEqualTo(residualV2);
            assertThat(responseItem.getContentType()).isEqualTo(AttributeContentType.STRING);
            List<RequestAttribute> request = attributeEngine.getRequestObjectDataAttributesContent(dataInfo(object));
            assertThat(onlyContent(request.getFirst().getContent()).getContentType())
                    .isEqualTo(AttributeContentType.STRING);
            List<DataAttribute> definitions = attributeEngine
                    .getDefinitionObjectAttributeContent(AttributeType.DATA, connectorUuid, OPERATION,
                            Resource.DISCOVERY, object);
            assertThat(onlyContent(definitions.getFirst().getContent()).getContentType())
                    .isEqualTo(AttributeContentType.STRING);
        }
    }

    // ── Metadata ──────────────────────────────────────────────────────────────

    @Nested
    class Metadata {

        @Test
        void readsContentStoredInV2_whenDefinitionMovedToV3() throws Exception {
            // given
            var storedBeforePromotion = "stored before promotion";
            UUID oldObject = UUID.randomUUID();
            attributeEngine
                    .updateMetadataAttributes(List.of(metadataAttributeV2(storedBeforePromotion)),
                            metadataInfo(oldObject));

            // when
            attributeEngine
                    .updateMetadataAttributes(List.of(metadataAttributeV3("stored after promotion")),
                            metadataInfo(UUID.randomUUID()));

            // then
            assertThat(onlyMappedMetadataValue(oldObject)).isEqualTo(storedBeforePromotion);
            assertThat((Object) onlyContent(onlyMetadataDefinition(oldObject).getContent()).getData())
                    .isEqualTo(storedBeforePromotion);
            assertThat(definition(AttributeType.META, METADATA_NAME).getVersion()).isEqualTo(3);
        }

        @Test
        void readsContentStoredInV3_whenDefinitionMovedToV3() throws Exception {
            // given
            var storedAfterPromotion = "stored after promotion";
            UUID newObject = UUID.randomUUID();
            attributeEngine
                    .updateMetadataAttributes(List.of(metadataAttributeV2("stored before promotion")),
                            metadataInfo(UUID.randomUUID()));

            // when
            attributeEngine
                    .updateMetadataAttributes(List.of(metadataAttributeV3(storedAfterPromotion)),
                            metadataInfo(newObject));

            // then
            assertThat(onlyMappedMetadataValue(newObject)).isEqualTo(storedAfterPromotion);
            assertThat((Object) onlyContent(onlyMetadataDefinition(newObject).getContent()).getData())
                    .isEqualTo(storedAfterPromotion);
        }

        @Test
        void keepsV3AndStoresValueInV3_whenAnotherSenderStillDeclaresV2() throws Exception {
            // given
            var sentInV2 = "sent in v2";
            UUID laterV2Object = UUID.randomUUID();
            attributeEngine
                    .updateMetadataAttributes(List.of(metadataAttributeV3("stored in v3")),
                            metadataInfo(UUID.randomUUID()));

            // when
            attributeEngine
                    .updateMetadataAttributes(List.of(metadataAttributeV2(sentInV2)), metadataInfo(laterV2Object));

            // then
            assertThat(onlyMappedMetadataValue(laterV2Object)).isEqualTo(sentInV2);
            AttributeDefinition definition = definition(AttributeType.META, METADATA_NAME);
            assertThat(definition.getVersion()).isEqualTo(3);
            assertThat(definition.getDefinition().getVersion()).isEqualTo(3);
        }

        @Test
        void encryptsAndKeepsV3_whenOlderDeclarationRequestsEncryption() throws Exception {
            // given
            var secret = "secret";
            UUID object = UUID.randomUUID();
            attributeEngine
                    .updateMetadataAttributes(List.of(metadataAttributeV3("stored in v3")),
                            metadataInfo(UUID.randomUUID()));
            MetadataAttributeV2 encryptedV2 = metadataAttributeV2(secret);
            encryptedV2.getProperties().setProtectionLevel(ProtectionLevel.ENCRYPTED);

            // when
            attributeEngine.updateMetadataAttributes(List.of(encryptedV2), metadataInfo(object));

            // then
            AttributeDefinition definition = definition(AttributeType.META, METADATA_NAME);
            assertThat(definition.getProtectionLevel()).isEqualTo(ProtectionLevel.ENCRYPTED);
            assertThat(definition.getVersion()).isEqualTo(3);
            MetadataAttribute storedDefinition = (MetadataAttribute) definition.getDefinition();
            assertThat(storedDefinition.getVersion()).isEqualTo(3);
            assertThat(storedDefinition.getProperties().getProtectionLevel()).isEqualTo(ProtectionLevel.ENCRYPTED);
            assertThat(storedItems(AttributeType.META, METADATA_NAME))
                    .allSatisfy(item -> assertThat(item.getEncryptedData()).isNotNull());
            assertThat(onlyMappedMetadataValue(object)).isEqualTo(secret);
        }

        /**
         * A definition read as v2 that already holds a v3 copy of a value, as metadata whose version column was never
         * updated can.
         */
        @Test
        void foldsIntoOneRow_whenValueIsAlreadyStoredInV3() throws Exception {
            // given
            var sharedValue = "shared value";
            UUID v2Object = UUID.randomUUID();
            UUID v3Object = UUID.randomUUID();
            attributeEngine.updateMetadataAttributes(List.of(metadataAttributeV2(sharedValue)), metadataInfo(v2Object));
            mapStoredValue(definition(AttributeType.META, METADATA_NAME),
                    new StringAttributeContentV3(sharedValue, sharedValue), Resource.CERTIFICATE, v3Object);

            // when
            attributeEngine
                    .updateMetadataAttributes(List.of(metadataAttributeV3("another value")),
                            metadataInfo(UUID.randomUUID()));

            // then
            assertThat(onlyMappedMetadataValue(v2Object)).isEqualTo(sharedValue);
            assertThat(onlyMappedMetadataValue(v3Object)).isEqualTo(sharedValue);
            assertThat(storedItems(AttributeType.META, METADATA_NAME))
                    .filteredOn(item -> sharedValue.equals(item.getJson().getData()))
                    .hasSize(1);
        }

        @Test
        void keepsOneMapping_whenObjectHoldsValueInBothVersions() throws Exception {
            // given
            var sharedValue = "shared value";
            UUID object = UUID.randomUUID();
            attributeEngine.updateMetadataAttributes(List.of(metadataAttributeV2(sharedValue)), metadataInfo(object));
            mapStoredValue(definition(AttributeType.META, METADATA_NAME),
                    new StringAttributeContentV3(sharedValue, sharedValue), Resource.CERTIFICATE, object);

            // when
            attributeEngine
                    .updateMetadataAttributes(List.of(metadataAttributeV3("another value")),
                            metadataInfo(UUID.randomUUID()));

            // then
            assertThat(attributeContent2ObjectRepository.findByObjectTypeAndObjectUuid(Resource.CERTIFICATE, object))
                    .hasSize(1);
            assertThat(onlyMappedMetadataValue(object)).isEqualTo(sharedValue);
        }

        @Test
        void keepsV3AndAppliesEdit_whenOperatorEditsV3GlobalMetadata() throws Exception {
            // given
            var renamed = "renamed by operator";
            var described = "described by operator";
            attributeEngine
                    .updateMetadataAttributes(List.of(metadataAttributeV3("stored in v3")),
                            metadataInfo(UUID.randomUUID()));
            UUID global = UUID
                    .fromString(attributeService
                            .promoteConnectorMetadata(UUID.fromString(attributeUuid), connectorUuid)
                            .getUuid());
            GlobalMetadataUpdateRequestDto edit = new GlobalMetadataUpdateRequestDto();
            edit.setLabel(renamed);
            edit.setDescription(described);

            // when
            GlobalMetadataDefinitionDetailDto edited = attributeService.editGlobalMetadata(global, edit);

            // then
            assertThat(edited.getLabel()).isEqualTo(renamed);
            assertThat(edited.getDescription()).isEqualTo(described);
            AttributeDefinition stored = attributeDefinitionRepository
                    .findByUuidAndTypeAndGlobalTrue(global, AttributeType.META)
                    .orElseThrow();
            assertThat(stored.getVersion()).isEqualTo(3);
            assertThat(stored.getDefinition().getVersion()).isEqualTo(3);
        }

        @Test
        void keepsV3_whenV2DeclarationMeetsV3DefinitionWithStaleVersionColumn() throws Exception {
            // given
            var storedInV3 = "stored in v3";
            var sentInV2 = "sent in v2";
            UUID v3Object = UUID.randomUUID();
            UUID v2Object = UUID.randomUUID();
            attributeEngine.updateMetadataAttributes(List.of(metadataAttributeV3(storedInV3)), metadataInfo(v3Object));
            AttributeDefinition staleColumn = definition(AttributeType.META, METADATA_NAME);
            staleColumn.setVersion(2);
            attributeDefinitionRepository.save(staleColumn);

            // when
            attributeEngine.updateMetadataAttributes(List.of(metadataAttributeV2(sentInV2)), metadataInfo(v2Object));

            // then
            AttributeDefinition definition = definition(AttributeType.META, METADATA_NAME);
            assertThat(definition.getVersion()).isEqualTo(3);
            assertThat(definition.getDefinition().getVersion()).isEqualTo(3);
            assertThat(onlyMappedMetadataValue(v3Object)).isEqualTo(storedInV3);
            assertThat(onlyMappedMetadataValue(v2Object)).isEqualTo(sentInV2);
        }

        @Test
        void appliesEdit_whenOperatorEditsV3GlobalMetadataWithStaleVersionColumn() throws Exception {
            // given
            var described = "described by operator";
            attributeEngine
                    .updateMetadataAttributes(List.of(metadataAttributeV3("stored in v3")),
                            metadataInfo(UUID.randomUUID()));
            UUID global = UUID
                    .fromString(attributeService
                            .promoteConnectorMetadata(UUID.fromString(attributeUuid), connectorUuid)
                            .getUuid());
            AttributeDefinition staleColumn = attributeDefinitionRepository
                    .findByUuidAndTypeAndGlobalTrue(global, AttributeType.META)
                    .orElseThrow();
            staleColumn.setVersion(2);
            attributeDefinitionRepository.save(staleColumn);
            GlobalMetadataUpdateRequestDto edit = new GlobalMetadataUpdateRequestDto();
            edit.setLabel(METADATA_NAME);
            edit.setDescription(described);

            // when
            GlobalMetadataDefinitionDetailDto edited = attributeService.editGlobalMetadata(global, edit);

            // then
            assertThat(edited.getDescription()).isEqualTo(described);
            assertThat(edited.getVersion().getVersion()).isEqualTo(3);
        }

        @Test
        void reusesPreregisteredRow_whenDiscoveryRegistersV2ValueForV3Definition() throws Exception {
            // given
            var discoveredInV2 = "discovered in v2";
            UUID object = UUID.randomUUID();
            attributeEngine
                    .updateMetadataAttributes(List.of(metadataAttributeV3("stored in v3")),
                            metadataInfo(UUID.randomUUID()));
            AttributeDefinition definition = definition(AttributeType.META, METADATA_NAME);

            // when
            attributeEngine
                    .registerAttributeContentItems(definition,
                            List.of(new StringAttributeContentV2(discoveredInV2, discoveredInV2)));
            attributeEngine
                    .updateMetadataAttributes(List.of(metadataAttributeV2(discoveredInV2)), metadataInfo(object));

            // then
            List<AttributeContentItem> discoveredRows = storedItems(AttributeType.META, METADATA_NAME)
                    .stream()
                    .filter(item -> discoveredInV2.equals(item.getJson().getData()))
                    .toList();
            assertThat(onlyItem(discoveredRows).getJson().getContentType()).isEqualTo(AttributeContentType.STRING);
            assertThat(onlyMappedMetadataValue(object)).isEqualTo(discoveredInV2);
        }

        @Test
        void readsResidualV2Content_whenDefinitionIsV3() throws Exception {
            // given
            var residualV2 = "residual v2";
            UUID object = UUID.randomUUID();
            attributeEngine
                    .updateMetadataAttributes(List.of(metadataAttributeV3("stored in v3")),
                            metadataInfo(UUID.randomUUID()));
            mapStoredValue(definition(AttributeType.META, METADATA_NAME),
                    new StringAttributeContentV2(residualV2, residualV2), Resource.CERTIFICATE, object);

            // when
            List<MetadataResponseDto> mapped = attributeEngine.getMappedMetadataContent(metadataInfo(object));

            // then
            AttributeContent mappedItem = onlyContent(onlyItem(onlyItem(mapped).getItems()).getContent());
            assertThat((Object) mappedItem.getData()).isEqualTo(residualV2);
            assertThat(mappedItem.getContentType()).isEqualTo(AttributeContentType.STRING);
            assertThat(onlyContent(onlyMetadataDefinition(object).getContent()).getContentType())
                    .isEqualTo(AttributeContentType.STRING);
        }
    }

    // ── StaleDeclarations ─────────────────────────────────────────────────────

    /**
     * A declaration that read the definition as v2 while another transaction promoted it to v3 waits for that promotion
     * and then decides on the promoted definition.
     */
    @Nested
    class StaleDeclarations {

        @Test
        void refusesStaleV2DataDeclaration_whenPromotionCommitsFirst() throws Exception {
            // given
            attributeEngine.updateDataAttributeDefinitions(connectorUuid, OPERATION, List.of(dataAttributeV2()));
            DataAttributeV2 relabelledV2 = dataAttributeV2();
            relabelledV2.getProperties().setLabel("relabelled in v2");

            // when
            Future<Void> staleDeclaration = lockContention
                    .callBlockedBy(() -> promote(() -> attributeEngine
                            .updateDataAttributeDefinitions(connectorUuid, OPERATION, List.of(dataAttributeV3()))),
                            () -> {
                                attributeEngine
                                        .updateDataAttributeDefinitions(connectorUuid, OPERATION,
                                                List.of(relabelledV2));
                                return null;
                            });
            ThrowingCallable awaitStaleDeclaration = staleDeclaration::get;

            // then
            assertThatThrownBy(awaitStaleDeclaration).hasCauseInstanceOf(AttributeException.class);
            AttributeDefinition definition = definition(AttributeType.DATA, ATTRIBUTE_NAME);
            assertThat(definition.getVersion()).isEqualTo(3);
            assertThat(definition.getLabel()).isEqualTo(ATTRIBUTE_NAME);
        }

        @Test
        void keepsV3AndAppliesProtection_whenStaleV2MetadataDeclarationFollowsPromotion() throws Exception {
            // given
            var storedBeforePromotion = "stored before promotion";
            UUID oldObject = UUID.randomUUID();
            attributeEngine
                    .updateMetadataAttributes(List.of(metadataAttributeV2(storedBeforePromotion)),
                            metadataInfo(oldObject));
            var sentInV2 = "sent in v2";
            UUID staleObject = UUID.randomUUID();
            MetadataAttributeV2 encryptedV2 = metadataAttributeV2(sentInV2);
            encryptedV2.getProperties().setProtectionLevel(ProtectionLevel.ENCRYPTED);

            // when
            Future<Void> staleDeclaration = lockContention
                    .callBlockedBy(() -> promote(() -> attributeEngine
                            .updateMetadataAttributes(List.of(metadataAttributeV3("stored after promotion")),
                                    metadataInfo(UUID.randomUUID()))),
                            () -> {
                                attributeEngine
                                        .updateMetadataAttributes(List.of(encryptedV2), metadataInfo(staleObject));
                                return null;
                            });
            staleDeclaration.get();

            // then
            AttributeDefinition definition = definition(AttributeType.META, METADATA_NAME);
            assertThat(definition.getVersion()).isEqualTo(3);
            assertThat(definition.getProtectionLevel()).isEqualTo(ProtectionLevel.ENCRYPTED);
            assertThat(definition.getDefinition().getVersion()).isEqualTo(3);
            assertThat(onlyMappedMetadataValue(oldObject)).isEqualTo(storedBeforePromotion);
            assertThat(onlyMappedMetadataValue(staleObject)).isEqualTo(sentInV2);
        }
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    /** Runs a promotion in the lock holder's transaction, which keeps the definition's row locked until it commits. */
    private static void promote(ThrowingRunnable promotion) {
        try {
            promotion.run();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    @FunctionalInterface
    private interface ThrowingRunnable {
        void run() throws Exception;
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
        return aDataAttribute().withUuid(UUID.fromString(attributeUuid)).withName(ATTRIBUTE_NAME).build();
    }

    private static DataAttributeProperties dataProperties() {
        DataAttributeProperties properties = new DataAttributeProperties();
        properties.setLabel(ATTRIBUTE_NAME);
        return properties;
    }

    private RequestAttributeV2 requestV2(String value) {
        return new RequestAttributeV2(UUID.fromString(attributeUuid), ATTRIBUTE_NAME, AttributeContentType.STRING,
                List.of(new StringAttributeContentV2(value)));
    }

    private RequestAttributeV3 requestV3(String value) {
        return aDataAttributeValue().withUuid(attributeUuid).withName(ATTRIBUTE_NAME).withStringContent(value).build();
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

    private AttributeDefinition definition(AttributeType type, String name) {
        return attributeDefinitionRepository
                .findByTypeAndConnectorUuidAndAttributeUuidAndName(type, connectorUuid, UUID.fromString(attributeUuid),
                        name)
                .orElseThrow();
    }

    private List<AttributeContentItem> storedItems(AttributeType type, String name) {
        return attributeContentItemRepository.findByAttributeDefinitionUuid(definition(type, name).getUuid());
    }

    /** Stores a value as given, bypassing the engine's conversion, and maps it to an object. */
    private void mapStoredValue(AttributeDefinition definition, AttributeContent value, Resource objectType,
            UUID objectUuid) {
        attributeContentItemWriter.insertIfAbsent(definition.getUuid(), value);
        AttributeContentItem item = attributeContentItemWriter.findPlaintext(definition.getUuid(), value);
        AttributeContent2Object mapping = new AttributeContent2Object();
        mapping.setConnectorUuid(connectorUuid);
        mapping.setAttributeContentItemUuid(item.getUuid());
        mapping.setObjectType(objectType);
        mapping.setObjectUuid(objectUuid);
        attributeContent2ObjectRepository.save(mapping);
    }

    private Object onlyMappedMetadataValue(UUID objectUuid) {
        List<MetadataResponseDto> mapped = attributeEngine.getMappedMetadataContent(metadataInfo(objectUuid));
        return onlyContent(onlyItem(onlyItem(mapped).getItems()).getContent()).getData();
    }

    private MetadataAttribute onlyMetadataDefinition(UUID objectUuid) {
        return onlyItem(attributeEngine.getMetadataAttributesDefinitionContent(metadataInfo(objectUuid)));
    }

    private static AttributeContent onlyContent(List<? extends AttributeContent> content) {
        assertThat(content).hasSize(1);
        return content.getFirst();
    }

    private static <T> T onlyItem(List<? extends T> items) {
        assertThat(items).hasSize(1);
        return items.getFirst();
    }
}
