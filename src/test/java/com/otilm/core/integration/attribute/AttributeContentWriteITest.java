package com.otilm.core.integration.attribute;

import com.otilm.api.exception.AttributeException;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.model.client.attribute.RequestAttribute;
import com.otilm.api.model.common.attribute.common.AttributeContent;
import com.otilm.api.model.common.attribute.common.AttributeType;
import com.otilm.api.model.common.attribute.common.content.AttributeContentType;
import com.otilm.api.model.common.attribute.common.content.data.ProtectionLevel;
import com.otilm.api.model.common.attribute.common.properties.CustomAttributeProperties;
import com.otilm.api.model.common.attribute.common.properties.MetadataAttributeProperties;
import com.otilm.api.model.common.attribute.v3.CustomAttributeV3;
import com.otilm.api.model.common.attribute.v3.DataAttributeV3;
import com.otilm.api.model.common.attribute.v3.MetadataAttributeV3;
import com.otilm.api.model.common.attribute.v3.content.StringAttributeContentV3;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.core.attribute.engine.AttributeContentPreparer;
import com.otilm.core.attribute.engine.AttributeEngine;
import com.otilm.core.attribute.engine.records.ObjectAttributeContentInfo;
import com.otilm.core.dao.entity.AttributeDefinition;
import com.otilm.core.dao.repository.AttributeDefinitionRepository;
import com.otilm.core.dao.repository.CertificateRepository;
import com.otilm.core.dao.repository.ConnectorRepository;
import com.otilm.core.service.store.AttributeWriteSet;
import com.otilm.core.util.BaseSpringBootTest;
import com.otilm.core.util.LockContention;
import java.time.Duration;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import javax.sql.DataSource;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.OptimisticLockingFailureException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.concurrent.DelegatingSecurityContextExecutorService;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;

import static com.otilm.core.util.builders.CertificateBuilder.aCertificate;
import static com.otilm.core.util.builders.ConnectorBuilder.aConnector;
import static com.otilm.core.util.builders.DataAttributeV3Builder.aDataAttribute;
import static com.otilm.core.util.builders.RequestAttributeV3Builder.aCustomAttribute;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.awaitility.Awaitility.await;

/** Attribute content written through the engine while its definition changes, or is rejected by it. */
class AttributeContentWriteITest extends BaseSpringBootTest {

    @Autowired
    private AttributeEngine attributeEngine;
    @Autowired
    private AttributeContentPreparer attributeContentPreparer;
    @Autowired
    private AttributeDefinitionRepository attributeDefinitionRepository;
    @Autowired
    private CertificateRepository certificateRepository;
    @Autowired
    private ConnectorRepository connectorRepository;
    @Autowired
    private LockContention lockContention;
    @Autowired
    private PlatformTransactionManager transactionManager;
    @Autowired
    private DataSource dataSource;

    @Test
    void refusesTheWrite_whenTheDefinitionBecameEncryptedAfterItWasRead() {
        // given
        UUID definitionUuid = saveCustomAttribute(UUID.randomUUID(), ProtectionLevel.NONE);
        UUID certificateUuid = newCertificate();
        writeCustomValue(certificateUuid, definitionUuid, "stored");

        // when
        ThrowingCallable write = () -> inTransaction(() -> {
            attributeDefinitionRepository.findByUuid(definitionUuid).orElseThrow();
            inOwnTransaction(() -> saveCustomAttribute(definitionUuid, ProtectionLevel.ENCRYPTED));
            writeCustomValue(certificateUuid, definitionUuid, "new");
        });

        // then
        assertThatThrownBy(write).isInstanceOf(OptimisticLockingFailureException.class);
        assertThat(customValues(certificateUuid)).containsExactly("stored");
        assertThat(plaintextRows(definitionUuid)).isZero();
    }

    @Test
    void encryptsTheValue_whenProtectionIsSwitchedOnDuringAnOpenWrite() throws Exception {
        // given
        UUID definitionUuid = saveCustomAttribute(UUID.randomUUID(), ProtectionLevel.NONE);
        UUID certificateUuid = newCertificate();

        // when
        try (ExecutorService executor = new DelegatingSecurityContextExecutorService(
                Executors.newSingleThreadExecutor())) {
            Future<?> protectionSwitch = new TransactionTemplate(transactionManager).execute(status -> {
                writeCustomValue(certificateUuid, definitionUuid, "written");
                Future<?> submitted = executor
                        .submit(() -> saveCustomAttribute(definitionUuid, ProtectionLevel.ENCRYPTED));
                await()
                        .atMost(Duration.ofSeconds(30))
                        .pollInterval(Duration.ofMillis(50))
                        .until(() -> submitted.isDone() || aStatementOnDefinitionsWaitsOnALock());
                return submitted;
            });
            protectionSwitch.get(30, TimeUnit.SECONDS);
        }

        // then
        assertThat(plaintextRows(definitionUuid)).isZero();
        assertThat(customValues(certificateUuid)).containsExactly("written");
    }

    @Test
    void storesTheValue_whenAnotherWriteOfTheSameDefinitionIsOpen() {
        // given
        UUID definitionUuid = saveCustomAttribute(UUID.randomUUID(), ProtectionLevel.NONE);
        UUID first = newCertificate();
        UUID second = newCertificate();

        // when
        inTransaction(() -> {
            writeCustomValue(first, definitionUuid, "first");
            inOwnTransaction(() -> {
                failWhenWaitingOnALock();
                writeCustomValue(second, definitionUuid, "second");
            });
        });

        // then
        assertThat(customValues(first)).containsExactly("first");
        assertThat(customValues(second)).containsExactly("second");
    }

    @Test
    void keepsTheStoredValue_whenANewDataValueIsRejected() throws Exception {
        // given
        DataAttributeV3 definition = aDataAttribute().withName("profile").build();
        attributeEngine.updateDataAttributeDefinitions(null, null, List.of(definition));
        var info = ObjectAttributeContentInfo.builder(Resource.CERTIFICATE, newCertificate()).build();
        attributeEngine.updateObjectDataAttributesContent(info, List.of(dataValue(definition, "stored")));
        String malformedWithoutData = null;

        // when
        ThrowingCallable update = () -> attributeEngine
                .updateObjectDataAttributesContent(info, List.of(dataValue(definition, malformedWithoutData)));

        // then
        assertThatThrownBy(update).isInstanceOf(AttributeException.class);
        assertThat(attributeEngine.getRequestObjectDataAttributesContent(info))
                .singleElement()
                .satisfies(attribute -> assertThat(valuesOf(attribute.getContent())).containsExactly("stored"));
    }

    @Test
    void preparesCustomContent_whenNoTransactionIsOpen() throws Exception {
        // given
        UUID definitionUuid = saveCustomAttribute(UUID.randomUUID(), ProtectionLevel.NONE);
        RequestAttribute attribute = aCustomAttribute()
                .withUuid(definitionUuid)
                .withName("pin")
                .withStringContent("value")
                .build();

        // when
        AttributeWriteSet writeSet = attributeContentPreparer
                .prepareCustom(Resource.CERTIFICATE, List.of(attribute), null);

        // then
        assertThat(writeSet.contents())
                .extracting(AttributeWriteSet.PreparedContent::definitionUuid)
                .containsExactly(definitionUuid);
    }

    @Test
    void encryptsStoredContent_whenAnEditorReadTheDefinitionBeforeProtectionWasSwitchedOff() {
        // given
        UUID definitionUuid = saveCustomAttribute(UUID.randomUUID(), ProtectionLevel.ENCRYPTED);
        UUID certificateUuid = newCertificate();
        writeCustomValue(certificateUuid, definitionUuid, "stored");

        // when
        inTransaction(() -> {
            attributeDefinitionRepository.findByUuid(definitionUuid).orElseThrow();
            inOwnTransaction(() -> saveCustomAttribute(definitionUuid, ProtectionLevel.NONE));
            saveCustomAttribute(definitionUuid, ProtectionLevel.ENCRYPTED);
        });

        // then
        assertThat(plaintextRows(definitionUuid)).isZero();
        assertThat(customValues(certificateUuid)).containsExactly("stored");
    }

    @Test
    void deletesTheDefinition_whenAnOpenTransactionReplacesItsContent() throws Exception {
        // given
        UUID definitionUuid = saveCustomAttribute(UUID.randomUUID(), ProtectionLevel.NONE);
        UUID certificateUuid = newCertificate();
        UUID otherCertificateUuid = newCertificate();
        writeCustomValue(certificateUuid, definitionUuid, "stored");

        // when
        Future<Void> deletion = lockContention
                .callBlockedBy(() -> writeCustomValue(otherCertificateUuid, definitionUuid, "other"), () -> {
                    attributeEngine.deleteAttributeDefinition(AttributeType.CUSTOM, definitionUuid);
                    return null;
                }, () -> writeCustomValue(certificateUuid, definitionUuid, "replaced"));
        deletion.get(30, TimeUnit.SECONDS);

        // then
        assertThat(attributeDefinitionRepository.findByUuid(definitionUuid)).isEmpty();
        assertThat(customValues(certificateUuid)).isEmpty();
    }

    @Test
    void refusesTheDeletion_whenAnOpenTransactionDeletesTheDefinitionFirst() {
        // given
        UUID definitionUuid = saveCustomAttribute(UUID.randomUUID(), ProtectionLevel.NONE);

        // when
        Future<Void> secondDeletion = lockContention.callBlockedBy(() -> deleteCustomAttribute(definitionUuid), () -> {
            attributeEngine.deleteAttributeDefinition(AttributeType.CUSTOM, definitionUuid);
            return null;
        });
        ThrowingCallable awaitSecondDeletion = () -> secondDeletion.get(30, TimeUnit.SECONDS);

        // then
        assertThatThrownBy(awaitSecondDeletion).hasCauseInstanceOf(OptimisticLockingFailureException.class);
    }

    @Test
    void registersBothBatches_whenOneAlsoWritesContentOfADefinitionItLeftUnchanged() throws Exception {
        // given
        UUID firstUuid = UUID.fromString("00000000-0000-4000-8000-000000000001");
        UUID secondUuid = UUID.fromString("00000000-0000-4000-8000-000000000002");
        registerDataAttributes(null, dataAttribute(firstUuid, "first"), dataAttribute(secondUuid, "second"));
        var info = ObjectAttributeContentInfo.builder(Resource.CERTIFICATE, newCertificate()).build();

        // when
        Future<Void> otherBatch = lockContention
                .callBlockedBy(() -> registerDataAttributes(null, dataAttribute(firstUuid, "first"),
                        dataAttribute(secondUuid, "second, relabelled")), () -> {
                            registerDataAttributes(null, dataAttribute(firstUuid, "first, relabelled"),
                                    dataAttribute(secondUuid, "second, relabelled again"));
                            return null;
                        }, () -> writeDataValue(info, dataAttribute(firstUuid, "first"), "written"));
        otherBatch.get(30, TimeUnit.SECONDS);

        // then
        assertThat(dataValues(info)).containsExactly("written");
        assertThat(attributeDefinitionRepository.findAll())
                .extracting(AttributeDefinition::getLabel)
                .containsExactlyInAnyOrder("first, relabelled", "second, relabelled again");
    }

    @Test
    void encryptsStoredContentOnce_whenABatchDeclaresTheAttributeTwice() {
        // given
        UUID attributeUuid = UUID.randomUUID();
        DataAttributeV3 plaintext = dataAttribute(attributeUuid, "token");
        registerDataAttributes(null, plaintext);
        var info = ObjectAttributeContentInfo.builder(Resource.CERTIFICATE, newCertificate()).build();
        writeDataValue(info, plaintext, "stored");
        DataAttributeV3 encrypted = dataAttribute(attributeUuid, "token");
        encrypted.getProperties().setProtectionLevel(ProtectionLevel.ENCRYPTED);
        DataAttributeV3 encryptedAgain = dataAttribute(attributeUuid, "token");
        encryptedAgain.getProperties().setProtectionLevel(ProtectionLevel.ENCRYPTED);

        // when
        registerDataAttributes(null, encrypted, encryptedAgain);

        // then
        assertThat(dataValues(info)).containsExactly("stored");
        assertThat(storedJson()).singleElement().asString().doesNotContain("\"stored\"");
    }

    @Test
    void removesAConnector_whenAnOpenTransactionReplacesItsDataContent() throws Exception {
        // given
        UUID connectorUuid = newConnector();
        DataAttributeV3 definition = dataAttribute(UUID.randomUUID(), "profile");
        registerDataAttributes(connectorUuid, definition);
        var info = contentOf(connectorUuid);
        var otherInfo = contentOf(connectorUuid);
        writeDataValue(info, definition, "stored");

        // when
        Future<Void> removal = lockContention
                .callBlockedBy(() -> writeDataValue(otherInfo, definition, "other"), () -> {
                    attributeEngine.deleteConnectorAttributeDefinitionsContent(connectorUuid);
                    return null;
                }, () -> writeDataValue(info, definition, "replaced"));
        removal.get(30, TimeUnit.SECONDS);

        // then
        assertThat(attributeDefinitionRepository.findAll()).isEmpty();
        assertThat(dataValues(info)).isEmpty();
    }

    @Test
    void removesAConnector_whenAnOpenTransactionOverwritesGlobalMetadataItReported() throws Exception {
        // given
        UUID removedConnector = newConnector();
        UUID otherConnector = newConnector();
        UUID certificateUuid = newCertificate();
        UUID otherCertificateUuid = newCertificate();
        overwriteGlobalMetadata(removedConnector, certificateUuid, "stored");

        // when
        Future<Void> removal = lockContention
                .callBlockedBy(() -> overwriteGlobalMetadata(otherConnector, otherCertificateUuid, "other"), () -> {
                    attributeEngine.deleteConnectorAttributeDefinitionsContent(removedConnector);
                    return null;
                }, () -> overwriteGlobalMetadata(otherConnector, certificateUuid, "replaced"));
        removal.get(30, TimeUnit.SECONDS);

        // then
        assertThat(attributeDefinitionRepository.findAll())
                .singleElement()
                .extracting(AttributeDefinition::getConnectorUuid)
                .isNull();
        assertThat(storedJson()).hasSize(3).anyMatch(json -> json.contains("replaced"));
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static DataAttributeV3 dataAttribute(UUID uuid, String label) {
        return aDataAttribute().withUuid(uuid).withName("data-" + uuid).withLabel(label).build();
    }

    private void registerDataAttributes(UUID connectorUuid, DataAttributeV3... attributes) {
        try {
            attributeEngine.updateDataAttributeDefinitions(connectorUuid, null, List.of(attributes));
        } catch (AttributeException e) {
            throw new IllegalStateException(e);
        }
    }

    private void writeDataValue(ObjectAttributeContentInfo info, DataAttributeV3 definition, String value) {
        try {
            attributeEngine.updateObjectDataAttributesContent(info, List.of(dataValue(definition, value)));
        } catch (AttributeException e) {
            throw new IllegalStateException(e);
        }
    }

    private List<Object> dataValues(ObjectAttributeContentInfo info) {
        return attributeEngine
                .getRequestObjectDataAttributesContent(info)
                .stream()
                .flatMap(attribute -> valuesOf(attribute.getContent()).stream())
                .toList();
    }

    private void overwriteGlobalMetadata(UUID connectorUuid, UUID certificateUuid, String value) {
        MetadataAttributeV3 metadata = new MetadataAttributeV3();
        metadata.setUuid("00000000-0000-4000-8000-000000000003");
        metadata.setName("origin");
        metadata.setType(AttributeType.META);
        metadata.setContentType(AttributeContentType.STRING);
        metadata.setContent(List.of(new StringAttributeContentV3(value)));
        MetadataAttributeProperties properties = new MetadataAttributeProperties();
        properties.setLabel("Origin");
        properties.setGlobal(true);
        properties.setOverwrite(true);
        metadata.setProperties(properties);
        var info = ObjectAttributeContentInfo
                .builder(Resource.CERTIFICATE, certificateUuid)
                .connector(connectorUuid)
                .build();
        try {
            attributeEngine.updateMetadataAttribute(metadata, info);
        } catch (AttributeException e) {
            throw new IllegalStateException(e);
        }
    }

    private ObjectAttributeContentInfo contentOf(UUID connectorUuid) {
        return ObjectAttributeContentInfo
                .builder(Resource.CERTIFICATE, newCertificate())
                .connector(connectorUuid)
                .build();
    }

    private UUID newConnector() {
        String name = "connector-" + UUID.randomUUID();
        return connectorRepository
                .saveAndFlush(aConnector().withName(name).withUrl("http://" + name).build())
                .getUuid();
    }

    private static RequestAttribute dataValue(DataAttributeV3 definition, String value) {
        return aCustomAttribute()
                .withUuid(UUID.fromString(definition.getUuid()))
                .withName(definition.getName())
                .withStringContent(value)
                .build();
    }

    private static List<Object> valuesOf(List<? extends AttributeContent> content) {
        return content.stream().<Object>map(AttributeContent::getData).toList();
    }

    private UUID newCertificate() {
        return certificateRepository.saveAndFlush(aCertificate().build()).getUuid();
    }

    private UUID saveCustomAttribute(UUID uuid, ProtectionLevel protectionLevel) {
        CustomAttributeV3 attribute = new CustomAttributeV3();
        attribute.setUuid(uuid.toString());
        attribute.setName("pin");
        attribute.setContentType(AttributeContentType.STRING);
        CustomAttributeProperties properties = new CustomAttributeProperties();
        properties.setLabel("PIN");
        properties.setProtectionLevel(protectionLevel);
        attribute.setProperties(properties);
        try {
            return attributeEngine.updateCustomAttributeDefinition(attribute, List.of(Resource.CERTIFICATE)).getUuid();
        } catch (AttributeException e) {
            throw new IllegalStateException(e);
        }
    }

    private void deleteCustomAttribute(UUID definitionUuid) {
        try {
            attributeEngine.deleteAttributeDefinition(AttributeType.CUSTOM, definitionUuid);
        } catch (NotFoundException e) {
            throw new IllegalStateException(e);
        }
    }

    private void writeCustomValue(UUID certificateUuid, UUID definitionUuid, String value) {
        try {
            attributeEngine
                    .updateObjectCustomAttributeContent(Resource.CERTIFICATE, certificateUuid, definitionUuid, null,
                            List.of(new StringAttributeContentV3(value)), null);
        } catch (Exception e) {
            if (e instanceof RuntimeException unchecked) {
                throw unchecked;
            }
            throw new IllegalStateException(e);
        }
    }

    private List<Object> customValues(UUID certificateUuid) {
        return attributeEngine
                .getObjectCustomAttributesContentForSystemContext(Resource.CERTIFICATE, certificateUuid)
                .stream()
                .flatMap(attribute -> valuesOf(attribute.getContent()).stream())
                .toList();
    }

    private List<String> storedJson() {
        return new JdbcTemplate(dataSource)
                .queryForList("SELECT CAST(json AS text) FROM attribute_content_item", String.class);
    }

    private int plaintextRows(UUID definitionUuid) {
        return new JdbcTemplate(dataSource)
                .queryForObject(
                        "SELECT count(*) FROM attribute_content_item"
                                + " WHERE attribute_definition_uuid = ? AND encrypted_data IS NULL",
                        Integer.class, definitionUuid);
    }

    private boolean aStatementOnDefinitionsWaitsOnALock() {
        return new JdbcTemplate(dataSource)
                .queryForObject(
                        "SELECT count(*) FROM pg_stat_activity"
                                + " WHERE wait_event_type = 'Lock' AND query ILIKE '%attribute_definition%'",
                        Integer.class) > 0;
    }

    private void failWhenWaitingOnALock() {
        new JdbcTemplate(dataSource).execute("SET LOCAL lock_timeout = '3s'");
    }

    private void inTransaction(Runnable work) {
        new TransactionTemplate(transactionManager).executeWithoutResult(status -> work.run());
    }

    private void inOwnTransaction(Runnable work) {
        TransactionTemplate own = new TransactionTemplate(transactionManager);
        own.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
        own.executeWithoutResult(status -> work.run());
    }
}
