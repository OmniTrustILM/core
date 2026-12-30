package com.otilm.core.integration.attribute;

import com.otilm.api.exception.AttributeException;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.model.client.attribute.RequestAttribute;
import com.otilm.api.model.common.attribute.common.AttributeContent;
import com.otilm.api.model.common.attribute.common.AttributeType;
import com.otilm.api.model.common.attribute.common.DataAttribute;
import com.otilm.api.model.common.attribute.common.content.AttributeContentType;
import com.otilm.api.model.common.attribute.common.content.data.ProtectionLevel;
import com.otilm.api.model.common.attribute.common.properties.CustomAttributeProperties;
import com.otilm.api.model.common.attribute.common.properties.DataAttributeProperties;
import com.otilm.api.model.common.attribute.common.properties.MetadataAttributeProperties;
import com.otilm.api.model.common.attribute.v2.DataAttributeV2;
import com.otilm.api.model.common.attribute.v2.MetadataAttributeV2;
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
import com.otilm.core.service.handler.CertificateHandler;
import com.otilm.core.service.store.AttributeWriteSet;
import com.otilm.core.service.writer.TokenInstanceReferenceWriter;
import com.otilm.core.util.BaseSpringBootTest;
import com.otilm.core.util.LockContention;
import java.time.Duration;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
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
    private CertificateHandler certificateHandler;
    @Autowired
    private CertificateRepository certificateRepository;
    @Autowired
    private ConnectorRepository connectorRepository;
    @Autowired
    private TokenInstanceReferenceWriter tokenInstanceReferenceWriter;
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
        UUID certificateUuid = createCertificate();
        writeCustomValue(certificateUuid, definitionUuid, "stored");

        // when
        ThrowingCallable write = () -> runInTransaction(() -> {
            attributeDefinitionRepository.findByUuid(definitionUuid).orElseThrow();
            runInOwnTransaction(() -> saveCustomAttribute(definitionUuid, ProtectionLevel.ENCRYPTED));
            writeCustomValue(certificateUuid, definitionUuid, "new");
        });

        // then
        assertThatThrownBy(write).isInstanceOf(OptimisticLockingFailureException.class);
        assertThat(readCustomValues(certificateUuid)).containsExactly("stored");
        assertThat(countPlaintextRows(definitionUuid)).isZero();
    }

    @Test
    void encryptsTheValue_whenProtectionIsSwitchedOnDuringAnOpenWrite() throws Exception {
        // given
        UUID definitionUuid = saveCustomAttribute(UUID.randomUUID(), ProtectionLevel.NONE);
        UUID certificateUuid = createCertificate();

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
                        .until(() -> submitted.isDone() || isAStatementOnDefinitionsWaitingForALock());
                return submitted;
            });
            protectionSwitch.get(30, TimeUnit.SECONDS);
        }

        // then
        assertThat(countPlaintextRows(definitionUuid)).isZero();
        assertThat(readCustomValues(certificateUuid)).containsExactly("written");
    }

    @Test
    void storesTheValue_whenAnotherWriteOfTheSameDefinitionIsOpen() {
        // given
        UUID definitionUuid = saveCustomAttribute(UUID.randomUUID(), ProtectionLevel.NONE);
        UUID first = createCertificate();
        UUID second = createCertificate();

        // when
        runInTransaction(() -> {
            writeCustomValue(first, definitionUuid, "first");
            runInOwnTransaction(() -> {
                failWhenWaitingOnALock();
                writeCustomValue(second, definitionUuid, "second");
            });
        });

        // then
        assertThat(readCustomValues(first)).containsExactly("first");
        assertThat(readCustomValues(second)).containsExactly("second");
    }

    @Test
    void keepsTheStoredValue_whenANewDataValueIsRejected() throws Exception {
        // given
        DataAttributeV3 definition = aDataAttribute().withName("profile").build();
        attributeEngine.updateDataAttributeDefinitions(null, null, List.of(definition));
        var info = ObjectAttributeContentInfo.builder(Resource.CERTIFICATE, createCertificate()).build();
        attributeEngine.updateObjectDataAttributesContent(info, List.of(buildDataValue(definition, "stored")));
        String malformedWithoutData = null;

        // when
        ThrowingCallable update = () -> attributeEngine
                .updateObjectDataAttributesContent(info, List.of(buildDataValue(definition, malformedWithoutData)));

        // then
        assertThatThrownBy(update).isInstanceOf(AttributeException.class);
        assertThat(attributeEngine.getRequestObjectDataAttributesContent(info))
                .singleElement()
                .satisfies(attribute -> assertThat(extractValues(attribute.getContent())).containsExactly("stored"));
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
        UUID certificateUuid = createCertificate();
        writeCustomValue(certificateUuid, definitionUuid, "stored");

        // when
        runInTransaction(() -> {
            attributeDefinitionRepository.findByUuid(definitionUuid).orElseThrow();
            runInOwnTransaction(() -> saveCustomAttribute(definitionUuid, ProtectionLevel.NONE));
            saveCustomAttribute(definitionUuid, ProtectionLevel.ENCRYPTED);
        });

        // then
        assertThat(countPlaintextRows(definitionUuid)).isZero();
        assertThat(readCustomValues(certificateUuid)).containsExactly("stored");
    }

    @Test
    void deletesTheDefinition_whenAnOpenTransactionReplacesItsContent() throws Exception {
        // given
        UUID definitionUuid = saveCustomAttribute(UUID.randomUUID(), ProtectionLevel.NONE);
        UUID certificateUuid = createCertificate();
        UUID otherCertificateUuid = createCertificate();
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
        assertThat(readCustomValues(certificateUuid)).isEmpty();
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
        String changedFirstLabel = "first, relabelled";
        String changedSecondLabel = "second, relabelled";
        String lastSecondLabel = "second, relabelled again";
        registerDataAttributes(null, buildDataAttribute(firstUuid, "first"), buildDataAttribute(secondUuid, "second"));
        var info = ObjectAttributeContentInfo.builder(Resource.CERTIFICATE, createCertificate()).build();

        // when
        Future<Void> otherBatch = lockContention
                .callBlockedBy(() -> registerDataAttributes(null, buildDataAttribute(firstUuid, "first"),
                        buildDataAttribute(secondUuid, changedSecondLabel)), () -> {
                            registerDataAttributes(null, buildDataAttribute(firstUuid, changedFirstLabel),
                                    buildDataAttribute(secondUuid, lastSecondLabel));
                            return null;
                        }, () -> writeDataValue(info, buildDataAttribute(firstUuid, "first"), "written"));
        otherBatch.get(30, TimeUnit.SECONDS);

        // then
        assertThat(readDataValues(info)).containsExactly("written");
        assertThat(attributeDefinitionRepository.findAll())
                .extracting(AttributeDefinition::getLabel)
                .containsExactlyInAnyOrder(changedFirstLabel, lastSecondLabel);
    }

    @Test
    void encryptsStoredContentOnce_whenABatchDeclaresTheAttributeTwice() {
        // given
        UUID attributeUuid = UUID.randomUUID();
        DataAttributeV3 plaintext = buildDataAttribute(attributeUuid, "token");
        registerDataAttributes(null, plaintext);
        var info = ObjectAttributeContentInfo.builder(Resource.CERTIFICATE, createCertificate()).build();
        writeDataValue(info, plaintext, "stored");
        DataAttributeV3 encrypted = buildDataAttribute(attributeUuid, "token");
        encrypted.getProperties().setProtectionLevel(ProtectionLevel.ENCRYPTED);
        DataAttributeV3 encryptedAgain = buildDataAttribute(attributeUuid, "token");
        encryptedAgain.getProperties().setProtectionLevel(ProtectionLevel.ENCRYPTED);

        // when
        registerDataAttributes(null, encrypted, encryptedAgain);

        // then
        assertThat(readDataValues(info)).containsExactly("stored");
        assertThat(readStoredJson()).singleElement().asString().doesNotContain("\"stored\"");
    }

    @Test
    void removesAConnector_whenAnOpenTransactionReplacesItsDataContent() throws Exception {
        // given
        UUID connectorUuid = createConnector();
        DataAttributeV3 definition = buildDataAttribute(UUID.randomUUID(), "profile");
        registerDataAttributes(connectorUuid, definition);
        var info = targetNewCertificate(connectorUuid);
        var otherInfo = targetNewCertificate(connectorUuid);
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
        assertThat(readDataValues(info)).isEmpty();
    }

    @Test
    void removesAConnector_whenAnOpenTransactionOverwritesGlobalMetadataItReported() throws Exception {
        // given
        UUID removedConnector = createConnector();
        UUID otherConnector = createConnector();
        UUID certificateUuid = createCertificate();
        UUID otherCertificateUuid = createCertificate();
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
        assertThat(readStoredJson()).hasSize(3).anyMatch(json -> json.contains("replaced"));
    }

    @Test
    void convertsStoredContent_whenAnOpenTransactionDropsItAndKeepsALaterDefinition() throws Exception {
        // given
        UUID convertedUuid = UUID.fromString("00000000-0000-4000-8000-000000000001");
        DataAttributeV3 kept = buildDataAttribute(UUID.fromString("00000000-0000-4000-8000-000000000002"), "kept");
        DataAttributeV3 encrypted = buildDataAttribute(convertedUuid, "converted");
        encrypted.getProperties().setProtectionLevel(ProtectionLevel.ENCRYPTED);
        registerDataAttributes(null, encrypted, kept);
        var first = targetNewCertificate(null);
        var second = targetNewCertificate(null);
        writeDataValue(first, encrypted, "same");
        writeDataValue(second, encrypted, "same");

        // when
        Future<Void> conversion = lockContention
                .callBlockedBy(() -> writeDataValue(targetNewCertificate(null), kept, "other"), () -> {
                    registerDataAttributes(null, buildDataAttribute(convertedUuid, "converted"), kept);
                    return null;
                }, () -> {
                    writeDataValue(first, kept, "first");
                    writeDataValue(second, kept, "second");
                });
        conversion.get(30, TimeUnit.SECONDS);

        // then
        assertThat(readDataValues(first)).containsExactly("first");
        assertThat(readDataValues(second)).containsExactly("second");
        assertThat(attributeDefinitionRepository.findAll())
                .extracting(AttributeDefinition::getProtectionLevel)
                .doesNotContain(ProtectionLevel.ENCRYPTED);
    }

    @Test
    void registersOnlyTheDefinitionsBeforeTheRefusedOne_whenItsContentTypeChanged() {
        // given
        UUID beforeUuid = UUID.fromString("00000000-0000-4000-8000-000000000001");
        UUID refusedUuid = UUID.fromString("00000000-0000-4000-8000-000000000002");
        UUID afterUuid = UUID.fromString("00000000-0000-4000-8000-000000000003");
        DataAttributeV3 refused = buildDataAttribute(refusedUuid, "refused");
        registerDataAttributes(null, refused);
        refused.setContentType(AttributeContentType.INTEGER);

        // when
        ThrowingCallable registration = () -> attributeEngine
                .updateDataAttributeDefinitions(null, null, List
                        .of(buildDataAttribute(beforeUuid, "before"), refused, buildDataAttribute(afterUuid, "after")));

        // then
        assertThatThrownBy(registration).isInstanceOf(AttributeException.class);
        assertThat(attributeDefinitionRepository.findAll())
                .extracting(AttributeDefinition::getAttributeUuid)
                .containsExactlyInAnyOrder(beforeUuid, refusedUuid);
    }

    @Test
    void registersNoLaterDefinition_whenARepeatedDeclarationIsOlderThanTheOneBeforeIt() {
        // given
        UUID repeatedUuid = UUID.fromString("00000000-0000-4000-8000-000000000001");
        UUID laterUuid = UUID.fromString("00000000-0000-4000-8000-000000000002");
        DataAttributeV2 older = buildOlderDataAttribute(repeatedUuid, "repeated");
        registerDataAttributes(null, older);

        // when
        ThrowingCallable registration = () -> attributeEngine
                .updateDataAttributeDefinitions(null, null,
                        List
                                .of(buildDataAttribute(repeatedUuid, "repeated"), older,
                                        buildDataAttribute(laterUuid, "later")));

        // then
        assertThatThrownBy(registration).isInstanceOf(AttributeException.class);
        assertThat(attributeDefinitionRepository.findAll())
                .singleElement()
                .returns(repeatedUuid, AttributeDefinition::getAttributeUuid)
                .returns(3, AttributeDefinition::getVersion);
    }

    @Test
    void writesMetadataDeclaredTwice_whenAnOpenTransactionChangesItsDefinitionAfterWritingContent() throws Exception {
        // given
        String changedLabel = "renamed";
        UUID connectorUuid = createConnector();
        writeOwnMetadata(connectorUuid, createCertificate(), "stored");
        var target = targetNewCertificate(connectorUuid);
        UUID otherCertificateUuid = createCertificate();

        // when
        Future<Void> write = lockContention
                .callBlockedBy(() -> writeOwnMetadata(connectorUuid, otherCertificateUuid, "other"), () -> {
                    attributeEngine
                            .updateMetadataAttributes(List
                                    .of(buildOwnMetadata("zone", "first"), buildOwnMetadata(changedLabel, "second")),
                                    target);
                    return null;
                }, () -> writeMetadata(connectorUuid, otherCertificateUuid, buildOwnMetadata(changedLabel, "changed")));
        write.get(30, TimeUnit.SECONDS);

        // then
        assertThat(attributeDefinitionRepository.findAll())
                .singleElement()
                .returns(changedLabel, AttributeDefinition::getLabel);
        assertThat(readStoredJson())
                .anyMatch(json -> json.contains("second"))
                .anyMatch(json -> json.contains("changed"));
    }

    @Test
    void registersDiscoveredMetadataReportedUnderTwoUuids_whenAnOpenTransactionChangesItsDefinitionAfterWritingContent()
            throws Exception {
        // given
        String changedLabel = "renamed";
        String storedUuid = "00000000-0000-4000-8000-000000000003";
        UUID connectorUuid = createConnector();
        UUID certificateUuid = createCertificate();
        writeMetadata(connectorUuid, createCertificate(), buildGlobalZone(storedUuid, "zone", "stored"));
        var first = buildGlobalZone(storedUuid, "zone", "first");
        var second = buildGlobalZone("00000000-0000-4000-8000-000000000005", changedLabel, "second");

        // when
        Future<Void> registration = lockContention
                .callBlockedBy(() -> writeMetadata(connectorUuid, certificateUuid,
                        buildGlobalZone(storedUuid, "zone", "other")), () -> {
                            certificateHandler
                                    .updateMetadataDefinition(List.of(first, second),
                                            Map
                                                    .of(first.getUuid(), new HashSet<>(first.getContent()),
                                                            second.getUuid(), new HashSet<>(second.getContent())),
                                            connectorUuid, "discovery");
                            return null;
                        }, () -> writeMetadata(connectorUuid, certificateUuid,
                                buildGlobalZone(storedUuid, changedLabel, "changed")));
        registration.get(30, TimeUnit.SECONDS);

        // then
        assertThat(attributeDefinitionRepository.findAll())
                .singleElement()
                .returns(changedLabel, AttributeDefinition::getLabel);
        assertThat(readStoredJson())
                .anyMatch(json -> json.contains("first"))
                .anyMatch(json -> json.contains("second"))
                .anyMatch(json -> json.contains("changed"));
    }

    @Test
    void writesGlobalMetadataReportedUnderAnotherUuid_whenAnOpenTransactionRemovesTheConnector() throws Exception {
        // given
        UUID removedConnector = createConnector();
        UUID owner = createConnector();
        String storedUuidBeforeOwn = "00000000-0000-4000-8000-000000000003";
        String reportedUuidAfterOwn = "00000000-0000-4000-8000-000000000005";
        writeMetadata(owner, createCertificate(), buildGlobalZone(storedUuidBeforeOwn, "zone", "owner's"));
        var target = targetNewCertificate(removedConnector);
        writeOwnMetadata(removedConnector, target.objectUuid(), "stored");

        // when
        Future<Void> write = lockContention
                .callBlockedBy(() -> writeMetadata(owner, createCertificate(),
                        buildGlobalZone(storedUuidBeforeOwn, "relabelled", "owner's")), () -> {
                            attributeEngine
                                    .updateMetadataAttributes(
                                            List
                                                    .of(buildOwnMetadata("zone", "local"),
                                                            buildGlobalZone(reportedUuidAfterOwn, "zone", "global")),
                                            target);
                            return null;
                        }, () -> attributeEngine.deleteConnectorAttributeDefinitionsContent(removedConnector));
        write.get(30, TimeUnit.SECONDS);

        // then
        assertThat(attributeDefinitionRepository.findAll())
                .extracting(AttributeDefinition::getConnectorUuid)
                .containsExactlyInAnyOrder(owner, null, removedConnector);
        assertThat(readStoredJson()).anyMatch(json -> json.contains("local")).anyMatch(json -> json.contains("global"));
    }

    @Test
    void writesOwnAndGlobalMetadataOfOneKey_whenAnOpenTransactionWritesThemInTheOtherOrder() throws Exception {
        // given
        UUID connectorUuid = createConnector();
        UUID otherCertificateUuid = createCertificate();
        var target = targetNewCertificate(connectorUuid);
        var own = buildOwnMetadata("zone", "own");
        var global = buildGlobalZone(own.getUuid(), "zone", "global");
        writeMetadata(createConnector(), createCertificate(), global);
        writeMetadata(connectorUuid, createCertificate(), own);

        // when
        Future<Void> write = lockContention
                .callBlockedBy(() -> writeMetadata(connectorUuid, otherCertificateUuid, own), () -> {
                    attributeEngine.updateMetadataAttributes(List.of(global, own), target);
                    return null;
                }, () -> writeMetadata(connectorUuid, otherCertificateUuid, global));
        write.get(30, TimeUnit.SECONDS);

        // then
        assertThat(readMetadataValues(target)).containsExactlyInAnyOrder("own", "global");
    }

    @Test
    void removesAConnector_whenAnOpenTransactionWritesItsOwnAndGlobalMetadataOfOneKey() throws Exception {
        // given
        UUID removedConnector = createConnector();
        UUID owner = createConnector();
        UUID certificateUuid = createCertificate();
        var own = buildOwnMetadata("zone", "own");
        var global = buildGlobalZone(own.getUuid(), "zone", "global");
        writeMetadata(owner, createCertificate(), global);
        writeMetadata(removedConnector, certificateUuid, global);
        writeMetadata(removedConnector, certificateUuid, own);

        // when
        Future<?> removal = lockContention
                .callBlockedBy(() -> writeMetadata(removedConnector, certificateUuid, own), () -> {
                    attributeEngine.deleteConnectorAttributeDefinitionsContent(removedConnector);
                    return null;
                }, () -> writeMetadata(removedConnector, certificateUuid, global));
        removal.get(30, TimeUnit.SECONDS);

        // then
        assertThat(attributeDefinitionRepository.findAll())
                .extracting(AttributeDefinition::getConnectorUuid)
                .containsExactlyInAnyOrder(owner, null);
    }

    @Test
    void removesAConnector_whenATokenUpdateWaitsForItsDataDefinition() {
        // given
        UUID connectorUuid = createConnector();
        UUID dataUuid = UUID.randomUUID();
        DataAttributeV3 definition = buildDataAttribute(dataUuid, "slot");
        registerDataAttributes(connectorUuid, definition);
        writeOwnMetadata(connectorUuid, createCertificate(), "stored");

        // when
        Future<Void> tokenUpdate = lockContention
                .callBlockedBy(() -> registerDataAttributes(connectorUuid, buildDataAttribute(dataUuid, "renamed")),
                        () -> {
                            tokenInstanceReferenceWriter
                                    .updateAttributes(UUID.randomUUID(), connectorUuid, List.of(),
                                            List.of(buildDataValue(definition, "1")),
                                            List.of(buildOwnMetadata("zone", "reported")));
                            return null;
                        }, () -> attributeEngine.deleteConnectorAttributeDefinitionsContent(connectorUuid));
        ThrowingCallable finishTokenUpdate = () -> tokenUpdate.get(30, TimeUnit.SECONDS);

        // then
        assertThatThrownBy(finishTokenUpdate).hasCauseInstanceOf(OptimisticLockingFailureException.class);
        assertThat(attributeDefinitionRepository.findAll())
                .singleElement()
                .returns(AttributeType.META, AttributeDefinition::getType)
                .returns(null, AttributeDefinition::getConnectorUuid);
        assertThat(readStoredJson()).singleElement().asString().contains("stored");
    }

    @Test
    void keepsTheNewestMetadataVersion_whenOneBatchDeclaresItInTwoVersions() throws Exception {
        // given
        var target = targetNewCertificate(createConnector());
        MetadataAttributeV2 older = buildOlderOwnMetadata("zone");
        MetadataAttributeV3 newer = buildOwnMetadata("zone", "newer");
        newer.setContent(null);
        attributeEngine.updateMetadataAttributes(List.of(older), target);

        // when
        attributeEngine.updateMetadataAttributes(List.of(newer, older), target);

        // then
        assertThat(attributeDefinitionRepository.findAll()).singleElement().returns(3, AttributeDefinition::getVersion);
    }

    @Test
    void removesAConnector_whenAnOpenTransactionReplacesItsValueOfGlobalMetadataAnotherConnectorOwns()
            throws Exception {
        // given
        UUID removedConnector = createConnector();
        UUID owner = createConnector();
        UUID certificateUuid = createCertificate();
        overwriteGlobalMetadata(owner, createCertificate(), "owner's");
        overwriteGlobalMetadata(removedConnector, certificateUuid, "stored");
        writeOwnMetadata(removedConnector, certificateUuid, "stored");

        // when
        Future<Void> removal = lockContention
                .callBlockedBy(() -> overwriteGlobalMetadata(removedConnector, certificateUuid, "replaced"), () -> {
                    attributeEngine.deleteConnectorAttributeDefinitionsContent(removedConnector);
                    return null;
                }, () -> writeOwnMetadata(removedConnector, certificateUuid, "written"));
        removal.get(30, TimeUnit.SECONDS);

        // then
        assertThat(attributeDefinitionRepository.findAll())
                .extracting(AttributeDefinition::getConnectorUuid)
                .containsExactlyInAnyOrder(owner, null);
        assertThat(readStoredJson())
                .anyMatch(json -> json.contains("replaced"))
                .anyMatch(json -> json.contains("written"));
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static DataAttributeV3 buildDataAttribute(UUID uuid, String label) {
        return aDataAttribute().withUuid(uuid).withName("data-" + uuid).withLabel(label).build();
    }

    private static DataAttributeV2 buildOlderDataAttribute(UUID uuid, String label) {
        DataAttributeV2 attribute = new DataAttributeV2();
        attribute.setUuid(uuid.toString());
        attribute.setName("data-" + uuid);
        attribute.setContentType(AttributeContentType.STRING);
        DataAttributeProperties properties = new DataAttributeProperties();
        properties.setLabel(label);
        attribute.setProperties(properties);
        return attribute;
    }

    private void registerDataAttributes(UUID connectorUuid, DataAttribute... attributes) {
        try {
            attributeEngine.updateDataAttributeDefinitions(connectorUuid, null, List.of(attributes));
        } catch (AttributeException e) {
            throw new IllegalStateException(e);
        }
    }

    private void writeDataValue(ObjectAttributeContentInfo info, DataAttributeV3 definition, String value) {
        try {
            attributeEngine.updateObjectDataAttributesContent(info, List.of(buildDataValue(definition, value)));
        } catch (AttributeException e) {
            throw new IllegalStateException(e);
        }
    }

    private List<Object> readDataValues(ObjectAttributeContentInfo info) {
        return attributeEngine
                .getRequestObjectDataAttributesContent(info)
                .stream()
                .flatMap(attribute -> extractValues(attribute.getContent()).stream())
                .toList();
    }

    private void overwriteGlobalMetadata(UUID connectorUuid, UUID certificateUuid, String value) {
        MetadataAttributeV3 metadata = buildMetadata("00000000-0000-4000-8000-000000000003", "origin", value);
        metadata.getProperties().setGlobal(true);
        writeMetadata(connectorUuid, certificateUuid, metadata);
    }

    /** Writes metadata only this connector declares. Its definition is locked after the global one, by name. */
    private void writeOwnMetadata(UUID connectorUuid, UUID certificateUuid, String value) {
        writeMetadata(connectorUuid, certificateUuid, buildOwnMetadata("zone", value));
    }

    private static MetadataAttributeV3 buildOwnMetadata(String label, String value) {
        MetadataAttributeV3 metadata = buildMetadata("00000000-0000-4000-8000-000000000004", "zone", value);
        metadata.getProperties().setLabel(label);
        return metadata;
    }

    private void writeMetadata(UUID connectorUuid, UUID certificateUuid, MetadataAttributeV3 metadata) {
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

    private static MetadataAttributeV3 buildMetadata(String uuid, String name, String value) {
        MetadataAttributeV3 metadata = new MetadataAttributeV3();
        metadata.setUuid(uuid);
        metadata.setName(name);
        metadata.setType(AttributeType.META);
        metadata.setContentType(AttributeContentType.STRING);
        metadata.setContent(List.of(new StringAttributeContentV3(value)));
        MetadataAttributeProperties properties = new MetadataAttributeProperties();
        properties.setLabel(name);
        properties.setOverwrite(true);
        metadata.setProperties(properties);
        return metadata;
    }

    /** Builds global metadata named like the connector's own, so only their UUIDs order the two. */
    private static MetadataAttributeV3 buildGlobalZone(String uuid, String label, String value) {
        MetadataAttributeV3 metadata = buildMetadata(uuid, "zone", value);
        metadata.getProperties().setLabel(label);
        metadata.getProperties().setGlobal(true);
        return metadata;
    }

    private static MetadataAttributeV2 buildOlderOwnMetadata(String label) {
        MetadataAttributeV3 newer = buildOwnMetadata(label, "unused");
        MetadataAttributeV2 metadata = new MetadataAttributeV2();
        metadata.setUuid(newer.getUuid());
        metadata.setName(newer.getName());
        metadata.setType(newer.getType());
        metadata.setContentType(newer.getContentType());
        metadata.setProperties(newer.getProperties());
        return metadata;
    }

    private ObjectAttributeContentInfo targetNewCertificate(UUID connectorUuid) {
        return ObjectAttributeContentInfo
                .builder(Resource.CERTIFICATE, createCertificate())
                .connector(connectorUuid)
                .build();
    }

    private UUID createConnector() {
        String name = "connector-" + UUID.randomUUID();
        return connectorRepository
                .saveAndFlush(aConnector().withName(name).withUrl("http://" + name).build())
                .getUuid();
    }

    private static RequestAttribute buildDataValue(DataAttributeV3 definition, String value) {
        return aCustomAttribute()
                .withUuid(UUID.fromString(definition.getUuid()))
                .withName(definition.getName())
                .withStringContent(value)
                .build();
    }

    private static List<Object> extractValues(List<? extends AttributeContent> content) {
        return content.stream().<Object>map(AttributeContent::getData).toList();
    }

    private UUID createCertificate() {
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

    private List<Object> readMetadataValues(ObjectAttributeContentInfo info) {
        return attributeEngine
                .getMetadataAttributesDefinitionContent(info)
                .stream()
                .flatMap(attribute -> extractValues(attribute.getContent()).stream())
                .toList();
    }

    private List<Object> readCustomValues(UUID certificateUuid) {
        return attributeEngine
                .getObjectCustomAttributesContentForSystemContext(Resource.CERTIFICATE, certificateUuid)
                .stream()
                .flatMap(attribute -> extractValues(attribute.getContent()).stream())
                .toList();
    }

    private List<String> readStoredJson() {
        return new JdbcTemplate(dataSource)
                .queryForList("SELECT CAST(json AS text) FROM attribute_content_item", String.class);
    }

    private int countPlaintextRows(UUID definitionUuid) {
        return new JdbcTemplate(dataSource)
                .queryForObject(
                        "SELECT count(*) FROM attribute_content_item"
                                + " WHERE attribute_definition_uuid = ? AND encrypted_data IS NULL",
                        Integer.class, definitionUuid);
    }

    private boolean isAStatementOnDefinitionsWaitingForALock() {
        return new JdbcTemplate(dataSource)
                .queryForObject(
                        "SELECT count(*) FROM pg_stat_activity"
                                + " WHERE wait_event_type = 'Lock' AND query ILIKE '%attribute_definition%'",
                        Integer.class) > 0;
    }

    private void failWhenWaitingOnALock() {
        new JdbcTemplate(dataSource).execute("SET LOCAL lock_timeout = '3s'");
    }

    private void runInTransaction(Runnable work) {
        new TransactionTemplate(transactionManager).executeWithoutResult(status -> work.run());
    }

    private void runInOwnTransaction(Runnable work) {
        TransactionTemplate own = new TransactionTemplate(transactionManager);
        own.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
        own.executeWithoutResult(status -> work.run());
    }
}
