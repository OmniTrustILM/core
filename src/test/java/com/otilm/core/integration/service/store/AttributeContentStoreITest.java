package com.otilm.core.integration.service.store;

import com.otilm.api.exception.AttributeException;
import com.otilm.api.model.common.attribute.common.AttributeContent;
import com.otilm.api.model.common.attribute.common.AttributeType;
import com.otilm.api.model.common.attribute.common.content.AttributeContentType;
import com.otilm.api.model.common.attribute.common.content.data.ProtectionLevel;
import com.otilm.api.model.common.attribute.v3.DataAttributeV3;
import com.otilm.api.model.common.attribute.v3.content.StringAttributeContentV3;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.core.attribute.engine.AttributeEngine;
import com.otilm.core.attribute.engine.records.ObjectAttributeContentInfo;
import com.otilm.core.dao.entity.AttributeDefinition;
import com.otilm.core.dao.repository.AttributeContentItemRepository;
import com.otilm.core.dao.repository.AttributeDefinitionRepository;
import com.otilm.core.service.store.AttributeContentScope;
import com.otilm.core.service.store.AttributeContentStore;
import com.otilm.core.service.store.AttributeWriteSet;
import com.otilm.core.service.store.AttributeWriteSet.PreparedContent;
import com.otilm.core.service.store.AttributeWriteSet.PreparedValue;
import com.otilm.core.service.store.AttributeWriteSet.StorageFormat;
import com.otilm.core.util.BaseSpringBootTest;
import java.util.List;
import java.util.UUID;
import java.util.stream.Stream;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.OptimisticLockingFailureException;
import org.springframework.transaction.IllegalTransactionStateException;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import static com.otilm.core.util.builders.DataAttributeV3Builder.aDataAttribute;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class AttributeContentStoreITest extends BaseSpringBootTest {

    private static final StorageFormat STORED_FORMAT = new StorageFormat(3, AttributeContentType.STRING, false);
    private static final AttributeContentScope ALL_DATA = new AttributeContentScope.OfType(AttributeType.DATA);

    @Autowired
    private AttributeContentStore store;
    @Autowired
    private AttributeEngine attributeEngine;
    @Autowired
    private AttributeDefinitionRepository attributeDefinitionRepository;
    @Autowired
    private AttributeContentItemRepository attributeContentItemRepository;
    @Autowired
    private PlatformTransactionManager transactionManager;

    private final ObjectAttributeContentInfo target = ObjectAttributeContentInfo
            .builder(Resource.CERTIFICATE, UUID.randomUUID())
            .build();
    private UUID definitionUuid;

    @BeforeEach
    void registerDefinition() throws AttributeException {
        DataAttributeV3 attribute = aDataAttribute().withName("profile").build();
        attributeEngine.updateDataAttributeDefinitions(null, null, List.of(attribute));
        definitionUuid = attributeDefinitionRepository
                .findByTypeAndConnectorUuidAndAttributeUuidAndName(AttributeType.DATA, null,
                        UUID.fromString(attribute.getUuid()), attribute.getName())
                .map(AttributeDefinition::getUuid)
                .orElseThrow();
    }

    @ParameterizedTest
    @MethodSource("otherFormats")
    void refusesTheSetAndKeepsStoredContent_whenTheDefinitionHasAnotherFormat(StorageFormat expected) {
        // given
        persist(prepareContent(definitionUuid, STORED_FORMAT, "stored"));

        // when
        ThrowingCallable persist = () -> persist(prepareContent(definitionUuid, expected, "new"));

        // then
        assertThatThrownBy(persist).isInstanceOf(OptimisticLockingFailureException.class);
        assertThat(readStoredValues()).containsExactly("stored");
    }

    @Test
    void refusesTheWholeSet_whenOneDefinitionWasDeleted() {
        // given
        persist(prepareContent(definitionUuid, STORED_FORMAT, "stored"));
        UUID deletedDefinition = UUID.randomUUID();

        // when
        ThrowingCallable persist = () -> persist(prepareContent(definitionUuid, STORED_FORMAT, "new"),
                prepareContent(deletedDefinition, STORED_FORMAT, "new"));

        // then
        assertThatThrownBy(persist).isInstanceOf(OptimisticLockingFailureException.class);
        assertThat(readStoredValues()).containsExactly("stored");
    }

    @Test
    void replacesStoredContent_whenTheDefinitionHasTheExpectedFormat() {
        // given
        persist(prepareContent(definitionUuid, STORED_FORMAT, "stored"));

        // when
        persist(prepareContent(definitionUuid, STORED_FORMAT, "first", "second"));

        // then
        assertThat(readStoredValues()).containsExactly("first", "second");
    }

    @Test
    void storesNoValue_whenTheDefinitionHasAnotherFormat() {
        // given
        StorageFormat outdated = new StorageFormat(2, AttributeContentType.STRING, false);

        // when
        runInTransaction(
                () -> store.storePlaintextWithoutObject(prepareContent(definitionUuid, outdated, "discovered")));

        // then
        assertThat(attributeContentItemRepository.findByAttributeDefinitionUuid(definitionUuid)).isEmpty();
    }

    @Test
    void storesNoPlaintext_whenTheDefinitionIsEncrypted() {
        // given
        AttributeDefinition definition = attributeDefinitionRepository.findByUuid(definitionUuid).orElseThrow();
        definition.setProtectionLevel(ProtectionLevel.ENCRYPTED);
        attributeDefinitionRepository.saveAndFlush(definition);
        StorageFormat encrypted = new StorageFormat(3, AttributeContentType.STRING, true);

        // when
        runInTransaction(
                () -> store.storePlaintextWithoutObject(prepareContent(definitionUuid, encrypted, "discovered")));

        // then
        assertThat(attributeContentItemRepository.findByAttributeDefinitionUuid(definitionUuid)).isEmpty();
    }

    @Test
    void refusesToRun_whenNoTransactionIsActive() {
        // given
        AttributeWriteSet writeSet = new AttributeWriteSet(ALL_DATA, List.of());

        // when
        ThrowingCallable persist = () -> store.persist(target, writeSet);

        // then
        assertThatThrownBy(persist).isInstanceOf(IllegalTransactionStateException.class);
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static Stream<StorageFormat> otherFormats() {
        return Stream
                .of(new StorageFormat(2, AttributeContentType.STRING, false),
                        new StorageFormat(3, AttributeContentType.INTEGER, false),
                        new StorageFormat(3, AttributeContentType.STRING, true));
    }

    private static PreparedContent prepareContent(UUID definitionUuid, StorageFormat expected, String... values) {
        List<PreparedValue> prepared = Stream
                .of(values)
                .map(value -> new PreparedValue(new StringAttributeContentV3(value),
                        expected.encrypted() ? "ciphertext" : null))
                .toList();
        return new PreparedContent(definitionUuid, "profile", expected, prepared);
    }

    private void persist(PreparedContent... contents) {
        runInTransaction(() -> store.persist(target, new AttributeWriteSet(ALL_DATA, List.of(contents))));
    }

    private List<Object> readStoredValues() {
        return attributeEngine
                .getRequestObjectDataAttributesContent(target)
                .stream()
                .flatMap(attribute -> attribute.<List<AttributeContent>>getContent().stream())
                .<Object>map(AttributeContent::getData)
                .toList();
    }

    private void runInTransaction(Runnable work) {
        new TransactionTemplate(transactionManager).executeWithoutResult(status -> work.run());
    }
}
