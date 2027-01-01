package com.otilm.core.integration.evaluator;

import com.otilm.api.exception.RuleException;
import com.otilm.api.model.common.enums.cryptography.KeyAlgorithm;
import com.otilm.api.model.common.enums.cryptography.KeyType;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.cryptography.key.KeyState;
import com.otilm.api.model.core.search.FilterConditionOperator;
import com.otilm.api.model.core.search.FilterFieldSource;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.entity.CryptographicKey;
import com.otilm.core.dao.entity.CryptographicKeyItem;
import com.otilm.core.dao.entity.workflows.ConditionItem;
import com.otilm.core.dao.repository.CertificateRepository;
import com.otilm.core.dao.repository.CryptographicKeyItemRepository;
import com.otilm.core.enums.FilterField;
import com.otilm.core.evaluator.CertificateTriggerEvaluator;
import com.otilm.core.util.BaseSpringBootTest;
import com.otilm.core.util.seeders.CryptographicKeySeeder;
import com.otilm.core.util.seeders.CryptographicKeySeeder.KeyItemSpec;
import jakarta.persistence.EntityManager;
import java.util.Arrays;
import java.util.List;
import java.util.stream.Stream;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.transaction.annotation.Transactional;

import static com.otilm.core.util.builders.CertificateBuilder.aCertificate;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Named.named;
import static org.junit.jupiter.params.provider.Arguments.arguments;

/** The Has private key condition, evaluated on a certificate as triggers and compliance internal rules evaluate it. */
@Transactional
class HasPrivateKeyConditionITest extends BaseSpringBootTest {

    @Autowired
    private CertificateTriggerEvaluator certificateTriggerEvaluator;

    @Autowired
    private CertificateRepository certificateRepository;

    @Autowired
    private CryptographicKeyItemRepository cryptographicKeyItemRepository;

    @Autowired
    private CryptographicKeySeeder cryptographicKeySeeder;

    @Autowired
    private EntityManager entityManager;

    @ParameterizedTest(name = "{0}: {1} {2}")
    @MethodSource("conditionsOnEachKeyShape")
    void answersTheCondition_whenTheKeyHasEachShape(KeyShape keyShape, FilterConditionOperator operator, boolean value,
            boolean expectedSatisfied) throws Exception {
        // given
        Certificate certificate = storeCertificateWith(keyShape);

        // when
        boolean satisfied = evaluate(certificate, operator, value);

        // then
        assertThat(satisfied).isEqualTo(expectedSatisfied);
    }

    @Test
    void findsThePrivateKey_whenTheCertificateHoldsOnlyTheUuidOfItsKey() throws Exception {
        // given — the upload path sets only the key UUID, so the read-only key association stays unset on the instance
        CryptographicKey key = seedKey(KeyType.PRIVATE_KEY, KeyType.PUBLIC_KEY);
        Certificate certificate = certificateRepository.save(aCertificate().withKeyUuid(key.getUuid()).build());

        // when
        boolean satisfied = evaluate(certificate, FilterConditionOperator.EQUALS, true);

        // then
        assertThat(satisfied).isTrue();
    }

    @Test
    void findsNoPrivateKey_whenTheCandidateIsNotStoredAndHasNoKey() throws Exception {
        // given — an ignore trigger evaluates the uploaded certificate before it is stored or linked to a key
        Certificate candidate = aCertificate().build();

        // when
        boolean satisfied = evaluate(candidate, FilterConditionOperator.EQUALS, false);

        // then
        assertThat(satisfied).isTrue();
    }

    @Test
    void findsThePrivateKey_whenItIsDestroyed() throws Exception {
        // given — the field asks whether the key has a private part, not whether the part can still be used
        CryptographicKey key = seedKey(KeyType.PRIVATE_KEY, KeyType.PUBLIC_KEY);
        CryptographicKeyItem privateKey = key
                .getItems()
                .stream()
                .filter(item -> item.getType() == KeyType.PRIVATE_KEY)
                .findFirst()
                .orElseThrow();
        privateKey.setState(KeyState.DESTROYED);
        cryptographicKeyItemRepository.save(privateKey);
        Certificate certificate = storeCertificateOf(key);

        // when
        boolean satisfied = evaluate(certificate, FilterConditionOperator.EQUALS, true);

        // then
        assertThat(satisfied).isTrue();
    }

    @Test
    void findsThePrivateKey_whenTheConditionHoldsTheValueAsText() throws Exception {
        // given
        var trueAsText = "true";
        Certificate certificate = storeCertificateWith(KeyShape.PRIVATE_AND_PUBLIC_KEY);

        // when
        boolean satisfied = evaluate(certificate, FilterConditionOperator.EQUALS, trueAsText);

        // then
        assertThat(satisfied).isTrue();
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("valuesThatAreNotOneBoolean")
    void refusesTheCondition_whenTheValueIsNotASingleBoolean(Object value) {
        // given
        Certificate certificate = aCertificate().build();

        // when
        ThrowingCallable evaluating = () -> evaluate(certificate, FilterConditionOperator.EQUALS, value);

        // then
        assertThatThrownBy(evaluating).isInstanceOf(RuleException.class).hasMessageContaining("single boolean value");
    }

    @Test
    void refusesTheCondition_whenTheOperatorIsNotAnEquality() {
        // given
        Certificate certificate = aCertificate().build();

        // when
        ThrowingCallable evaluating = () -> evaluate(certificate, FilterConditionOperator.EMPTY, null);

        // then
        assertThatThrownBy(evaluating)
                .isInstanceOf(RuleException.class)
                .hasMessageContaining("supports only the EQUALS and NOT_EQUALS operators");
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static Stream<Arguments> conditionsOnEachKeyShape() {
        return Stream
                .of(arguments(KeyShape.PRIVATE_AND_PUBLIC_KEY, FilterConditionOperator.EQUALS, true, true),
                        arguments(KeyShape.PRIVATE_AND_PUBLIC_KEY, FilterConditionOperator.NOT_EQUALS, true, false),
                        arguments(KeyShape.PRIVATE_AND_PUBLIC_KEY, FilterConditionOperator.EQUALS, false, false),
                        arguments(KeyShape.PRIVATE_AND_PUBLIC_KEY, FilterConditionOperator.NOT_EQUALS, false, true),
                        arguments(KeyShape.PRIVATE_KEY_ONLY, FilterConditionOperator.EQUALS, true, true),
                        arguments(KeyShape.PUBLIC_KEY_ONLY, FilterConditionOperator.EQUALS, true, false),
                        arguments(KeyShape.PUBLIC_KEY_ONLY, FilterConditionOperator.NOT_EQUALS, true, true),
                        arguments(KeyShape.PUBLIC_KEY_ONLY, FilterConditionOperator.EQUALS, false, true),
                        arguments(KeyShape.PUBLIC_KEY_ONLY, FilterConditionOperator.NOT_EQUALS, false, false),
                        arguments(KeyShape.KEY_WITHOUT_ITEMS, FilterConditionOperator.EQUALS, true, false),
                        arguments(KeyShape.KEY_WITHOUT_ITEMS, FilterConditionOperator.EQUALS, false, true),
                        arguments(KeyShape.NO_KEY, FilterConditionOperator.EQUALS, true, false),
                        arguments(KeyShape.NO_KEY, FilterConditionOperator.NOT_EQUALS, true, true),
                        arguments(KeyShape.NO_KEY, FilterConditionOperator.EQUALS, false, true),
                        arguments(KeyShape.NO_KEY, FilterConditionOperator.NOT_EQUALS, false, false));
    }

    private static Stream<Arguments> valuesThatAreNotOneBoolean() {
        return Stream
                .of(arguments(named("a list holding true", List.of("true"))), arguments(named("no value", null)),
                        arguments(named("text that is not a boolean", "yes")), arguments(named("a number", 1)));
    }

    private Certificate storeCertificateWith(KeyShape keyShape) {
        return storeCertificateOf(keyShape == KeyShape.NO_KEY ? null : seedKey(keyShape.itemTypes));
    }

    private Certificate storeCertificateOf(CryptographicKey key) {
        Certificate stored = certificateRepository
                .save(aCertificate().withKeyUuid(key == null ? null : key.getUuid()).build());
        entityManager.flush();
        entityManager.clear();
        return certificateRepository.findById(stored.getUuid()).orElseThrow();
    }

    private CryptographicKey seedKey(KeyType... itemTypes) {
        KeyItemSpec[] items = Arrays
                .stream(itemTypes)
                .map(type -> type == KeyType.PRIVATE_KEY
                        ? KeyItemSpec.signingPrivateKey(KeyAlgorithm.RSA)
                        : KeyItemSpec.verifyingPublicKey(KeyAlgorithm.RSA))
                .toArray(KeyItemSpec[]::new);
        return cryptographicKeySeeder.seedKey("certificate-key", null, null, items);
    }

    private boolean evaluate(Certificate certificate, FilterConditionOperator operator, Object value)
            throws RuleException {
        return certificateTriggerEvaluator
                .evaluateConditionItem(buildHasPrivateKeyCondition(operator, value), certificate, Resource.CERTIFICATE);
    }

    private static ConditionItem buildHasPrivateKeyCondition(FilterConditionOperator operator, Object value) {
        ConditionItem condition = new ConditionItem();
        condition.setFieldSource(FilterFieldSource.PROPERTY);
        condition.setFieldIdentifier(FilterField.PRIVATE_KEY.name());
        condition.setOperator(operator);
        condition.setValue(value);
        return condition;
    }

    private enum KeyShape {
        PRIVATE_AND_PUBLIC_KEY(KeyType.PRIVATE_KEY, KeyType.PUBLIC_KEY),
        PRIVATE_KEY_ONLY(KeyType.PRIVATE_KEY),
        PUBLIC_KEY_ONLY(KeyType.PUBLIC_KEY),
        KEY_WITHOUT_ITEMS,
        NO_KEY;

        private final KeyType[] itemTypes;

        KeyShape(KeyType... itemTypes) {
            this.itemTypes = itemTypes;
        }
    }
}
