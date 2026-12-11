package com.otilm.core.integration.evaluator;

import com.otilm.api.exception.RuleException;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.search.FilterConditionOperator;
import com.otilm.api.model.core.search.FilterFieldSource;
import com.otilm.core.certificate.type.Validity;
import com.otilm.core.certificate.type.ValidityPrecision;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.entity.CertificateRequestEntity;
import com.otilm.core.dao.entity.CvcCertificateEntity;
import com.otilm.core.dao.entity.X509CertificateRequestEntity;
import com.otilm.core.dao.entity.workflows.ConditionItem;
import com.otilm.core.dao.repository.CertificateRepository;
import com.otilm.core.enums.FilterField;
import com.otilm.core.evaluator.CertificateTriggerEvaluator;
import com.otilm.core.evaluator.TriggerEvaluator;
import com.otilm.core.util.BaseSpringBootTest;
import jakarta.persistence.EntityManager;
import java.time.Instant;
import java.util.List;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.transaction.annotation.Transactional;

import static com.otilm.core.util.builders.CertificateBuilder.aCertificate;
import static com.otilm.core.util.builders.CertificateRequestEntityBuilder.aCertificateRequest;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** Conditions on the fields of a CVC, evaluated on the certificate in memory. */
class CvcConditionEvaluationITest extends BaseSpringBootTest {

    @Autowired
    private CertificateTriggerEvaluator certificateTriggerEvaluator;

    @Autowired
    private TriggerEvaluator<CertificateRequestEntity> certificateRequestTriggerEvaluator;

    @Autowired
    private CertificateRepository certificateRepository;

    @Autowired
    private EntityManager entityManager;

    @Test
    void satisfiesTheCondition_whenTheTerminalTypeIsTheStoredIdentifier() throws Exception {
        // given
        var authenticationTerminal = "0.4.0.127.0.7.3.1.2.2";
        CvcCertificateEntity cvc = new CvcCertificateEntity();
        cvc.setTerminalType(authenticationTerminal);

        // when
        boolean satisfied = evaluate(cvc, FilterField.CVC_TERMINAL_TYPE, FilterConditionOperator.EQUALS,
                authenticationTerminal);

        // then
        assertThat(satisfied).isTrue();
    }

    @Test
    void findsTheHolderReferenceAbsent_whenTheCertificateIsX509() throws Exception {
        // given
        Certificate x509 = aCertificate().withCommonName("x509").build();

        // when
        boolean satisfied = evaluate(x509, FilterField.HOLDER_REFERENCE, FilterConditionOperator.EMPTY, null);

        // then
        assertThat(satisfied).isTrue();
    }

    @Test
    @Transactional
    void findsTheHolderReferencePresent_whenTheCvcIsOnlyALazyProxyOfTheBaseEntity() throws Exception {
        // given
        var holderReference = "SEILMTERM00001";
        CvcCertificateEntity stored = new CvcCertificateEntity();
        stored.setFingerprint("fp-proxy");
        stored.setHolderReference(holderReference);
        stored
                .applyValidity(new Validity(Instant.parse("2026-01-15T00:00:00Z"),
                        Instant.parse("2026-04-14T00:00:00Z"), ValidityPrecision.DATE));
        certificateRepository.save(stored);
        entityManager.flush();
        entityManager.clear();
        Certificate proxy = certificateRepository.getReferenceById(stored.getUuid());

        // when
        boolean satisfied = evaluate(proxy, FilterField.HOLDER_REFERENCE, FilterConditionOperator.EMPTY, null);

        // then
        assertThat(satisfied).isFalse();
    }

    @Test
    void failsTheCondition_whenAnEnumFieldHoldsANumberInsteadOfAnIdentifier() {
        // given — the key usage of a request is stored as a bit mask, not as the code of a usage
        var keyUsageBitMask = 128;
        X509CertificateRequestEntity request = aCertificateRequest().build();
        request.setKeyUsage(keyUsageBitMask);

        // when
        ThrowingCallable evaluating = () -> certificateRequestTriggerEvaluator
                .evaluateConditionItem(createCondition(FilterField.CERT_REQUEST_KEY_USAGE,
                        FilterConditionOperator.EQUALS, List.of("digitalSignature")), request,
                        Resource.CERTIFICATE_REQUEST);

        // then
        assertThatThrownBy(evaluating)
                .isInstanceOf(RuleException.class)
                .hasMessageContaining("cannot be evaluated")
                .hasMessageNotContaining("cannot be used with operator");
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private boolean evaluate(Certificate certificate, FilterField field, FilterConditionOperator operator, Object value)
            throws RuleException {
        return certificateTriggerEvaluator
                .evaluateConditionItem(createCondition(field, operator, value), certificate, Resource.CERTIFICATE);
    }

    private static ConditionItem createCondition(FilterField field, FilterConditionOperator operator, Object value) {
        ConditionItem condition = new ConditionItem();
        condition.setFieldSource(FilterFieldSource.PROPERTY);
        condition.setFieldIdentifier(field.name());
        condition.setOperator(operator);
        condition.setValue(value);
        return condition;
    }
}
