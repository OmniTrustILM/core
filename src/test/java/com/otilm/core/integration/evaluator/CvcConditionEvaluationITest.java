package com.otilm.core.integration.evaluator;

import com.otilm.api.exception.RuleException;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.search.FilterConditionOperator;
import com.otilm.api.model.core.search.FilterFieldSource;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.entity.CvcCertificateEntity;
import com.otilm.core.dao.entity.workflows.ConditionItem;
import com.otilm.core.enums.FilterField;
import com.otilm.core.evaluator.CertificateTriggerEvaluator;
import com.otilm.core.util.BaseSpringBootTest;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

import static com.otilm.core.util.builders.CertificateBuilder.aCertificate;
import static org.assertj.core.api.Assertions.assertThat;

/** Conditions on the fields of a CVC, evaluated on the certificate in memory. */
class CvcConditionEvaluationITest extends BaseSpringBootTest {

    @Autowired
    private CertificateTriggerEvaluator certificateTriggerEvaluator;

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

    // ── Helpers ───────────────────────────────────────────────────────────────

    private boolean evaluate(Certificate certificate, FilterField field, FilterConditionOperator operator, Object value)
            throws RuleException {
        ConditionItem condition = new ConditionItem();
        condition.setFieldSource(FilterFieldSource.PROPERTY);
        condition.setFieldIdentifier(field.name());
        condition.setOperator(operator);
        condition.setValue(value);
        return certificateTriggerEvaluator.evaluateConditionItem(condition, certificate, Resource.CERTIFICATE);
    }
}
