package com.otilm.core.service.handler;

import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.compliance.ComplianceRuleStatus;
import com.otilm.core.dao.entity.ComplianceProfileRule;
import com.otilm.core.dao.entity.ComplianceSubject;
import com.otilm.core.dao.repository.ComplianceSubjectRepository;
import com.otilm.core.evaluator.TriggerEvaluator;
import com.otilm.core.model.compliance.ComplianceResultDto;
import com.otilm.core.model.compliance.ComplianceResultProviderRulesDto;
import com.otilm.core.service.writer.ComplianceSubjectWriter;
import jakarta.persistence.EntityManager;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class ComplianceSubjectHandlerTest {

    private static final String PROVIDER_KEY = "provider";
    private static final String KIND = "kind";

    @Mock
    private TriggerEvaluator<ComplianceSubject> triggerEvaluator;

    @Mock
    private ComplianceSubjectRepository<ComplianceSubject> repository;

    @Mock
    private ComplianceSubjectWriter complianceSubjectWriter;

    @Mock
    private EntityManager entityManager;

    @Mock
    private ComplianceSubject subject;

    @Test
    void keepsAFailureRecordedInThisCheck_whenARuleOfAnotherTypeNamesTheSameProviderRule() {
        // given
        UUID subjectUuid = UUID.randomUUID();
        UUID connectorUuid = UUID.randomUUID();
        UUID sharedRuleUuid = UUID.randomUUID();
        when(subject.getUuid()).thenReturn(subjectUuid);
        ComplianceSubjectHandler<ComplianceSubject> handler = createHandlerCheckingByProfiles();
        handler.initSubjectComplianceResult(subject);
        handler
                .addProviderRuleResult(subjectUuid, PROVIDER_KEY, connectorUuid, KIND, sharedRuleUuid, null,
                        ComplianceRuleStatus.NOK);
        ComplianceProfileRule ruleOfAnotherType = createProviderProfileRule(connectorUuid, sharedRuleUuid);

        // when
        handler.removeStoredOutcome(subjectUuid, PROVIDER_KEY, ruleOfAnotherType);

        // then
        ComplianceResultDto result = handler.getSubjectContexts().get(subjectUuid).getComplianceResult();
        assertThat(result.getProviderRules().getFirst().getNotCompliant()).containsExactly(sharedRuleUuid);
    }

    @Test
    void dropsAFailureStoredEarlier_whenARuleOfAnotherTypeWasNotCheckedInThisCheck() {
        // given
        UUID subjectUuid = UUID.randomUUID();
        UUID connectorUuid = UUID.randomUUID();
        UUID ruleUuid = UUID.randomUUID();
        when(subject.getUuid()).thenReturn(subjectUuid);
        when(subject.getComplianceResult()).thenReturn(createResultWithStoredFailure(connectorUuid, ruleUuid));
        ComplianceSubjectHandler<ComplianceSubject> handler = createHandlerCheckingByProfiles();
        handler.initSubjectComplianceResult(subject);
        ComplianceProfileRule ruleOfAnotherType = createProviderProfileRule(connectorUuid, ruleUuid);

        // when
        handler.removeStoredOutcome(subjectUuid, PROVIDER_KEY, ruleOfAnotherType);

        // then
        ComplianceResultDto result = handler.getSubjectContexts().get(subjectUuid).getComplianceResult();
        assertThat(result.getProviderRules().getFirst().getNotCompliant()).isEmpty();
    }

    @Test
    void dropsTheStoredFailureOfAnotherConnector_whenThisCheckRecordedTheSameRuleUuidForAConnector() {
        // given
        UUID subjectUuid = UUID.randomUUID();
        UUID checkedConnectorUuid = UUID.randomUUID();
        UUID storedConnectorUuid = UUID.randomUUID();
        UUID sharedRuleUuid = UUID.randomUUID();
        when(subject.getUuid()).thenReturn(subjectUuid);
        when(subject.getComplianceResult())
                .thenReturn(createResultWithStoredFailure(storedConnectorUuid, sharedRuleUuid));
        ComplianceSubjectHandler<ComplianceSubject> handler = createHandlerCheckingByProfiles();
        handler.initSubjectComplianceResult(subject);
        handler
                .addProviderRuleResult(subjectUuid, "checked-provider", checkedConnectorUuid, KIND, sharedRuleUuid,
                        null, ComplianceRuleStatus.NOK);
        ComplianceProfileRule ruleOfAnotherType = createProviderProfileRule(storedConnectorUuid, sharedRuleUuid);

        // when
        handler.removeStoredOutcome(subjectUuid, "stored-provider", ruleOfAnotherType);

        // then
        ComplianceResultDto result = handler.getSubjectContexts().get(subjectUuid).getComplianceResult();
        assertThat(result.getProviderRules())
                .filteredOn(provider -> provider.getConnectorUuid().equals(storedConnectorUuid))
                .singleElement()
                .satisfies(provider -> assertThat(provider.getNotCompliant()).isEmpty());
        assertThat(result.getProviderRules())
                .filteredOn(provider -> provider.getConnectorUuid().equals(checkedConnectorUuid))
                .singleElement()
                .satisfies(provider -> assertThat(provider.getNotCompliant()).containsExactly(sharedRuleUuid));
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private ComplianceSubjectHandler<ComplianceSubject> createHandlerCheckingByProfiles() {
        return new ComplianceSubjectHandler<>(true, Resource.CERTIFICATE, triggerEvaluator, repository,
                complianceSubjectWriter, entityManager);
    }

    private static ComplianceProfileRule createProviderProfileRule(UUID connectorUuid, UUID ruleUuid) {
        ComplianceProfileRule profileRule = new ComplianceProfileRule();
        profileRule.setConnectorUuid(connectorUuid);
        profileRule.setKind(KIND);
        profileRule.setComplianceRuleUuid(ruleUuid);
        return profileRule;
    }

    private static ComplianceResultDto createResultWithStoredFailure(UUID connectorUuid, UUID ruleUuid) {
        ComplianceResultProviderRulesDto provider = new ComplianceResultProviderRulesDto();
        provider.setConnectorUuid(connectorUuid);
        provider.setKind(KIND);
        provider.setNotCompliant(new HashSet<>(List.of(ruleUuid)));
        provider.setNotApplicable(new HashSet<>());
        provider.setNotAvailable(new HashSet<>());
        ComplianceResultDto result = new ComplianceResultDto();
        result.setProviderRules(new ArrayList<>(List.of(provider)));
        return result;
    }
}
