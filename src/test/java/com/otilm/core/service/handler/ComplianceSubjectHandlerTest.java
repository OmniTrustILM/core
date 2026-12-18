package com.otilm.core.service.handler;

import com.otilm.api.model.client.attribute.RequestAttributeV2;
import com.otilm.api.model.common.attribute.common.content.AttributeContentType;
import com.otilm.api.model.common.attribute.v2.content.IntegerAttributeContentV2;
import com.otilm.api.model.common.attribute.v2.content.StringAttributeContentV2;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.compliance.ComplianceRuleStatus;
import com.otilm.core.dao.entity.ComplianceProfileRule;
import com.otilm.core.dao.entity.ComplianceSubject;
import com.otilm.core.dao.repository.ComplianceSubjectRepository;
import com.otilm.core.evaluator.TriggerEvaluator;
import com.otilm.core.model.compliance.ComplianceProfileFailures;
import com.otilm.core.model.compliance.ComplianceResultDto;
import com.otilm.core.model.compliance.ComplianceResultProviderRulesDto;
import com.otilm.core.model.compliance.ComplianceResultProviderRulesDto.ProfileRuleFailure;
import com.otilm.core.model.compliance.ProviderRuleKey;
import com.otilm.core.serialization.ObjectMapperFactory;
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
    void returnsEqualKeys_whenOnlyTheOrderOfNamedAttributesDiffers() {
        // given
        var connector = UUID.randomUUID();
        var rule = UUID.randomUUID();
        var length = UUID.randomUUID();
        var condition = UUID.randomUUID();
        var first = createProviderProfileRule(connector, rule);
        var second = createProviderProfileRule(connector, rule);
        first
                .setAttributes(List
                        .of(new RequestAttributeV2(condition, "condition", AttributeContentType.STRING,
                                List.of(new StringAttributeContentV2("Equals"))),
                                new RequestAttributeV2(length, "length", AttributeContentType.INTEGER,
                                        List.of(new IntegerAttributeContentV2(2048)))));
        second
                .setAttributes(List
                        .of(new RequestAttributeV2(length, "length", AttributeContentType.INTEGER,
                                List.of(new IntegerAttributeContentV2(2048))),
                                new RequestAttributeV2(condition, "condition", AttributeContentType.STRING,
                                        List.of(new StringAttributeContentV2("Equals")))));

        // when
        ProviderRuleKey reordered = ProviderRuleKey.of(second);

        // then
        assertThat(reordered).isEqualTo(ProviderRuleKey.of(first));
    }

    @Test
    void readsStoredProfileFailures_whenANewerWriterAddsFields() throws Exception {
        // given
        var connector = UUID.randomUUID();
        var rule = UUID.randomUUID();
        var profile = UUID.randomUUID();
        var association = UUID.randomUUID();
        var stored = """
                {"checkedAtMillis":1234,"futureCheckField":true,"providers":[
                  {"connectorUuid":"%s","kind":"kind","futureProviderField":1,"rules":{
                    "%s":[{"profileUuid":"%s","profileRuleUuid":"%s","status":"nok","futureRuleField":"extra"}]
                  }}
                ]}
                """.formatted(connector, rule, profile, association);

        // when
        ComplianceProfileFailures details = ObjectMapperFactory
                .jsonColumn()
                .readValue(stored, ComplianceProfileFailures.class);

        // then
        assertThat(details.providers()).singleElement().satisfies(provider -> {
            assertThat(provider.connectorUuid()).isEqualTo(connector);
            assertThat(provider.rules().get(rule))
                    .containsExactly(new ProfileRuleFailure(profile, association, ComplianceRuleStatus.NOK));
        });
    }

    @Test
    void replacesOnlyTheRecheckedRule_whenTheStoredResultPredatesProfileTracking() throws Exception {
        // given
        UUID connector = UUID.randomUUID();
        UUID rechecked = UUID.randomUUID();
        UUID untouched = UUID.randomUUID();
        var mapper = ObjectMapperFactory.jsonColumn();
        var legacy = mapper.readValue("""
                {"status":"nok","providerRules":[{"connectorUuid":"%s","kind":"kind",
                 "notCompliant":["%s","%s"],"notApplicable":[],"notAvailable":[]}]}
                """.formatted(connector, rechecked, untouched), ComplianceResultDto.class);
        var rule = createProviderProfileRule(connector, rechecked);
        UUID subjectUuid = UUID.randomUUID();
        when(subject.getUuid()).thenReturn(subjectUuid);
        when(subject.getComplianceResult()).thenReturn(legacy);
        var handler = createHandlerCheckingByProfiles();
        handler.initSubjectComplianceResult(subject);

        // when
        handler.recordProviderRule(subjectUuid, rule, rechecked, ComplianceRuleStatus.OK);

        // then
        ComplianceResultDto result = handler.getSubjectContexts().get(subjectUuid).getComplianceResult();
        assertThat(result.getProviderRules().getFirst().getNotCompliant()).containsExactly(untouched);
        assertThat(mapper.writeValueAsString(result)).doesNotContain("profileRuleFailures");
    }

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
                .recordProviderRule(subjectUuid, createProviderProfileRule(connectorUuid, sharedRuleUuid),
                        sharedRuleUuid, ComplianceRuleStatus.NOK);
        ComplianceProfileRule ruleOfAnotherType = createProviderProfileRule(connectorUuid, sharedRuleUuid);

        // when
        handler.removeStoredOutcome(subjectUuid, ruleOfAnotherType);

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
        handler.removeStoredOutcome(subjectUuid, ruleOfAnotherType);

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
                .recordProviderRule(subjectUuid, createProviderProfileRule(checkedConnectorUuid, sharedRuleUuid),
                        sharedRuleUuid, ComplianceRuleStatus.NOK);
        ComplianceProfileRule ruleOfAnotherType = createProviderProfileRule(storedConnectorUuid, sharedRuleUuid);

        // when
        handler.removeStoredOutcome(subjectUuid, ruleOfAnotherType);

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
        profileRule.setUuid(UUID.randomUUID());
        profileRule.setComplianceProfileUuid(UUID.randomUUID());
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
