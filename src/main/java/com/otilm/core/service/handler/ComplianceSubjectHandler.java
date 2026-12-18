package com.otilm.core.service.handler;

import com.otilm.api.exception.RuleException;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.compliance.ComplianceRuleStatus;
import com.otilm.api.model.core.compliance.ComplianceStatus;
import com.otilm.core.dao.entity.ComplianceProfileRule;
import com.otilm.core.dao.entity.ComplianceSubject;
import com.otilm.core.dao.repository.ComplianceSubjectRepository;
import com.otilm.core.evaluator.TriggerEvaluator;
import com.otilm.core.model.compliance.ComplianceCheckSubjectContext;
import com.otilm.core.model.compliance.ComplianceProfileFailures;
import com.otilm.core.model.compliance.ComplianceResultDto;
import com.otilm.core.model.compliance.ComplianceResultProviderRulesDto;
import com.otilm.core.model.compliance.ComplianceResultProviderRulesDto.ProfileRuleFailure;
import com.otilm.core.model.compliance.ComplianceResultRulesDto;
import com.otilm.core.service.writer.ComplianceSubjectWriter;
import jakarta.persistence.EntityManager;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;
import lombok.Getter;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

@Getter
public class ComplianceSubjectHandler<T extends ComplianceSubject> {

    private static final Logger logger = LoggerFactory.getLogger(ComplianceSubjectHandler.class);

    // Tracked failures are replaced by profile. Legacy results identify only the rule UUID.
    private final boolean checkByProfiles;
    private final Resource resource;
    private final TriggerEvaluator<T> triggerEvaluator;
    private final ComplianceSubjectRepository<T> repository;
    private final ComplianceSubjectWriter complianceSubjectWriter;
    private final EntityManager entityManager;

    private final Map<UUID, ComplianceCheckSubjectContext<T>> subjectContexts = new HashMap<>();

    public ComplianceSubjectHandler(boolean checkByProfiles, Resource resource, TriggerEvaluator<T> triggerEvaluator,
            ComplianceSubjectRepository<T> repository, ComplianceSubjectWriter complianceSubjectWriter,
            EntityManager entityManager) {
        this.checkByProfiles = checkByProfiles;
        this.resource = resource;
        this.triggerEvaluator = triggerEvaluator;
        this.repository = repository;
        this.complianceSubjectWriter = complianceSubjectWriter;
        this.entityManager = entityManager;
    }

    public void clearProfileFailures(UUID subjectUuid, UUID profileUuid) {
        ComplianceResultDto result = subjectContexts.get(subjectUuid).getComplianceResult();
        if (checkByProfiles && result.getProviderRules() != null) {
            result.getProviderRules().forEach(provider -> provider.clearProfile(profileUuid));
        }
    }

    public void initSubjectComplianceResult(ComplianceSubject subject) {
        subjectContexts.computeIfAbsent(subject.getUuid(), uuid -> {
            T typedSubject = (T) subject;
            ComplianceResultDto initialComplianceResult = checkByProfiles && subject.getComplianceResult() != null
                    ? ComplianceProfileFailures.readResult(subject)
                    : new ComplianceResultDto();
            return new ComplianceCheckSubjectContext<>(typedSubject, initialComplianceResult);
        });
    }

    /**
     * Evaluate internal rule for the given subject. If the rule was already checked for the subject, it will be
     * skipped.
     *
     * @param subjectUuid UUID of the subject being evaluated
     * @param profileRule the profile rule containing the internal rule to be evaluated
     */
    public void evaluateInternalRule(UUID subjectUuid, ComplianceProfileRule profileRule) throws RuleException {
        if (subjectContexts.get(subjectUuid).getCheckedInternalRules().contains(profileRule.getInternalRuleUuid())) {
            return;
        }

        UUID internalRuleUuid = profileRule.getInternalRuleUuid();
        ComplianceCheckSubjectContext<T> subjectContext = subjectContexts.get(subjectUuid);
        ComplianceResultDto complianceResultDto = subjectContext.getComplianceResult();
        if (checkByProfiles && complianceResultDto.getInternalRules() != null) {
            // remove if compliance rule result exists to avoid duplicates and be rewritten by current result
            complianceResultDto.getInternalRules().getNotCompliant().remove(internalRuleUuid);
            complianceResultDto.getInternalRules().getNotApplicable().remove(internalRuleUuid);
            complianceResultDto.getInternalRules().getNotAvailable().remove(internalRuleUuid);
        }

        if (profileRule.getResource() != profileRule.getInternalRule().getResource()) {
            if (complianceResultDto.getInternalRules() == null) {
                complianceResultDto.setInternalRules(new ComplianceResultRulesDto());
            }
            complianceResultDto.getInternalRules().getNotApplicable().add(internalRuleUuid);
        }

        boolean valid;
        try {
            valid = triggerEvaluator
                    .evaluateInternalRule(profileRule.getInternalRule(), subjectContext.getComplianceSubject());
        } catch (RuleException e) {
            String message = "Failed evaluating internal rule %s: %s"
                    .formatted(profileRule.getInternalRule().getName(), e.getMessage());
            logger.warn(message);
            throw new RuleException(message);
        }
        if (!valid) {
            if (complianceResultDto.getInternalRules() == null) {
                complianceResultDto.setInternalRules(new ComplianceResultRulesDto());
            }
            complianceResultDto.getInternalRules().getNotCompliant().add(internalRuleUuid);
        }
        subjectContext.getCheckedInternalRules().add(internalRuleUuid);
    }

    /** A group member has no direct configuration, but its failure still belongs to the checked profile. */
    public void recordProviderRule(UUID subjectUuid, ComplianceProfileRule rule, UUID resultUuid,
            ComplianceRuleStatus status) {
        var result = subjectContexts.get(subjectUuid).getComplianceResult();
        if (checkByProfiles) {
            removeProviderOutcome(result, rule.getConnectorUuid(), rule.getKind(), resultUuid);
        }
        if (status != ComplianceRuleStatus.OK) {
            UUID association = rule.getComplianceGroupUuid() == null ? rule.getUuid() : null;
            providerResult(result, rule.getConnectorUuid(), rule.getKind())
                    .addFailure(resultUuid,
                            new ProfileRuleFailure(rule.getComplianceProfileUuid(), association, status));
        }
    }

    private static ComplianceResultProviderRulesDto providerResult(ComplianceResultDto result, UUID connectorUuid,
            String kind) {
        if (result.getProviderRules() == null) {
            result.setProviderRules(new ArrayList<>());
        }
        for (var provider : result.getProviderRules()) {
            if (provider.getConnectorUuid().equals(connectorUuid) && provider.getKind().equals(kind)) {
                return provider;
            }
        }
        var provider = new ComplianceResultProviderRulesDto();
        provider.setConnectorUuid(connectorUuid);
        provider.setKind(kind);
        result.getProviderRules().add(provider);
        return provider;
    }

    /**
     * Drops the outcome an earlier check stored for a rule that does not apply to the subject, so a check by profile
     * does not keep it. An outcome recorded in this check, and the outcomes other checks stored, stay.
     */
    public void removeStoredOutcome(UUID subjectUuid, ComplianceProfileRule profileRule) {
        if (!checkByProfiles) {
            return;
        }
        ComplianceCheckSubjectContext<T> subjectContext = subjectContexts.get(subjectUuid);
        ComplianceResultDto complianceResultDto = subjectContext.getComplianceResult();
        UUID internalRuleUuid = profileRule.getInternalRuleUuid();
        if (internalRuleUuid != null && complianceResultDto.getInternalRules() != null
                && !subjectContext.getCheckedInternalRules().contains(internalRuleUuid)) {
            removeOutcome(complianceResultDto.getInternalRules(), internalRuleUuid);
        }
        UUID providerRuleUuid = profileRule.getComplianceRuleUuid();
        if (providerRuleUuid != null) {
            removeProviderOutcome(complianceResultDto, profileRule.getConnectorUuid(), profileRule.getKind(),
                    providerRuleUuid);
        }
    }

    private static void removeProviderOutcome(ComplianceResultDto complianceResultDto, UUID connectorUuid, String kind,
            UUID ruleUuid) {
        if (complianceResultDto.getProviderRules() == null) {
            return;
        }
        complianceResultDto
                .getProviderRules()
                .stream()
                .filter(provider -> provider.getConnectorUuid().equals(connectorUuid)
                        && provider.getKind().equals(kind))
                .filter(provider -> !provider.getProfileRuleFailures().containsKey(ruleUuid))
                .forEach(provider -> removeOutcome(provider, ruleUuid));
    }

    private static void removeOutcome(ComplianceResultRulesDto rules, UUID ruleUuid) {
        rules.getNotCompliant().remove(ruleUuid);
        rules.getNotApplicable().remove(ruleUuid);
        rules.getNotAvailable().remove(ruleUuid);
    }

    /**
     * Persists the calculated compliance result for the provided subject. The method sets the result timestamp,
     * computes the overall compliance status, and stores the result on the subject and in the repository.
     * <p>
     * A check run in a request may hold the subject in the request's persistence context, as the copy read before the
     * connector calls, which the request's next transaction would write back whole over changes made to the row since.
     * The subject is detached first, so that only the writer stores the result and the request reads the row afresh.
     *
     * @param subjectUuid the subject UUID whose compliance result should be saved
     * @param errorMessage optional error message, if provided the compliance status will be set to FAILED
     * @return the overall compliance status after saving the result
     */
    public ComplianceStatus finalizeComplianceCheck(UUID subjectUuid, String errorMessage) {
        ComplianceCheckSubjectContext<T> subjectContext = subjectContexts.get(subjectUuid);
        T complianceSubject = subjectContext.getComplianceSubject();

        if (subjectContext.isFinalized()) {
            return complianceSubject.getComplianceStatus();
        }

        ComplianceResultDto complianceResultDto = subjectContext.getComplianceResult();
        complianceResultDto.setTimestamp(OffsetDateTime.now());
        complianceResultDto.setMessage(errorMessage);
        if (errorMessage != null) {
            complianceResultDto.setStatus(ComplianceStatus.FAILED);
        } else {
            complianceResultDto.setStatus(calculateComplianceStatus(complianceResultDto));
        }

        if (entityManager.contains(complianceSubject)) {
            entityManager.detach(complianceSubject);
        }
        complianceSubject.setComplianceResult(complianceResultDto);
        complianceSubject.setComplianceStatus(complianceResultDto.getStatus());

        complianceSubjectWriter
                .storeComplianceResult(repository, complianceSubject.getUuid(), complianceResultDto.getStatus(),
                        complianceResultDto);
        subjectContext.setFinalized(true);

        return complianceResultDto.getStatus();
    }

    /**
     * A subject no compliance profile applies to is not checked, so the result an earlier check stored no longer
     * describes it. The subject is detached first, as {@link #finalizeComplianceCheck} detaches it.
     */
    public void clearComplianceResult(ComplianceSubject subject) {
        if (subject.getComplianceStatus() == ComplianceStatus.NOT_CHECKED && subject.getComplianceResult() == null) {
            return;
        }
        if (entityManager.contains(subject)) {
            entityManager.detach(subject);
        }
        subject.setComplianceResult(null);
        subject.setComplianceStatus(ComplianceStatus.NOT_CHECKED);
        complianceSubjectWriter
                .storeComplianceResult(repository, subject.getUuid(), ComplianceStatus.NOT_CHECKED, null);
    }

    private ComplianceStatus calculateComplianceStatus(ComplianceResultDto resultDto) {
        ComplianceStatus status = ComplianceStatus.OK;
        if (resultDto.getInternalRules() != null) {
            status = calculateComplianceStatus(resultDto.getInternalRules());
        }
        if (status == ComplianceStatus.NOK) {
            return ComplianceStatus.NOK;
        }
        if (resultDto.getProviderRules() != null) {
            for (ComplianceResultProviderRulesDto providerRules : resultDto.getProviderRules()) {
                ComplianceStatus providerStatus = calculateComplianceStatus(providerRules);
                if (providerStatus == ComplianceStatus.NOK) {
                    return ComplianceStatus.NOK;
                }
                if (providerStatus == ComplianceStatus.NA) {
                    status = ComplianceStatus.NA;
                }
            }
        }
        return status;
    }

    private ComplianceStatus calculateComplianceStatus(ComplianceResultRulesDto resultRulesDto) {
        if (!resultRulesDto.getNotCompliant().isEmpty() || !resultRulesDto.getNotAvailable().isEmpty()) {
            return ComplianceStatus.NOK;
        } else if (!resultRulesDto.getNotApplicable().isEmpty()) {
            return ComplianceStatus.NA;
        }
        return ComplianceStatus.OK;
    }
}
