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
import com.otilm.core.model.compliance.ComplianceResultDto;
import com.otilm.core.model.compliance.ComplianceResultProviderRulesDto;
import com.otilm.core.model.compliance.ComplianceResultRulesDto;
import com.otilm.core.service.writer.ComplianceSubjectWriter;
import jakarta.persistence.EntityManager;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import lombok.Getter;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

@Getter
public class ComplianceSubjectHandler<T extends ComplianceSubject> {

    private static final Logger logger = LoggerFactory.getLogger(ComplianceSubjectHandler.class);

    // If compliance is checked by profiles, the compliance result fro subject is being updated and not built from
    // scratch
    // This means only rules of chosen compliance profiles that are reevaluated will be partially updated and new
    // compliance status will be calculated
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

    public void initSubjectComplianceResult(ComplianceSubject subject) {
        subjectContexts.computeIfAbsent(subject.getUuid(), uuid -> {
            T typedSubject = (T) subject;
            ComplianceResultDto initialComplianceResult = checkByProfiles && subject.getComplianceResult() != null
                    ? subject.getComplianceResult()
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
        if (wasAlreadyChecked(subjectUuid, null, profileRule)) {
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

    /**
     * Checks whether a given profile rule was already evaluated for the specified subject.
     *
     * @param subjectUuid UUID of the subject being evaluated
     * @param providerKey provider identifier (may be null for internal rules)
     * @param profileRule the profile rule to check
     * @return true if the rule (internal, provider rule or provider group) was already checked for the subject
     */
    public boolean wasAlreadyChecked(UUID subjectUuid, String providerKey, ComplianceProfileRule profileRule) {
        UUID checkedUuid;
        Set<UUID> checkedSet;
        ComplianceCheckSubjectContext<T> subjectContext = subjectContexts.get(subjectUuid);
        if (profileRule.getInternalRuleUuid() != null) {
            checkedUuid = profileRule.getInternalRuleUuid();
            checkedSet = subjectContext.getCheckedInternalRules();
        } else if (profileRule.getComplianceRuleUuid() != null) {
            checkedUuid = profileRule.getComplianceRuleUuid();
            checkedSet = subjectContext.getCheckedProviderRulesMap().computeIfAbsent(providerKey, k -> new HashSet<>());
        } else {
            checkedUuid = profileRule.getComplianceGroupUuid();
            checkedSet = subjectContext
                    .getCheckedProviderGroupsMap()
                    .computeIfAbsent(providerKey, k -> new HashSet<>());
        }

        return checkedSet.contains(checkedUuid);
    }

    /**
     * Records the result of a provider rule evaluation for a subject and updates the in-memory compliance result. If
     * {@code groupUuid} is provided, the group is marked as checked and its status is recorded under its UUID
     *
     * @param subjectUuid UUID of the subject the result belongs to
     * @param providerKey key of the provider
     * @param connectorUuid UUID identifying the provider connector
     * @param kind kind identifier
     * @param ruleUUid UUID of the evaluated rule (may be null when groupUuid is provided)
     * @param groupUuid UUID of the evaluated rule group (may be null)
     * @param ruleStatus status returned by the provider for the evaluated rule
     */
    public void addProviderRuleResult(UUID subjectUuid, String providerKey, UUID connectorUuid, String kind,
            UUID ruleUUid, UUID groupUuid, ComplianceRuleStatus ruleStatus) {
        ComplianceCheckSubjectContext<T> subjectContext = subjectContexts.get(subjectUuid);
        UUID resultUuid = ruleUUid;
        if (groupUuid != null) {
            subjectContext
                    .getCheckedProviderGroupsMap()
                    .computeIfAbsent(providerKey, k -> new HashSet<>())
                    .add(groupUuid);
            resultUuid = groupUuid;
        } else {
            subjectContext
                    .getCheckedProviderRulesMap()
                    .computeIfAbsent(providerKey, k -> new HashSet<>())
                    .add(ruleUUid);
        }
        if (ruleStatus == null && groupUuid != null && checkByProfiles) {
            // a group the provider lists again no longer holds the outcome stored while it was missing
            removeProviderOutcome(subjectContext.getComplianceResult(), connectorUuid, kind, groupUuid);
        }
        if (ruleStatus == null || (ruleStatus == ComplianceRuleStatus.OK && !checkByProfiles)) {
            // rule will be checked by the provider, do not update compliance result
            return;
        }

        // update compliance result
        ComplianceResultDto complianceResultDto = subjectContext.getComplianceResult();
        if (complianceResultDto.getProviderRules() == null) {
            complianceResultDto.setProviderRules(new ArrayList<>());
        }
        ComplianceResultProviderRulesDto providerResult = complianceResultDto
                .getProviderRules()
                .stream()
                .filter(provider -> provider.getConnectorUuid().equals(connectorUuid)
                        && provider.getKind().equals(kind))
                .findFirst()
                .orElse(null);
        if (providerResult == null) {
            providerResult = new ComplianceResultProviderRulesDto();
            providerResult.setConnectorUuid(connectorUuid);
            providerResult.setKind(kind);
            complianceResultDto.getProviderRules().add(providerResult);
        } else if (checkByProfiles) {
            // remove if compliance rule result exists to avoid duplicates and be rewritten by current result
            providerResult.getNotCompliant().remove(resultUuid);
            providerResult.getNotApplicable().remove(resultUuid);
            providerResult.getNotAvailable().remove(resultUuid);
        }

        switch (ruleStatus) {
            case ComplianceRuleStatus.NOK -> providerResult.getNotCompliant().add(resultUuid);
            case ComplianceRuleStatus.OK -> {
                // a passing rule is recorded by leaving it out of the other lists
            }
            case ComplianceRuleStatus.NA -> providerResult.getNotApplicable().add(resultUuid);
            default -> providerResult.getNotAvailable().add(resultUuid);
        }
    }

    /**
     * Drops the outcome an earlier check stored for a rule that does not apply to the subject, so a check by profile
     * does not keep it. An outcome recorded in this check, and the outcomes other checks stored, stay.
     */
    public void removeStoredOutcome(UUID subjectUuid, String providerKey, ComplianceProfileRule profileRule) {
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
        Set<UUID> checkedProviderRules = subjectContext
                .getCheckedProviderRulesMap()
                .getOrDefault(providerKey, Set.of());
        if (providerRuleUuid != null && !checkedProviderRules.contains(providerRuleUuid)) {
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
        if (errorMessage != null) {
            complianceResultDto.setMessage(errorMessage);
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
