package com.otilm.core.model.compliance;

import com.otilm.api.exception.ConnectorException;
import com.otilm.api.exception.RuleException;
import com.otilm.api.model.common.enums.IPlatformEnum;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.compliance.ComplianceRuleStatus;
import com.otilm.api.model.core.compliance.ComplianceStatus;
import com.otilm.api.model.core.search.FilterFieldSource;
import com.otilm.core.client.ConnectorApiFactory;
import com.otilm.core.dao.entity.ComplianceInternalRule;
import com.otilm.core.dao.entity.ComplianceProfile;
import com.otilm.core.dao.entity.ComplianceProfileRule;
import com.otilm.core.dao.entity.ComplianceSubject;
import com.otilm.core.dao.entity.workflows.ConditionItem;
import com.otilm.core.enums.FilterField;
import com.otilm.core.events.handlers.CertificateNotCompliantEventHandler;
import com.otilm.core.messaging.jms.producers.EventProducer;
import com.otilm.core.service.handler.ComplianceProfileRuleHandler;
import com.otilm.core.service.handler.ComplianceSubjectHandler;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import lombok.Getter;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

@Getter
public class ComplianceCheckContext {

    private static final Logger logger = LoggerFactory.getLogger(ComplianceCheckContext.class);

    private final Resource resource;
    private final IPlatformEnum typeEnum;

    private final ComplianceProfileRuleHandler ruleHandler;
    private final Map<Resource, ComplianceSubjectHandler<? extends ComplianceSubject>> subjectHandlers;

    private final ConnectorApiFactory connectorApiFactory;

    private final Map<UUID, ComplianceCheckProfileContext> profilesContextMap = new HashMap<>();
    private final Map<String, ComplianceCheckProviderContext> providersContextMap = new HashMap<>();

    private final Map<UUID, ProviderRuleKey> ruleKeys = new HashMap<>();

    private final EventProducer eventProducer;

    public ComplianceCheckContext(Resource resource, IPlatformEnum typeEnum, ComplianceProfileRuleHandler ruleHandler,
            Map<Resource, ComplianceSubjectHandler<? extends ComplianceSubject>> subjectHandlers,
            ConnectorApiFactory connectorApiFactory, EventProducer eventProducer) {
        this.resource = resource;
        this.typeEnum = typeEnum;
        this.ruleHandler = ruleHandler;
        this.subjectHandlers = subjectHandlers;
        this.connectorApiFactory = connectorApiFactory;
        this.eventProducer = eventProducer;
    }

    /**
     * A profile without rules is added too: the subjects it applies to are found compliant with it.
     */
    public void addComplianceProfile(ComplianceProfile complianceProfile,
            Map<Resource, Set<ComplianceSubject>> complianceSubjects) {
        if (complianceSubjects == null || complianceSubjects.isEmpty()) {
            return;
        }

        ComplianceCheckProfileContext profileContext = profilesContextMap
                .computeIfAbsent(complianceProfile.getUuid(),
                        uuid -> new ComplianceCheckProfileContext(complianceProfile.getName(), complianceSubjects));
        for (ComplianceProfileRule profileRule : complianceProfile.getComplianceRules()) {
            // skip rules that do not match the resource and type
            if (skipProfileRule(profileRule, null, null)) {
                continue;
            }

            String providerKey = profileRule.getInternalRuleUuid() != null
                    ? null
                    : "%s|%s".formatted(profileRule.getConnectorUuid(), profileRule.getKind());
            profileContext.addProfileRule(providerKey, profileRule);
            // load compliance providers context
            if (providerKey != null) {
                ComplianceCheckProviderContext providerContext = providersContextMap
                        .computeIfAbsent(providerKey,
                                k -> new ComplianceCheckProviderContext(profileRule.getConnector(),
                                        profileRule.getKind(), ruleHandler, connectorApiFactory));
                if (profileRule.getComplianceRuleUuid() != null) {
                    providerContext.getRulesBatchRequestDto().getRuleUuids().add(profileRule.getComplianceRuleUuid());
                } else {
                    providerContext.getRulesBatchRequestDto().getGroupUuids().add(profileRule.getComplianceGroupUuid());
                }
            }
        }
    }

    public void performComplianceCheck() {
        logger
                .debug("Starting performComplianceCheck for {} profiles and {} providers", profilesContextMap.size(),
                        providersContextMap.size());
        for (var profile : profilesContextMap.entrySet()) {
            ComplianceCheckProfileContext profileContext = profile.getValue();
            for (Map.Entry<Resource, Set<ComplianceSubject>> resourceObjects : profileContext
                    .getComplianceSubjects()
                    .entrySet()) {
                if (resource != null && resourceObjects.getKey() != resource) {
                    continue;
                }
                ComplianceSubjectHandler<? extends ComplianceSubject> subjectHandler = subjectHandlers
                        .get(resourceObjects.getKey());
                for (var subject : resourceObjects.getValue()) {
                    if (isOutsideRequestedType(subject)) {
                        continue;
                    }
                    try {
                        subjectHandler.initSubjectComplianceResult(subject);
                        if (subjectHandler.getSubjectContexts().get(subject.getUuid()).isFinalized()) {
                            continue;
                        }
                        performSubjectComplianceCheck(profile.getKey(), profileContext, subjectHandler,
                                resourceObjects.getKey(), subject);
                    } catch (Exception e) {
                        logger
                                .warn("Error checking compliance of {} with UUID {} by profile {}: {}",
                                        resourceObjects.getKey().getLabel(), subject.getUuid(),
                                        profileContext.getName(), e.getMessage());
                        subjectHandler
                                .finalizeComplianceCheck(subject.getUuid(),
                                        e.getMessage() == null ? "Compliance check failed" : e.getMessage());
                    }
                }
            }
        }

        // calculate all subjects overall compliance status
        for (var subjectHandler : subjectHandlers.values()) {
            for (var subjectContext : subjectHandler.getSubjectContexts().values()) {
                UUID subjectUuid = subjectContext.getComplianceSubject().getUuid();
                ComplianceStatus originalStatus = subjectContext.getComplianceSubject().getComplianceStatus();
                ComplianceStatus newStatus = subjectHandler.finalizeComplianceCheck(subjectUuid, null);
                if (subjectHandler.getResource() == Resource.CERTIFICATE && originalStatus != ComplianceStatus.NOK
                        && newStatus == ComplianceStatus.NOK) {
                    eventProducer
                            .produceMessage(CertificateNotCompliantEventHandler.constructEventMessages(subjectUuid));
                }
                logger
                        .debug("{} {} compliance check finalized with result: {}",
                                subjectHandler.getResource().getLabel(), subjectUuid, newStatus.getLabel());
            }
        }
    }

    private void performSubjectComplianceCheck(UUID profileUuid, ComplianceCheckProfileContext profileContext,
            ComplianceSubjectHandler<? extends ComplianceSubject> subjectHandler, Resource resource,
            ComplianceSubject subject) throws ConnectorException, RuleException {
        for (ComplianceProfileRule profileRule : profileContext.getInternalRules()) {
            if (isOfAnotherType(profileRule, subject.getType())) {
                subjectHandler.removeStoredOutcome(subject.getUuid(), profileRule);
                continue;
            }
            // skip rules that do not match the resource and type
            if (skipProfileRule(profileRule, resource, subject.getType())) {
                continue;
            }
            if (readsFieldsMissingOn(profileRule.getInternalRule(), subject)) {
                subjectHandler.removeStoredOutcome(subject.getUuid(), profileRule);
                continue;
            }
            subjectHandler.evaluateInternalRule(subject.getUuid(), profileRule);
        }

        var outcomes = subjectHandler.getSubjectContexts().get(subject.getUuid()).getProviderOutcomes();
        List<ComplianceProfileRule> checked = new ArrayList<>();
        for (var entry : profileContext.getProviderRulesMapping().entrySet()) {
            var applicable = entry
                    .getValue()
                    .stream()
                    .filter(rule -> !skipProfileRule(rule, resource, subject.getType()))
                    .toList();
            checkProviderRules(providersContextMap.get(entry.getKey()), applicable, resource, subject, outcomes);
            checked.addAll(applicable);
        }

        // Do not discard a previous failure until the entire profile returned usable results.
        subjectHandler.clearProfileFailures(subject.getUuid(), profileUuid);
        for (var rules : profileContext.getProviderRulesMapping().values()) {
            for (var rule : rules) {
                if (isOfAnotherType(rule, subject.getType())) {
                    subjectHandler.removeStoredOutcome(subject.getUuid(), rule);
                }
            }
        }
        for (var rule : checked) {
            var statuses = outcomes.get(ruleKeys.get(rule.getUuid()));
            statuses
                    .forEach(
                            (uuid, status) -> subjectHandler.recordProviderRule(subject.getUuid(), rule, uuid, status));
        }
    }

    private void checkProviderRules(ComplianceCheckProviderContext provider, List<ComplianceProfileRule> rules,
            Resource resource, ComplianceSubject subject,
            Map<ProviderRuleKey, Map<UUID, ComplianceRuleStatus>> outcomes) throws ConnectorException {
        Map<UUID, ProviderRuleKey> submitted = new HashMap<>();
        for (var rule : rules) {
            ProviderRuleKey key = ruleKeys.computeIfAbsent(rule.getUuid(), ignored -> ProviderRuleKey.of(rule));
            if (outcomes.containsKey(key) || key.equals(submitted.get(key.ruleUuid()))) {
                continue;
            }

            // Both provider versions reply by rule UUID alone. Keep different configurations and
            // groups that may contain the same rule in separate requests.
            if (key.groupUuid() != null || submitted.containsKey(key.ruleUuid())) {
                collectResults(provider, submitted, outcomes);
            }
            if (submitted.isEmpty()) {
                provider.prepareComplianceCheckRequestForSubject(subject, resource, subject.getType());
            }
            ComplianceRuleStatus status = provider.addProviderRuleToCheck(rule, subject.getType());
            if (key.groupUuid() != null) {
                outcomes.put(key, checkGroup(provider, key.groupUuid(), status));
            } else if (status != null) {
                outcomes.put(key, Map.of(key.ruleUuid(), status));
            } else {
                submitted.put(key.ruleUuid(), key);
            }
        }
        collectResults(provider, submitted, outcomes);
    }

    private static Map<UUID, ComplianceRuleStatus> checkGroup(ComplianceCheckProviderContext provider, UUID groupUuid,
            ComplianceRuleStatus availability) throws ConnectorException {
        if (availability != null) {
            return Map.of(groupUuid, availability);
        }
        var response = provider.executeComplianceCheck();
        if (response.getStatus() == ComplianceStatus.FAILED || response.getStatus() == ComplianceStatus.NOT_CHECKED) {
            throw new ConnectorException("Compliance provider did not complete the group check");
        }
        Map<UUID, ComplianceRuleStatus> members = new HashMap<>();
        members.put(groupUuid, ComplianceRuleStatus.OK);
        for (var member : response.getRules()) {
            if (member.getUuid() == null || member.getStatus() == null) {
                throw new ConnectorException("Compliance provider returned an incomplete group member");
            }
            members.put(member.getUuid(), member.getStatus());
        }
        // A group can have no applicable members, but an explicit NOK must survive aggregation by member.
        if (response.getStatus() == ComplianceStatus.NOK && !members.containsValue(ComplianceRuleStatus.NOK)
                && !members.containsValue(ComplianceRuleStatus.NOT_AVAILABLE)) {
            throw new ConnectorException("Compliance provider reported a noncompliant group without a failing member");
        }
        return members;
    }

    private static void collectResults(ComplianceCheckProviderContext provider, Map<UUID, ProviderRuleKey> submitted,
            Map<ProviderRuleKey, Map<UUID, ComplianceRuleStatus>> outcomes) throws ConnectorException {
        if (submitted.isEmpty()) {
            return;
        }
        for (var response : provider.executeComplianceCheck().getRules()) {
            var key = submitted.remove(response.getUuid());
            if (key != null) {
                if (response.getStatus() == null) {
                    throw new ConnectorException("Compliance provider returned a rule without a status");
                }
                outcomes.put(key, Map.of(key.ruleUuid(), response.getStatus()));
            }
        }
        if (!submitted.isEmpty()) {
            throw new ConnectorException("Compliance provider omitted a requested rule");
        }
    }

    /**
     * An internal rule is stored without a type, so it reaches subjects of every type. A rule that reads a property its
     * subject does not have, such as the key usage of an X.509 certificate on a CVC, does not apply to it.
     */
    private static boolean readsFieldsMissingOn(ComplianceInternalRule internalRule, ComplianceSubject subject) {
        for (ConditionItem conditionItem : internalRule.getConditionItems()) {
            if (conditionItem.getFieldSource() != FilterFieldSource.PROPERTY) {
                continue;
            }
            try {
                if (!FilterField.valueOf(conditionItem.getFieldIdentifier()).appliesTo(subject)) {
                    return true;
                }
            } catch (IllegalArgumentException e) {
                // an unknown field is reported when the rule is evaluated
            }
        }
        return false;
    }

    /**
     * A check of one type leaves the subjects of another type as they are: they are not initialised, so they are not
     * finalised either.
     */
    private boolean isOutsideRequestedType(ComplianceSubject subject) {
        return typeEnum != null && subject.getType() != null && !typeEnum.name().equals(subject.getType().name());
    }

    /**
     * A rule of another type never applies to the subject, so an outcome a check stored for it earlier is dropped.
     */
    private static boolean isOfAnotherType(ComplianceProfileRule profileRule, IPlatformEnum subjectType) {
        return subjectType != null && profileRule.getType() != null
                && !subjectType.name().equals(profileRule.getType());
    }

    private boolean skipProfileRule(ComplianceProfileRule profileRule, Resource subjectResource,
            IPlatformEnum subjectType) {
        if (subjectResource != null && profileRule.getResource() != subjectResource) {
            return true;
        }
        if (isOfAnotherType(profileRule, subjectType)) {
            return true;
        }
        return (resource != null && resource != profileRule.getResource()) || isOfAnotherType(profileRule, typeEnum);
    }

}
