package com.otilm.core.service.handler;

import com.otilm.api.model.connector.compliance.v2.ComplianceRuleResponseDto;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.core.dao.entity.ComplianceProfileRule;
import com.otilm.core.dao.entity.ComplianceSubject;
import com.otilm.core.dao.repository.ComplianceProfileAssociationRepository;
import com.otilm.core.dao.repository.ComplianceProfileAssociationRepository.AssignedRule;
import com.otilm.core.model.compliance.ComplianceResultDto;
import com.otilm.core.model.compliance.ComplianceResultProviderRulesDto;
import com.otilm.core.model.compliance.ComplianceResultRulesDto;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import lombok.RequiredArgsConstructor;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * An older summary records no profile IDs. After a successful partial check, discard a leftover failure only when no
 * current association of that subject can account for it. Tracked results need no additional database reads.
 */
@RequiredArgsConstructor
public final class LegacyComplianceFailures {

    private static final Logger logger = LoggerFactory.getLogger(LegacyComplianceFailures.class);
    private static final int BATCH_SIZE = 1000;

    private final ComplianceProfileAssociationRepository associations;
    private final ComplianceProfileRuleHandler ruleHandler;
    private final Map<Group, Optional<Set<UUID>>> members = new HashMap<>();

    private record Group(UUID connectorUuid, String kind, UUID uuid) {
    }

    public void reconcile(Resource resource, ComplianceSubjectHandler<? extends ComplianceSubject> handler) {
        Map<UUID, ComplianceResultDto> legacy = new HashMap<>();
        handler.getSubjectContexts().forEach((uuid, context) -> {
            if (!context.isFinalized() && rules(context.getComplianceResult())
                    .flatMap(ComplianceResultRulesDto::legacyFailures)
                    .findAny()
                    .isPresent()) {
                legacy.put(uuid, context.getComplianceResult());
            }
        });
        var subjects = new ArrayList<>(legacy.keySet());
        for (int start = 0; start < subjects.size(); start += BATCH_SIZE) {
            var batch = subjects.subList(start, Math.min(start + BATCH_SIZE, subjects.size()));
            var assigned = assignments(resource, batch)
                    .stream()
                    .collect(Collectors
                            .groupingBy(AssignedRule::getSubjectUuid,
                                    Collectors.mapping(AssignedRule::getRule, Collectors.toList())));
            for (UUID uuid : batch) {
                var current = assigned.getOrDefault(uuid, List.of());
                rules(legacy.get(uuid)).forEach(group -> dropUnassigned(group, current));
            }
        }
    }

    private void dropUnassigned(ComplianceResultRulesDto group, List<ComplianceProfileRule> current) {
        group
                .legacyFailures()
                .filter(id -> current.stream().noneMatch(rule -> canSupply(rule, group, id)))
                .toList()
                .forEach(group::removeLegacyOutcome);
    }

    private List<AssignedRule> assignments(Resource resource, Collection<UUID> uuids) {
        return switch (resource) {
            case CERTIFICATE -> associations.findCertificateRules(uuids);
            case CERTIFICATE_REQUEST -> associations.findRequestRules(uuids);
            case CRYPTOGRAPHIC_KEY -> associations.findKeyItemRules(uuids);
            case SECRET -> associations.findSecretRules(uuids);
            default -> throw new IllegalArgumentException("Unsupported compliance subject " + resource);
        };
    }

    private static Stream<ComplianceResultRulesDto> rules(ComplianceResultDto result) {
        return Stream
                .concat(Stream.ofNullable(result.getInternalRules()),
                        Stream.ofNullable(result.getProviderRules()).flatMap(Collection::stream));
    }

    private boolean canSupply(ComplianceProfileRule rule, ComplianceResultRulesDto group, UUID id) {
        if (!(group instanceof ComplianceResultProviderRulesDto provider)) {
            return id.equals(rule.getInternalRuleUuid());
        }
        if (!provider.getConnectorUuid().equals(rule.getConnectorUuid())
                || !provider.getKind().equals(rule.getKind())) {
            return false;
        }
        if (rule.getComplianceGroupUuid() == null) {
            return id.equals(rule.getComplianceRuleUuid());
        }
        var key = new Group(rule.getConnectorUuid(), rule.getKind(), rule.getComplianceGroupUuid());
        return id.equals(key.uuid())
                || members.computeIfAbsent(key, this::loadMembers).map(uuids -> uuids.contains(id)).orElse(true);
    }

    // A group missing from the response, or a provider outage, cannot prove a legacy failure is obsolete.
    private Optional<Set<UUID>> loadMembers(Group group) {
        try {
            var batch = ruleHandler
                    .getComplianceProviderRulesBatch(group.connectorUuid(), group.kind(), Set.of(),
                            Set.of(group.uuid()), true);
            var entry = batch.getGroups().get(group.uuid());
            if (entry != null && entry.getRules() != null && !entry.getRules().isEmpty()) {
                return Optional
                        .of(entry
                                .getRules()
                                .stream()
                                .map(ComplianceRuleResponseDto::getUuid)
                                .collect(Collectors.toUnmodifiableSet()));
            }
        } catch (Exception e) {
            logger
                    .warn("Cannot resolve group {} of provider {}/{} for an older compliance result", group.uuid(),
                            group.connectorUuid(), group.kind(), e);
        }
        return Optional.empty();
    }
}
