package com.otilm.core.model.compliance;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.otilm.core.dao.entity.ComplianceSubject;
import com.otilm.core.model.compliance.ComplianceResultProviderRulesDto.ProfileRuleFailure;
import java.io.Serializable;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Stored alongside the summary because older nodes reject unknown JSON properties in compliance_result. An older writer
 * changes only the summary, so use the details only for the check that produced them.
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public record ComplianceProfileFailures(long checkedAtMillis,
        List<ProviderFailures> providers) implements Serializable {

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record ProviderFailures(UUID connectorUuid, String kind,
            Map<UUID, List<ProfileRuleFailure>> rules) implements Serializable {
    }

    public static ComplianceProfileFailures from(ComplianceResultDto result) {
        if (result == null || result.getProviderRules() == null) {
            return null;
        }
        var providers = result
                .getProviderRules()
                .stream()
                .filter(provider -> !provider.getProfileRuleFailures().isEmpty())
                .map(provider -> new ProviderFailures(provider.getConnectorUuid(), provider.getKind(),
                        provider.getProfileRuleFailures()))
                .toList();
        return providers.isEmpty()
                ? null
                : new ComplianceProfileFailures(result.getTimestamp().toInstant().toEpochMilli(), providers);
    }

    public static ComplianceResultDto readResult(ComplianceSubject subject) {
        var result = subject.getComplianceResult();
        var details = subject.getComplianceProfileFailures();
        if (result != null && details != null && result.getTimestamp() != null && result.getProviderRules() != null
                && result.getTimestamp().toInstant().toEpochMilli() == details.checkedAtMillis()) {
            for (var provider : result.getProviderRules()) {
                details
                        .providers()
                        .stream()
                        .filter(entry -> entry.connectorUuid().equals(provider.getConnectorUuid())
                                && entry.kind().equals(provider.getKind()))
                        .findFirst()
                        .ifPresent(entry -> provider.setProfileRuleFailures(entry.rules()));
            }
        }
        return result;
    }
}
