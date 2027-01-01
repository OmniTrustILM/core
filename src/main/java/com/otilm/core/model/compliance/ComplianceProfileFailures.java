package com.otilm.core.model.compliance;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.otilm.core.dao.entity.ComplianceSubject;
import com.otilm.core.model.compliance.ComplianceResultRulesDto.ProfileRuleFailure;
import java.io.Serializable;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Stored alongside the summary because older nodes reject unknown JSON properties in compliance_result. An older writer
 * changes only the summary, so use the details only for the check that produced them.
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public record ComplianceProfileFailures(long checkedAtMillis, List<ProviderFailures> providers,
        Map<UUID, List<ProfileRuleFailure>> internalRules) implements Serializable {

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record ProviderFailures(UUID connectorUuid, String kind,
            Map<UUID, List<ProfileRuleFailure>> rules) implements Serializable {
    }

    public static ComplianceProfileFailures from(ComplianceResultDto result) {
        if (result == null) {
            return null;
        }
        var internal = result.getInternalRules() == null ? null : result.getInternalRules().getProfileRuleFailures();
        List<ProviderFailures> providers = result.getProviderRules() == null
                ? List.of()
                : result
                        .getProviderRules()
                        .stream()
                        .filter(provider -> !provider.getProfileRuleFailures().isEmpty())
                        .map(provider -> new ProviderFailures(provider.getConnectorUuid(), provider.getKind(),
                                provider.getProfileRuleFailures()))
                        .toList();
        return providers.isEmpty() && (internal == null || internal.isEmpty())
                ? null
                : new ComplianceProfileFailures(result.getTimestamp().toInstant().toEpochMilli(), providers, internal);
    }

    public static ComplianceResultDto readResult(ComplianceSubject subject) {
        var result = subject.getComplianceResult();
        var details = subject.getComplianceProfileFailures();
        if (result == null || details == null || result.getTimestamp() == null
                || result.getTimestamp().toInstant().toEpochMilli() != details.checkedAtMillis()) {
            return result;
        }
        if (result.getInternalRules() != null && details.internalRules() != null) {
            result.getInternalRules().setProfileRuleFailures(details.internalRules());
        }
        if (result.getProviderRules() != null && details.providers() != null) {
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
