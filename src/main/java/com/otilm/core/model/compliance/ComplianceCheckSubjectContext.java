package com.otilm.core.model.compliance;

import com.otilm.api.model.core.compliance.ComplianceRuleStatus;
import com.otilm.core.dao.entity.ComplianceSubject;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import lombok.Getter;
import lombok.Setter;

@Getter
public class ComplianceCheckSubjectContext<T extends ComplianceSubject> {

    @Setter
    private boolean isFinalized;

    private final T complianceSubject;
    private final Set<UUID> checkedInternalRules = new HashSet<>();
    private final Map<ProviderRuleKey, Map<UUID, ComplianceRuleStatus>> providerOutcomes = new HashMap<>();
    private final ComplianceResultDto complianceResult;

    public ComplianceCheckSubjectContext(T complianceSubject, ComplianceResultDto complianceResult) {
        this.complianceSubject = complianceSubject;
        this.complianceResult = complianceResult;
    }
}
