package com.otilm.core.model.compliance;

import com.fasterxml.jackson.annotation.JsonIgnore;
import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.otilm.api.model.core.compliance.ComplianceRuleStatus;
import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotNull;
import java.io.Serializable;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import lombok.Getter;
import lombok.Setter;
import lombok.ToString;

@Getter
@Setter
@ToString(callSuper = true)
public class ComplianceResultProviderRulesDto extends ComplianceResultRulesDto {

    @NotNull
    @Schema(description = "UUID of the Compliance Provider", requiredMode = Schema.RequiredMode.REQUIRED)
    private UUID connectorUuid;

    @NotNull
    @Schema(description = "Kind of the Compliance Provider", requiredMode = Schema.RequiredMode.REQUIRED)
    private String kind;

    // Persisted separately from this summary.
    @JsonIgnore
    private Map<UUID, List<ProfileRuleFailure>> profileRuleFailures = new HashMap<>();

    /** {@code profileRuleUuid} is null for a group or one of its members. */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public record ProfileRuleFailure(UUID profileUuid, UUID profileRuleUuid,
            ComplianceRuleStatus status) implements Serializable {
    }

    public void addFailure(UUID ruleUuid, ProfileRuleFailure failure) {
        profileRuleFailures.computeIfAbsent(ruleUuid, ignored -> new ArrayList<>()).add(failure);
        includeStatus(ruleUuid, failure.status());
    }

    /** Replacing a profile's rules creates new association IDs, so discard by the stable profile ID. */
    public void clearProfile(UUID profileUuid) {
        profileRuleFailures.entrySet().removeIf(entry -> {
            List<ProfileRuleFailure> failures = entry.getValue();
            if (failures.removeIf(failure -> failure.profileUuid().equals(profileUuid))) {
                UUID ruleUuid = entry.getKey();
                getNotCompliant().remove(ruleUuid);
                getNotAvailable().remove(ruleUuid);
                getNotApplicable().remove(ruleUuid);
                failures.forEach(failure -> includeStatus(ruleUuid, failure.status()));
            }
            return failures.isEmpty();
        });
    }

    private void includeStatus(UUID ruleUuid, ComplianceRuleStatus status) {
        switch (status) {
            case NOK -> getNotCompliant().add(ruleUuid);
            case NOT_AVAILABLE -> getNotAvailable().add(ruleUuid);
            case NA -> getNotApplicable().add(ruleUuid);
            case OK -> throw new IllegalArgumentException("Expected a failed rule");
        }
    }

}
