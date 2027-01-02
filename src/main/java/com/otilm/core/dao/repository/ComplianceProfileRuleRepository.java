package com.otilm.core.dao.repository;

import com.otilm.core.dao.entity.ComplianceProfileRule;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.stereotype.Repository;

@Repository
public interface ComplianceProfileRuleRepository extends SecurityFilterRepository<ComplianceProfileRule, Long> {

    Optional<ComplianceProfileRule> findByUuid(UUID uuid);

    List<ComplianceProfileRule> findByUuidIn(List<UUID> uuids);

    Optional<ComplianceProfileRule> findByComplianceProfileUuidAndConnectorUuidAndKindAndComplianceRuleUuid(
            UUID complianceProfileUuid, UUID connectorUuid, String kind, UUID providerRuleUuid);

    List<ComplianceProfileRule> findByConnectorUuidAndKindAndComplianceRuleUuid(UUID connectorUuid, String kind,
            UUID providerRuleUuid);

    boolean existsByComplianceProfileUuidAndInternalRuleUuid(UUID complianceProfileUuid, UUID internalRuleUuid);

    boolean existsByComplianceProfileUuidAndConnectorUuidAndKindAndComplianceRuleUuid(UUID complianceProfileUuid,
            UUID connectorUuid, String kind, UUID providerRuleUuid);

    boolean existsByComplianceProfileUuidAndConnectorUuidAndKindAndComplianceGroupUuid(UUID complianceProfileUuid,
            UUID connectorUuid, String kind, UUID providerGroupUuid);

    void deleteByConnectorUuid(UUID connectorUuid);

    void deleteByComplianceProfileUuid(UUID complianceProfileUuid);

    void deleteByComplianceProfileUuidAndInternalRuleUuid(UUID complianceProfileUuid, UUID internalRuleUuid);

    void deleteByComplianceProfileUuidAndConnectorUuidAndKindAndComplianceRuleUuid(UUID complianceProfileUuid,
            UUID connectorUuid, String kind, UUID providerRuleUuid);

    void deleteByComplianceProfileUuidAndConnectorUuidAndKindAndComplianceGroupUuid(UUID complianceProfileUuid,
            UUID connectorUuid, String kind, UUID providerGroupUuid);

}
