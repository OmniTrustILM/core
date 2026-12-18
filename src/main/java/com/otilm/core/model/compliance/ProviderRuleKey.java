package com.otilm.core.model.compliance;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.otilm.api.model.client.attribute.RequestAttribute;
import com.otilm.core.dao.entity.ComplianceProfileRule;
import com.otilm.core.serialization.ObjectMapperFactory;
import java.util.Comparator;
import java.util.List;
import java.util.UUID;

/**
 * Identity of a provider check within one subject. The order of named attributes is immaterial, but the order of values
 * inside an attribute can matter. Compare JSON values because request DTOs and some of their nested content types do
 * not implement value equality.
 */
public record ProviderRuleKey(UUID connectorUuid, String kind, UUID ruleUuid, UUID groupUuid, String type,
        JsonNode attributes) {

    private static final ObjectMapper MAPPER = ObjectMapperFactory.attributeContent();

    public static ProviderRuleKey of(ComplianceProfileRule rule) {
        List<RequestAttribute> attributes = rule.getAttributes() == null ? List.of() : rule.getAttributes();
        var ordered = attributes.stream().sorted(Comparator.comparing(RequestAttribute::getUuid)).toList();
        return new ProviderRuleKey(rule.getConnectorUuid(), rule.getKind(), rule.getComplianceRuleUuid(),
                rule.getComplianceGroupUuid(), rule.getType(), MAPPER.valueToTree(ordered));
    }
}
