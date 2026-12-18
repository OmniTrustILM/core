package com.otilm.core.util.seeders;

import com.otilm.api.model.client.attribute.RequestAttributeV2;
import com.otilm.api.model.common.attribute.common.content.AttributeContentType;
import com.otilm.api.model.common.attribute.v2.content.IntegerAttributeContentV2;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.certificate.CertificateType;
import com.otilm.core.dao.entity.ComplianceProfile;
import com.otilm.core.dao.entity.ComplianceProfileAssociation;
import com.otilm.core.dao.entity.ComplianceProfileRule;
import com.otilm.core.dao.repository.ComplianceProfileAssociationRepository;
import com.otilm.core.dao.repository.ComplianceProfileRepository;
import com.otilm.core.dao.repository.ComplianceProfileRuleRepository;
import java.util.List;
import java.util.UUID;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;

/** Seeds profiles with fixed IDs so swapping rule configurations preserves profile traversal order. */
@Component
@RequiredArgsConstructor
public class ComplianceProfileSeeder {
    private final ComplianceProfileRepository profiles;
    private final ComplianceProfileAssociationRepository associations;
    private final ComplianceProfileRuleRepository rules;

    public ComplianceProfile associateWithRaProfile(UUID profileUuid, UUID raProfileUuid) {
        var profile = new ComplianceProfile();
        profile.setUuid(profileUuid);
        profile.setName("Compliance " + profileUuid);
        profile = profiles.save(profile);
        var association = new ComplianceProfileAssociation();
        association.setComplianceProfileUuid(profileUuid);
        association.setResource(Resource.RA_PROFILE);
        association.setObjectUuid(raProfileUuid);
        associations.save(association);
        return profile;
    }

    public void addKeyLengthRule(ComplianceProfile profile, UUID connectorUuid, String kind, UUID ruleUuid,
            int length) {
        var rule = new ComplianceProfileRule();
        rule.setComplianceProfileUuid(profile.getUuid());
        rule.setResource(Resource.CERTIFICATE);
        rule.setType(CertificateType.X509.name());
        rule.setConnectorUuid(connectorUuid);
        rule.setKind(kind);
        rule.setComplianceRuleUuid(ruleUuid);
        rule
                .setAttributes(List
                        .of(new RequestAttributeV2(UUID.fromString("7ed00886-e706-11ec-8fea-0242ac120002"), "length",
                                AttributeContentType.INTEGER, List.of(new IntegerAttributeContentV2(length)))));
        rules.save(rule);
    }
}
