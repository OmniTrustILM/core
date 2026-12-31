package com.otilm.core.util.seeders;

import com.otilm.api.exception.AttributeException;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.model.client.attribute.RequestAttributeV3;
import com.otilm.api.model.common.NameAndUuidDto;
import com.otilm.api.model.common.attribute.common.AttributeType;
import com.otilm.api.model.common.attribute.common.content.AttributeContentType;
import com.otilm.api.model.common.attribute.common.content.data.ProtectionLevel;
import com.otilm.api.model.common.attribute.common.properties.CustomAttributeProperties;
import com.otilm.api.model.common.attribute.v3.CustomAttributeV3;
import com.otilm.api.model.common.attribute.v3.content.StringAttributeContentV3;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.core.attribute.engine.AttributeEngine;
import com.otilm.core.dao.entity.AttributeDefinition;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.entity.Group;
import com.otilm.core.dao.repository.AttributeContent2ObjectRepository;
import com.otilm.core.dao.repository.CertificateRepository;
import com.otilm.core.dao.repository.GroupRepository;
import com.otilm.core.service.ResourceObjectAssociationService;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import org.springframework.stereotype.Component;

import static com.otilm.core.util.builders.RequestAttributeV3Builder.aCustomAttribute;

/** Seeds certificate metadata independently of the identity or protocol that renews it. */
@Component
public class CertificateInventorySeeder {

    public static final String VISIBLE_ATTRIBUTE = "inventoryLocation";
    public static final String PROTECTED_ATTRIBUTE = "inventoryReference";

    private final CertificateRepository certificateRepository;
    private final GroupRepository groupRepository;
    private final ResourceObjectAssociationService associations;
    private final AttributeEngine attributeEngine;
    private final AttributeContent2ObjectRepository attributeMappings;

    public CertificateInventorySeeder(CertificateRepository certificateRepository, GroupRepository groupRepository,
            ResourceObjectAssociationService associations, AttributeEngine attributeEngine,
            AttributeContent2ObjectRepository attributeMappings) {
        this.certificateRepository = certificateRepository;
        this.groupRepository = groupRepository;
        this.associations = associations;
        this.attributeEngine = attributeEngine;
        this.attributeMappings = attributeMappings;
    }

    public InventoryMetadata seedMetadata(Certificate certificate) throws NotFoundException, AttributeException {
        UUID certificateUuid = certificate.getUuid();
        associations.setOwner(Resource.CERTIFICATE, certificateUuid, UUID.randomUUID(), "inventory-owner");
        associations
                .setGroups(Resource.CERTIFICATE, certificateUuid,
                        Set.of(createGroup("inventory-operations"), createGroup("inventory-auditors")));

        CustomAttributeV3 locations = customDefinition(VISIBLE_ATTRIBUTE, ProtectionLevel.NONE);
        locations.getProperties().setList(true);
        locations.getProperties().setMultiSelect(true);
        locations.getProperties().setExtensibleList(true);
        AttributeDefinition location = saveDefinition(locations);
        AttributeDefinition reference = saveDefinition(
                customDefinition(PROTECTED_ATTRIBUTE, ProtectionLevel.ENCRYPTED));
        var readableAttributes = attributeEngine.loadCustomAttributesSecurityResourceFilter();
        attributeEngine
                .updateObjectCustomAttributeContent(Resource.CERTIFICATE, certificateUuid, location.getUuid(), null,
                        List.of(new StringAttributeContentV3("North"), new StringAttributeContentV3("West")),
                        readableAttributes);
        attributeEngine
                .updateObjectCustomAttributeContent(Resource.CERTIFICATE, certificateUuid, reference.getUuid(), null,
                        List.of(new StringAttributeContentV3("fixture-reference")), readableAttributes);
        return readMetadata(certificateUuid);
    }

    /** Registers a separate value suitable for the enrollment profile's default custom attributes. */
    public RequestAttributeV3 registerCustomAttribute(String name, String value) throws AttributeException {
        AttributeDefinition definition = saveDefinition(customDefinition(name, ProtectionLevel.NONE));
        return aCustomAttribute()
                .withUuid(definition.getAttributeUuid())
                .withName(name)
                .withStringContent(value)
                .build();
    }

    public InventoryMetadata readMetadata(UUID certificateUuid) {
        Certificate certificate = certificateRepository.findByUuid(certificateUuid).orElseThrow();
        NameAndUuidDto owner = associations.getOwner(Resource.CERTIFICATE, certificateUuid);
        List<StoredAttributeValue> attributes = attributeMappings
                .getObjectCustomAttributesContent(AttributeType.CUSTOM, Resource.CERTIFICATE, certificateUuid, null,
                        null)
                .stream()
                .map(item -> new StoredAttributeValue(item.name(), item.contentItem().getData(),
                        item.encryptedContent()))
                .toList();
        return new InventoryMetadata(owner == null ? null : UUID.fromString(owner.getUuid()),
                owner == null ? null : owner.getName(),
                Set.copyOf(associations.getGroupUuids(Resource.CERTIFICATE, certificateUuid)),
                certificate.getRaProfileUuid(), attributes);
    }

    private static CustomAttributeV3 customDefinition(String name, ProtectionLevel protection) {
        CustomAttributeV3 definition = new CustomAttributeV3();
        definition.setUuid(UUID.randomUUID().toString());
        definition.setName(name);
        definition.setType(AttributeType.CUSTOM);
        definition.setContentType(AttributeContentType.STRING);
        CustomAttributeProperties properties = new CustomAttributeProperties();
        properties.setLabel(name);
        properties.setVisible(true);
        properties.setProtectionLevel(protection);
        definition.setProperties(properties);
        return definition;
    }

    private AttributeDefinition saveDefinition(CustomAttributeV3 definition) throws AttributeException {
        return attributeEngine.updateCustomAttributeDefinition(definition, List.of(Resource.CERTIFICATE));
    }

    private UUID createGroup(String name) {
        Group group = new Group();
        group.setName(name);
        return groupRepository.save(group).getUuid();
    }

    public record InventoryMetadata(UUID ownerUuid, String ownerUsername, Set<UUID> groups, UUID raProfileUuid,
            List<StoredAttributeValue> attributes) {
    }

    public record StoredAttributeValue(String name, Object value, String encryptedValue) {
    }
}
