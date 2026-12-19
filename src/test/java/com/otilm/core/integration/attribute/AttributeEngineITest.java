package com.otilm.core.integration.attribute;

import com.otilm.api.exception.AttributeException;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.exception.ValidationError;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.client.attribute.RequestAttribute;
import com.otilm.api.model.client.attribute.RequestAttributeV2;
import com.otilm.api.model.client.attribute.RequestAttributeV3;
import com.otilm.api.model.client.attribute.ResponseAttribute;
import com.otilm.api.model.client.attribute.ResponseAttributeV3;
import com.otilm.api.model.client.connector.v2.ConnectorVersion;
import com.otilm.api.model.client.metadata.MetadataResponseDto;
import com.otilm.api.model.common.attribute.common.AttributeContent;
import com.otilm.api.model.common.attribute.common.AttributeType;
import com.otilm.api.model.common.attribute.common.BaseAttribute;
import com.otilm.api.model.common.attribute.common.CustomAttribute;
import com.otilm.api.model.common.attribute.common.DataAttribute;
import com.otilm.api.model.common.attribute.common.MetadataAttribute;
import com.otilm.api.model.common.attribute.common.callback.AttributeCallback;
import com.otilm.api.model.common.attribute.common.constraint.BaseAttributeConstraint;
import com.otilm.api.model.common.attribute.common.constraint.RegexpAttributeConstraint;
import com.otilm.api.model.common.attribute.common.content.AttributeContentType;
import com.otilm.api.model.common.attribute.common.content.data.CodeBlockAttributeContentData;
import com.otilm.api.model.common.attribute.common.content.data.FileAttributeContentData;
import com.otilm.api.model.common.attribute.common.content.data.ProgrammingLanguageEnum;
import com.otilm.api.model.common.attribute.common.content.data.ProtectionLevel;
import com.otilm.api.model.common.attribute.common.properties.CustomAttributeProperties;
import com.otilm.api.model.common.attribute.common.properties.DataAttributeProperties;
import com.otilm.api.model.common.attribute.common.properties.MetadataAttributeProperties;
import com.otilm.api.model.common.attribute.v2.DataAttributeV2;
import com.otilm.api.model.common.attribute.v2.MetadataAttributeV2;
import com.otilm.api.model.common.attribute.v2.content.BaseAttributeContentV2;
import com.otilm.api.model.common.attribute.v2.content.CodeBlockAttributeContentV2;
import com.otilm.api.model.common.attribute.v2.content.DateAttributeContentV2;
import com.otilm.api.model.common.attribute.v2.content.StringAttributeContentV2;
import com.otilm.api.model.common.attribute.v3.CustomAttributeV3;
import com.otilm.api.model.common.attribute.v3.DataAttributeV3;
import com.otilm.api.model.common.attribute.v3.GroupAttributeV3;
import com.otilm.api.model.common.attribute.v3.MetadataAttributeV3;
import com.otilm.api.model.common.attribute.v3.content.BaseAttributeContentV3;
import com.otilm.api.model.common.attribute.v3.content.BooleanAttributeContentV3;
import com.otilm.api.model.common.attribute.v3.content.CodeBlockAttributeContentV3;
import com.otilm.api.model.common.attribute.v3.content.DateAttributeContentV3;
import com.otilm.api.model.common.attribute.v3.content.DateTimeAttributeContentV3;
import com.otilm.api.model.common.attribute.v3.content.FileAttributeContentV3;
import com.otilm.api.model.common.attribute.v3.content.FloatAttributeContentV3;
import com.otilm.api.model.common.attribute.v3.content.IntegerAttributeContentV3;
import com.otilm.api.model.common.attribute.v3.content.ObjectAttributeContentV3;
import com.otilm.api.model.common.attribute.v3.content.StringAttributeContentV3;
import com.otilm.api.model.common.attribute.v3.content.TextAttributeContentV3;
import com.otilm.api.model.common.attribute.v3.content.TimeAttributeContentV3;
import com.otilm.api.model.common.attribute.v3.mapping.ExtensionMappedField;
import com.otilm.api.model.common.attribute.v3.mapping.FieldMapping;
import com.otilm.api.model.common.attribute.v3.mapping.FieldType;
import com.otilm.api.model.common.attribute.v3.mapping.MappedField;
import com.otilm.api.model.common.attribute.v3.mapping.ObjectType;
import com.otilm.api.model.common.attribute.v3.mapping.RdnMappedField;
import com.otilm.api.model.common.attribute.v3.mapping.SanMappedField;
import com.otilm.api.model.common.attribute.v3.mapping.ValueSource;
import com.otilm.api.model.common.attribute.v3.mapping.ValueSourceType;
import com.otilm.api.model.common.error.ProblemCauseDto;
import com.otilm.api.model.core.auth.AttributeResource;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.certificate.CertificateDetail;
import com.otilm.api.model.core.certificate.CertificateState;
import com.otilm.api.model.core.certificate.CertificateValidationStatus;
import com.otilm.api.model.core.certificate.GeneralNameType;
import com.otilm.api.model.core.connector.ConnectorStatus;
import com.otilm.api.model.core.oid.ExtensionValueEncoding;
import com.otilm.api.model.core.oid.OidCategory;
import com.otilm.api.model.core.search.FilterFieldSource;
import com.otilm.api.model.core.search.SearchFieldDataByGroupDto;
import com.otilm.core.attribute.engine.AttributeContentPurpose;
import com.otilm.core.attribute.engine.AttributeEngine;
import com.otilm.core.attribute.engine.AttributeOperation;
import com.otilm.core.attribute.engine.AttributeVersionHelper;
import com.otilm.core.attribute.engine.records.ObjectAttributeContentInfo;
import com.otilm.core.dao.entity.AttributeContentItem;
import com.otilm.core.dao.entity.AttributeDefinition;
import com.otilm.core.dao.entity.AttributeRelation;
import com.otilm.core.dao.entity.AuthorityInstanceReference;
import com.otilm.core.dao.entity.CertificateContent;
import com.otilm.core.dao.entity.Connector;
import com.otilm.core.dao.entity.OwnerAssociation;
import com.otilm.core.dao.entity.RaProfile;
import com.otilm.core.dao.entity.X509CertificateEntity;
import com.otilm.core.dao.repository.AttributeContent2ObjectRepository;
import com.otilm.core.dao.repository.AttributeContentItemRepository;
import com.otilm.core.dao.repository.AttributeDefinitionRepository;
import com.otilm.core.dao.repository.AttributeRelationRepository;
import com.otilm.core.dao.repository.AuthorityInstanceReferenceRepository;
import com.otilm.core.dao.repository.CertificateContentRepository;
import com.otilm.core.dao.repository.CertificateRepository;
import com.otilm.core.dao.repository.ConnectorRepository;
import com.otilm.core.dao.repository.OwnerAssociationRepository;
import com.otilm.core.dao.repository.RaProfileRepository;
import com.otilm.core.exception.ValidationErrorWithProblemCause;
import com.otilm.core.oid.OidHandler;
import com.otilm.core.oid.OidRecord;
import com.otilm.core.security.authz.SecuredUUID;
import com.otilm.core.security.authz.SecurityResourceFilter;
import com.otilm.core.service.CertificateExternalService;
import com.otilm.core.util.BaseSpringBootTest;
import com.otilm.core.util.SecretEncodingVersion;
import com.otilm.core.util.SecretsUtil;
import com.otilm.core.util.SqlCapture;
import com.otilm.core.util.builders.DataAttributeV3Builder;
import com.otilm.core.util.builders.RequestAttributeV3Builder;
import jakarta.persistence.EntityManager;
import jakarta.persistence.EntityManagerFactory;
import jakarta.persistence.PersistenceContext;
import java.io.IOException;
import java.io.Serializable;
import java.security.cert.CertificateException;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.LocalTime;
import java.time.Month;
import java.time.ZonedDateTime;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.function.Supplier;
import java.util.function.UnaryOperator;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.hibernate.SessionFactory;
import org.hibernate.stat.Statistics;
import org.jetbrains.annotations.NotNull;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Named;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import org.springframework.transaction.support.TransactionTemplate;

import static com.otilm.core.util.builders.CertificateBuilder.aCertificate;
import static com.otilm.core.util.builders.DataAttributeV3Builder.aDataAttribute;
import static com.otilm.core.util.builders.RequestAttributeV3Builder.aCustomAttribute;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doAnswer;

class AttributeEngineITest extends BaseSpringBootTest {

    private static final String REGISTERED_EXTENSION_OID = "9.9.9.1";

    @Autowired
    private AttributeEngine attributeEngine;
    @Autowired
    private CertificateExternalService certificateService;
    @Autowired
    private CertificateRepository certificateRepository;
    @Autowired
    private CertificateContentRepository certificateContentRepository;
    @Autowired
    private RaProfileRepository raProfileRepository;
    @Autowired
    private ConnectorRepository connectorRepository;
    @Autowired
    private AuthorityInstanceReferenceRepository authorityInstanceReferenceRepository;
    @Autowired
    private OwnerAssociationRepository ownerAssociationRepository;
    @Autowired
    private AttributeDefinitionRepository attributeDefinitionRepository;
    @Autowired
    private AttributeRelationRepository attributeRelationRepository;
    @Autowired
    private AttributeContent2ObjectRepository attributeContent2ObjectRepository;
    @Autowired
    private AttributeContentItemRepository attributeContentItemRepository;
    @Autowired
    private PlatformTransactionManager transactionManager;
    @Autowired
    private EntityManagerFactory entityManagerFactory;
    @PersistenceContext
    private EntityManager entityManager;

    private Connector connectorAuthority;
    private Connector connectorDiscovery;
    private X509CertificateEntity certificate;
    private UUID authorityDiscoveryUuid;
    private UUID networkDiscoveryUuid;

    CustomAttributeV3 orderNoCustomAttribute;
    CustomAttributeV3 departmentCustomAttribute;
    CustomAttributeV3 expirationDateCustomAttribute;
    private MetadataAttributeV3 networkDiscoveryMeta;

    @BeforeEach
    void setUp() throws AttributeException, NotFoundException {
        connectorAuthority = new Connector();
        connectorAuthority.setName("EJBCAAuthorityConnector");
        connectorAuthority.setUrl("http://localhost:8080");
        connectorAuthority.setVersion(ConnectorVersion.V1);
        connectorAuthority.setStatus(ConnectorStatus.CONNECTED);
        connectorAuthority = connectorRepository.save(connectorAuthority);

        connectorDiscovery = new Connector();
        connectorDiscovery.setName("NetworkDiscoveryConnector");
        connectorDiscovery.setUrl("http://localhost:8081");
        connectorDiscovery.setVersion(ConnectorVersion.V1);
        connectorDiscovery.setStatus(ConnectorStatus.CONNECTED);
        connectorDiscovery = connectorRepository.save(connectorDiscovery);

        AuthorityInstanceReference authorityInstance = new AuthorityInstanceReference();
        authorityInstance.setName("testAuthorityInstance1");
        authorityInstance.setConnector(connectorAuthority);
        authorityInstance.setConnectorUuid(connectorAuthority.getUuid());
        authorityInstance.setKind("sample");
        authorityInstance.setAuthorityInstanceUuid("1l");
        authorityInstance = authorityInstanceReferenceRepository.save(authorityInstance);

        CertificateContent certificateContent = new CertificateContent();
        certificateContent.setContent("123456");
        certificateContent = certificateContentRepository.save(certificateContent);

        RaProfile raProfile = new RaProfile();
        raProfile.setName("Test RA profile");
        raProfile.setAuthorityInstanceReference(authorityInstance);
        raProfile = raProfileRepository.save(raProfile);

        certificate = aCertificate().build();
        certificate.setSubjectDn("testCertificate");
        certificate.setIssuerDn("testCercertificatetificate");
        certificate.setSerialNumber("123456789");
        certificate.setState(CertificateState.ISSUED);
        certificate.setValidationStatus(CertificateValidationStatus.VALID);
        certificate.setCertificateContent(certificateContent);
        certificate.setCertificateContentId(certificateContent.getId());
        certificate.setRaProfile(raProfile);
        certificate = certificateRepository.save(certificate);

        // Ensure OwnerAssociation is created and associated
        OwnerAssociation ownerAssociation = new OwnerAssociation();
        ownerAssociation.setOwnerUuid(UUID.randomUUID()); // Set a proper UUID
        ownerAssociation.setOwnerUsername("ownerName");
        ownerAssociation.setResource(Resource.CERTIFICATE);
        ownerAssociation.setObjectUuid(certificate.getUuid());
        ownerAssociation.setCertificate(certificate);
        ownerAssociation = ownerAssociationRepository.saveAndFlush(ownerAssociation);

        certificate.setOwner(ownerAssociation);
        certificateRepository.save(certificate);

        networkDiscoveryUuid = UUID.randomUUID();
        authorityDiscoveryUuid = UUID.randomUUID();

        loadMetadata();
        loadCustomAttributesData();
    }

    private static void ensureOidCached(OidCategory category, String oid, OidRecord oidRecord) {
        // Route through cacheOid so the copy-on-write contract holds and the derived RDN code
        // lookup is refreshed — mutating the map from getOidCache() directly bypasses both.
        OidHandler.cacheOid(category, oid, oidRecord);
    }

    @Test
    void testUpdateValidateResourceAttribute() {
        DataAttributeV3 resourceAttribute = new DataAttributeV3();
        resourceAttribute.setContentType(AttributeContentType.RESOURCE);
        resourceAttribute.setName("resource");
        resourceAttribute.setUuid(UUID.randomUUID().toString());
        DataAttributeProperties properties = new DataAttributeProperties();
        properties.setLabel("l");
        resourceAttribute.setProperties(properties);
        List<DataAttributeV3> attributes = List.of(resourceAttribute);
        UUID connectorUuid = connectorAuthority.getUuid();
        Assertions
                .assertThrows(AttributeException.class,
                        () -> attributeEngine.updateDataAttributeDefinitions(connectorUuid, null, attributes));
        properties.setResource(AttributeResource.AUTHORITY);
        Assertions
                .assertThrows(AttributeException.class,
                        () -> attributeEngine.updateDataAttributeDefinitions(connectorUuid, null, attributes));
        resourceAttribute.setAttributeCallback(new AttributeCallback());
        Assertions
                .assertDoesNotThrow(
                        () -> attributeEngine.updateDataAttributeDefinitions(connectorUuid, null, attributes));
    }

    @Test
    void testMetaContents() {
        var mappedMetadata = attributeEngine
                .getMappedMetadataContent(
                        ObjectAttributeContentInfo.builder(Resource.CERTIFICATE, certificate.getUuid()).build());
        Assertions.assertEquals(3, mappedMetadata.size());
    }

    @Test
    void testMetadataContentReplacement() throws AttributeException {

        networkDiscoveryMeta
                .setContent(List
                        .of(new StringAttributeContentV3("localhost:1443"),
                                new StringAttributeContentV3("localhost:2443"),
                                new StringAttributeContentV3("localhost:3443")));

        attributeEngine
                .updateMetadataAttribute(networkDiscoveryMeta,
                        ObjectAttributeContentInfo
                                .builder(Resource.CERTIFICATE, certificate.getUuid())
                                .connector(connectorDiscovery.getUuid())
                                .source(Resource.DISCOVERY, networkDiscoveryUuid)
                                .build());
        var mappedMetadata = attributeEngine
                .getMappedMetadataContent(
                        ObjectAttributeContentInfo.builder(Resource.CERTIFICATE, certificate.getUuid()).build());
        Optional<MetadataResponseDto> metadataResponseDto = mappedMetadata
                .stream()
                .filter(m -> m.getConnectorUuid().equals(connectorDiscovery.getUuid().toString()))
                .findFirst();
        Assertions.assertTrue(metadataResponseDto.isPresent());
        Assertions.assertEquals(4, metadataResponseDto.get().getItems().getFirst().getContent().size());

        networkDiscoveryMeta.getProperties().setOverwrite(true);
        List<BaseAttributeContentV3<?>> contentV3s = new ArrayList<>();
        contentV3s.add(new StringAttributeContentV3("TEST", "TEST"));
        networkDiscoveryMeta.setContent(contentV3s);
        attributeEngine
                .updateMetadataAttribute(networkDiscoveryMeta,
                        ObjectAttributeContentInfo
                                .builder(Resource.CERTIFICATE, certificate.getUuid())
                                .connector(connectorDiscovery.getUuid())
                                .source(Resource.DISCOVERY, networkDiscoveryUuid)
                                .build());
        mappedMetadata = attributeEngine
                .getMappedMetadataContent(
                        ObjectAttributeContentInfo.builder(Resource.CERTIFICATE, certificate.getUuid()).build());
        metadataResponseDto = mappedMetadata
                .stream()
                .filter(m -> m.getConnectorUuid().equals(connectorDiscovery.getUuid().toString()))
                .findFirst();
        Assertions.assertTrue(metadataResponseDto.isPresent());
        Assertions.assertEquals(3, mappedMetadata.size());
        Assertions.assertEquals(1, metadataResponseDto.get().getItems().getFirst().getContent().size());
        Assertions
                .assertEquals("TEST",
                        metadataResponseDto.get().getItems().getFirst().getContent().getFirst().getReference());
    }

    @Test
    void testAttributeContentValidation() {
        RequestAttributeV3 departmentAttributeDto = new RequestAttributeV3();
        departmentAttributeDto.setUuid(UUID.fromString(departmentCustomAttribute.getUuid()));
        departmentAttributeDto.setName(departmentCustomAttribute.getName());
        departmentAttributeDto.setContent(List.of(new StringAttributeContentV3("Sales")));

        RequestAttributeV3 expirationDateAttributeDto = new RequestAttributeV3();
        expirationDateAttributeDto.setUuid(UUID.fromString(expirationDateCustomAttribute.getUuid()));
        expirationDateAttributeDto.setName(expirationDateCustomAttribute.getName());
        expirationDateAttributeDto.setContent(List.of(new DateAttributeContentV3(LocalDate.now())));

        List<RequestAttribute> departmentAttributeDtoList = List.of(departmentAttributeDto);
        Assertions
                .assertThrows(ValidationException.class,
                        () -> attributeEngine
                                .validateCustomAttributesContent(Resource.CONNECTOR, departmentAttributeDtoList),
                        "Custom attribute content should not be updated to resource not assigned");
        List<RequestAttribute> departmentExpirationDateList = List
                .of(departmentAttributeDto, expirationDateAttributeDto);
        Assertions
                .assertThrows(ValidationException.class,
                        () -> attributeEngine
                                .validateCustomAttributesContent(Resource.CERTIFICATE, departmentExpirationDateList),
                        "Read-only attribute content should not be able to be changed");

        expirationDateAttributeDto.setContent(List.of(new IntegerAttributeContentV3(100)));
        Assertions
                .assertThrows(ValidationException.class,
                        () -> attributeEngine
                                .validateCustomAttributesContent(Resource.CERTIFICATE, departmentExpirationDateList),
                        "Mismatch between content types");

        expirationDateAttributeDto.setContent(List.of(new DateAttributeContentV3(LocalDate.EPOCH)));
        List<RequestAttribute> expirationDateAttributeDtoList = List.of(expirationDateAttributeDto);
        Assertions
                .assertThrows(ValidationException.class,
                        () -> attributeEngine
                                .validateCustomAttributesContent(Resource.CERTIFICATE, expirationDateAttributeDtoList),
                        "Missing content for required custom attribute");

        // the following should not throw any exception, we cannot update read-only attributes
        UUID certificateUuid = certificate.getUuid();
        Assertions
                .assertDoesNotThrow(
                        () -> attributeEngine
                                .updateObjectCustomAttributesContent(Resource.CERTIFICATE, certificateUuid,
                                        departmentExpirationDateList),
                        "Read-only attribute content should not be able to be changed");
    }

    @Test
    void testExtensibleListAttributeContentValidation() throws AttributeException {
        CustomAttributeV3 extensibleListAttribute = new CustomAttributeV3();
        extensibleListAttribute.setUuid(UUID.randomUUID().toString());
        extensibleListAttribute.setName("extensibleListAttribute");
        extensibleListAttribute.setType(AttributeType.CUSTOM);
        extensibleListAttribute.setContentType(AttributeContentType.STRING);

        CustomAttributeProperties customProps = new CustomAttributeProperties();
        customProps.setLabel("Strict List Attribute");
        customProps.setList(false);
        customProps.setExtensibleList(true);
        extensibleListAttribute.setProperties(customProps);

        Assertions
                .assertThrows(AttributeException.class, () -> attributeEngine
                        .updateCustomAttributeDefinition(extensibleListAttribute, List.of(Resource.CERTIFICATE)),
                        "Extensible list attribute should be a list attribute");

        customProps.setList(true);
        customProps.setExtensibleList(false);
        Assertions
                .assertDoesNotThrow(() -> attributeEngine
                        .updateCustomAttributeDefinition(extensibleListAttribute, List.of(Resource.CERTIFICATE)),
                        "Not extensible list attribute does not need to have content");

        extensibleListAttribute
                .setContent(List.of(new StringAttributeContentV3("data1"), new StringAttributeContentV3("data2")));
        attributeEngine.updateCustomAttributeDefinition(extensibleListAttribute, List.of(Resource.CERTIFICATE));

        RequestAttributeV3 strictListAttributeDto = new RequestAttributeV3();
        UUID definitionUuid = UUID.fromString(extensibleListAttribute.getUuid());
        strictListAttributeDto.setUuid(definitionUuid);
        String attributeName = extensibleListAttribute.getName();
        strictListAttributeDto.setName(attributeName);
        List<BaseAttributeContentV3<?>> invalidOption = List.of(new StringAttributeContentV3("InvalidOption"));
        strictListAttributeDto.setContent(invalidOption);

        UUID certificateUuid = certificate.getUuid();
        UUID finalDefinitionUuid2 = definitionUuid;
        SecurityResourceFilter attributeFilter = attributeEngine.loadCustomAttributesSecurityResourceFilter();
        Assertions
                .assertThrows(AttributeException.class,
                        () -> attributeEngine
                                .updateObjectCustomAttributeContent(Resource.CERTIFICATE, certificateUuid,
                                        finalDefinitionUuid2, attributeName, invalidOption, attributeFilter),
                        "Content not in predefined options should not be accepted for not extensible list attribute");

        List<AttributeContent> validContent = List.of(new StringAttributeContentV3("data1"));
        UUID finalDefinitionUuid = definitionUuid;
        Assertions
                .assertDoesNotThrow(
                        () -> attributeEngine
                                .updateObjectCustomAttributeContent(Resource.CERTIFICATE, certificateUuid,
                                        finalDefinitionUuid, attributeName, validContent,
                                        attributeEngine.loadCustomAttributesSecurityResourceFilter()),
                        "Valid content should be accepted for not extensible list attribute");

        List<AttributeContent> validContentV2 = List.of(new StringAttributeContentV2("data1"));
        UUID finalDefinitionUuid1 = definitionUuid;
        Assertions
                .assertDoesNotThrow(
                        () -> attributeEngine
                                .updateObjectCustomAttributeContent(Resource.CERTIFICATE, certificateUuid,
                                        finalDefinitionUuid1, attributeName, validContentV2,
                                        attributeEngine.loadCustomAttributesSecurityResourceFilter()),
                        "Valid content in v2 should be accepted for not extensible list attribute");

        extensibleListAttribute.setContentType(AttributeContentType.CODEBLOCK);
        CodeBlockAttributeContentV3 attributeContent = new CodeBlockAttributeContentV3();
        attributeContent.setContentType(AttributeContentType.CODEBLOCK);
        attributeContent.setData(new CodeBlockAttributeContentData(ProgrammingLanguageEnum.PYTHON, "abc"));
        extensibleListAttribute.setContent(List.of(attributeContent));
        extensibleListAttribute.setUuid(UUID.randomUUID().toString());
        attributeEngine.updateCustomAttributeDefinition(extensibleListAttribute, List.of(Resource.CERTIFICATE));

        definitionUuid = UUID.fromString(extensibleListAttribute.getUuid());
        strictListAttributeDto.setUuid(definitionUuid);
        strictListAttributeDto.setContent(List.of(attributeContent));
        UUID finalDefinitionUuid3 = definitionUuid;
        Assertions
                .assertDoesNotThrow(
                        () -> attributeEngine
                                .updateObjectCustomAttributeContent(Resource.CERTIFICATE, certificateUuid,
                                        finalDefinitionUuid3, attributeName, List.of(attributeContent),
                                        attributeEngine.loadCustomAttributesSecurityResourceFilter()),
                        "Valid code block content should be accepted for not extensible list attribute");

        customProps.setProtectionLevel(ProtectionLevel.ENCRYPTED);
        attributeEngine.updateCustomAttributeDefinition(extensibleListAttribute, List.of(Resource.CERTIFICATE));
        Assertions
                .assertDoesNotThrow(
                        () -> attributeEngine
                                .updateObjectCustomAttributeContent(Resource.CERTIFICATE, certificateUuid,
                                        finalDefinitionUuid3, attributeName, List.of(attributeContent),
                                        attributeEngine.loadCustomAttributesSecurityResourceFilter()),
                        "Valid code block content should be accepted for not extensible list attribute with encrypted protection level");

        DataAttributeV2 dataAttributeV2 = new DataAttributeV2();
        dataAttributeV2.setUuid(UUID.randomUUID().toString());
        dataAttributeV2.setName("dataAttributeV2");
        dataAttributeV2.setContentType(AttributeContentType.STRING);
        dataAttributeV2.setContent(List.of(new StringAttributeContentV2("data")));
        DataAttributeProperties dataProps = new DataAttributeProperties();
        dataProps.setLabel("Data Attribute V2");
        dataProps.setList(true);
        dataProps.setExtensibleList(false);
        dataProps.setReadOnly(false);
        dataAttributeV2.setProperties(dataProps);
        attributeEngine.updateDataAttributeDefinitions(null, null, List.of(dataAttributeV2));
        RequestAttributeV2 requestAttributeV2 = new RequestAttributeV2();
        requestAttributeV2.setUuid(UUID.fromString(dataAttributeV2.getUuid()));
        requestAttributeV2.setName(dataAttributeV2.getName());
        // For this test, BaseAttributeContentV2 is used instead of StringAttributeContentV2 because v2 is missing
        // discriminator, and therefore it will not be deserialized to StringAttributeContentV2 from JSON in request
        BaseAttributeContentV2<String> stringContentV2 = new BaseAttributeContentV2<>();
        stringContentV2.setReference("data");
        stringContentV2.setData("data");
        requestAttributeV2.setContent(List.of(stringContentV2));
        Assertions
                .assertDoesNotThrow(() -> attributeEngine
                        .updateObjectDataAttributesContent(
                                ObjectAttributeContentInfo.builder(Resource.CERTIFICATE, certificateUuid).build(),
                                List.of(requestAttributeV2)),
                        "Valid content should be accepted for not extensible list v2 attribute");

        dataProps.setList(false);
        attributeEngine.updateDataAttributeDefinitions(null, null, List.of(dataAttributeV2));
        stringContentV2.setData("data2");
        Assertions
                .assertDoesNotThrow(() -> attributeEngine
                        .updateObjectDataAttributesContent(
                                ObjectAttributeContentInfo.builder(Resource.CERTIFICATE, certificateUuid).build(),
                                List.of(requestAttributeV2)),
                        "Valid content should be accepted for not extensible list v2 attribute");

    }

    @Test
    void updateDataAttributeDefinitionsKeepsExtensibleListOptionsOnResponseButNotInStorage() throws AttributeException {
        // The connector-provided options must survive on the returned attribute (a listing endpoint
        // returns that same object and the UI needs them as suggestions), while the persisted
        // definition is stored without them. Covers both copyWithoutContent branches (v3 and v2).
        DataAttributeV3 v3 = new DataAttributeV3();
        v3.setUuid(UUID.randomUUID().toString());
        v3.setName("extensibleListV3");
        v3.setContentType(AttributeContentType.STRING);
        v3.setContent(List.of(new StringAttributeContentV3("team-a")));
        DataAttributeProperties p3 = new DataAttributeProperties();
        p3.setLabel("Extensible list v3");
        p3.setList(true);
        p3.setExtensibleList(true);
        p3.setReadOnly(false);
        v3.setProperties(p3);

        attributeEngine.updateDataAttributeDefinitions(null, null, List.of(v3));

        Assertions.assertNotNull(v3.getContent(), "v3 options must survive for the response");
        Assertions.assertEquals("team-a", ((StringAttributeContentV3) v3.getContent().get(0)).getData());
        AttributeDefinition def3 = attributeDefinitionRepository
                .findByConnectorUuidAndAttributeUuid(null, UUID.fromString(v3.getUuid()))
                .orElseThrow();
        Assertions.assertNull(def3.getDefinition().getContent(), "v3 definition must be stored without options");

        DataAttributeV2 v2 = new DataAttributeV2();
        v2.setUuid(UUID.randomUUID().toString());
        v2.setName("extensibleListV2");
        v2.setContentType(AttributeContentType.STRING);
        v2.setContent(List.of(new StringAttributeContentV2("team-b")));
        DataAttributeProperties p2 = new DataAttributeProperties();
        p2.setLabel("Extensible list v2");
        p2.setList(true);
        p2.setExtensibleList(true);
        p2.setReadOnly(false);
        v2.setProperties(p2);

        attributeEngine.updateDataAttributeDefinitions(null, null, List.of(v2));

        Assertions.assertNotNull(v2.getContent(), "v2 options must survive for the response");
        Assertions.assertEquals("team-b", ((StringAttributeContentV2) v2.getContent().get(0)).getData());
        AttributeDefinition def2 = attributeDefinitionRepository
                .findByConnectorUuidAndAttributeUuid(null, UUID.fromString(v2.getUuid()))
                .orElseThrow();
        Assertions.assertNull(def2.getDefinition().getContent(), "v2 definition must be stored without options");
    }

    @Test
    void updateDataAttributeDefinitionsFailsLoudOnUnsupportedVersionExtensibleList() {
        // Guard: an extensible-list attribute whose version has no copy support must fail loudly
        // rather than silently mutating the caller's attribute in place.
        DataAttributeV2 unsupported = new DataAttributeV2();
        unsupported.setUuid(UUID.randomUUID().toString());
        unsupported.setName("unsupportedVersionExtensible");
        unsupported.setContentType(AttributeContentType.STRING);
        unsupported.setContent(List.of(new StringAttributeContentV2("x")));
        unsupported.setVersion(99);
        DataAttributeProperties props = new DataAttributeProperties();
        props.setLabel("Unsupported version");
        props.setList(true);
        props.setExtensibleList(true);
        props.setReadOnly(false);
        unsupported.setProperties(props);

        Assertions
                .assertThrows(IllegalStateException.class,
                        () -> attributeEngine.updateDataAttributeDefinitions(null, null, List.of(unsupported)));
    }

    @Test
    void updateObjectDataAttributesContentAcceptsNullContentForNonRequiredAttribute() throws AttributeException {
        // Regression: a connector legitimately returning content=null for an optional attribute
        // used to NPE deep in createObjectAttributeContent (attributeContentItems.size() on null),
        // surfacing as HTTP 500 with a framework-internal message instead of a clean no-op.
        // validateAttributeContent already accepts null/empty equivalently for non-required
        // attributes; the iteration site must mirror that contract.
        DataAttributeV3 optionalAttribute = new DataAttributeV3();
        optionalAttribute.setUuid(UUID.randomUUID().toString());
        optionalAttribute.setName("optionalNullContentAttribute");
        optionalAttribute.setContentType(AttributeContentType.STRING);
        DataAttributeProperties props = new DataAttributeProperties();
        props.setLabel("Optional null-content attribute");
        props.setRequired(false);
        optionalAttribute.setProperties(props);
        attributeEngine.updateDataAttributeDefinitions(null, null, List.of(optionalAttribute));

        RequestAttributeV3 requestAttribute = new RequestAttributeV3();
        requestAttribute.setUuid(UUID.fromString(optionalAttribute.getUuid()));
        requestAttribute.setName(optionalAttribute.getName());
        requestAttribute.setContent(null);

        UUID certificateUuid = certificate.getUuid();
        Assertions
                .assertDoesNotThrow(() -> attributeEngine
                        .updateObjectDataAttributesContent(
                                ObjectAttributeContentInfo.builder(Resource.CERTIFICATE, certificateUuid).build(),
                                List.of(requestAttribute)),
                        "null content for a non-required attribute must be a no-op, not an NPE");
    }

    @Test
    void sendsNoDelete_whenCreatingDataAttributeContent() throws Exception {
        // given
        RequestAttributeV3 requestAttribute = registerDataAttributeWithValue("createOnlyAttribute");
        var info = ObjectAttributeContentInfo.builder(Resource.CERTIFICATE, certificate.getUuid()).build();

        // when
        List<String> statements = SqlCapture
                .during(() -> attributeEngine.createObjectDataAttributesContent(info, List.of(requestAttribute)))
                .statements();

        // then
        assertThat(statements).isNotEmpty().noneMatch(sql -> sql.startsWith("delete"));
    }

    @Test
    void returnsTheStoredContent_whenCreatingDataAttributeContent() throws Exception {
        // given
        RequestAttributeV3 requestAttribute = registerDataAttributeWithValue("createdAttribute");
        var info = ObjectAttributeContentInfo.builder(Resource.CERTIFICATE, certificate.getUuid()).build();

        // when
        List<ResponseAttribute> created = attributeEngine
                .createObjectDataAttributesContent(info, List.of(requestAttribute));

        // then
        assertThat(created).extracting(ResponseAttribute::getName).containsExactly(requestAttribute.getName());
        assertThat(attributeEngine.getObjectDataAttributesContent(info))
                .extracting(ResponseAttribute::getName)
                .containsExactly(requestAttribute.getName());
    }

    @ParameterizedTest
    @NullAndEmptySource
    void sendsNoSql_whenCreatingDataAttributeContentFromNoAttributes(List<RequestAttribute> noAttributes)
            throws Exception {
        // given
        var info = ObjectAttributeContentInfo.builder(Resource.CERTIFICATE, certificate.getUuid()).build();

        // when
        SqlCapture.Captured<List<ResponseAttribute>> captured = SqlCapture
                .during(() -> attributeEngine.createObjectDataAttributesContent(info, noAttributes));

        // then
        assertThat(captured.statements()).isEmpty();
        assertThat(captured.result()).isEmpty();
    }

    @Test
    void clearsTheStoredContent_whenUpdatingDataAttributeContentWithNoAttributes() throws Exception {
        // given
        RequestAttributeV3 requestAttribute = registerDataAttributeWithValue("clearedAttribute");
        var info = ObjectAttributeContentInfo.builder(Resource.CERTIFICATE, certificate.getUuid()).build();
        attributeEngine.updateObjectDataAttributesContent(info, List.of(requestAttribute));

        // when
        attributeEngine.updateObjectDataAttributesContent(info, List.of());

        // then
        assertThat(attributeEngine.getObjectDataAttributesContent(info)).isEmpty();
    }

    @Test
    void testGetDataAttributesByContent() throws AttributeException {
        DataAttributeV2 dataAttributeV2 = new DataAttributeV2();
        dataAttributeV2.setUuid(UUID.randomUUID().toString());
        dataAttributeV2.setName("name");
        DataAttributeProperties properties = new DataAttributeProperties();
        properties.setLabel("label");
        dataAttributeV2.setProperties(properties);
        dataAttributeV2.setContent(List.of(new StringAttributeContentV2("data")));
        dataAttributeV2.setContentType(AttributeContentType.STRING);
        attributeEngine.updateDataAttributeDefinitions(connectorAuthority.getUuid(), null, List.of(dataAttributeV2));

        DataAttributeV3 dataAttributeV3 = new DataAttributeV3();
        dataAttributeV3.setUuid(UUID.randomUUID().toString());
        dataAttributeV3.setName("name3");
        DataAttributeProperties properties3 = new DataAttributeProperties();
        properties3.setLabel("label3");
        dataAttributeV3.setProperties(properties3);
        dataAttributeV3.setContent(List.of(new StringAttributeContentV3("data3")));
        dataAttributeV3.setContentType(AttributeContentType.STRING);
        attributeEngine.updateDataAttributeDefinitions(connectorAuthority.getUuid(), null, List.of(dataAttributeV3));

        RequestAttributeV2 requestAttributeV2 = new RequestAttributeV2();
        requestAttributeV2.setUuid(UUID.fromString(dataAttributeV2.getUuid()));
        requestAttributeV2.setName(dataAttributeV2.getName());
        requestAttributeV2.setContent(List.of(new StringAttributeContentV2("data-request")));

        RequestAttributeV3 requestAttributeV3 = new RequestAttributeV3();
        requestAttributeV3.setUuid(UUID.fromString(dataAttributeV3.getUuid()));
        requestAttributeV3.setName(dataAttributeV3.getName());
        requestAttributeV3.setContent(List.of(new StringAttributeContentV3("data-request3")));

        List<DataAttribute> attributes = attributeEngine
                .getDataAttributesByContent(connectorAuthority.getUuid(),
                        List.of(requestAttributeV2, requestAttributeV3));
        Assertions.assertEquals(2, attributes.size());
        Assertions.assertEquals(dataAttributeV2.getUuid(), attributes.getFirst().getUuid());
        Assertions.assertEquals(requestAttributeV2.getContent(), attributes.getFirst().getContent());
        Assertions.assertEquals(dataAttributeV3.getUuid(), attributes.getLast().getUuid());
        Assertions.assertEquals(requestAttributeV3.getContent(), attributes.getLast().getContent());

        AttributeDefinition attributeDefinition = attributeDefinitionRepository
                .findByConnectorUuidAndAttributeUuid(connectorAuthority.getUuid(),
                        UUID.fromString(dataAttributeV2.getUuid()))
                .orElseThrow();
        Assertions
                .assertEquals(dataAttributeV2.getContent().getFirst().getData(),
                        ((List<AttributeContent>) attributeDefinition.getDefinition().getContent())
                                .getFirst()
                                .getData());

        AttributeDefinition attributeDefinition3 = attributeDefinitionRepository
                .findByConnectorUuidAndAttributeUuid(connectorAuthority.getUuid(),
                        UUID.fromString(dataAttributeV3.getUuid()))
                .orElseThrow();
        Assertions
                .assertEquals(dataAttributeV3.getContent().getFirst().getData(),
                        ((List<AttributeContent>) attributeDefinition3.getDefinition().getContent())
                                .getFirst()
                                .getData());
    }

    @Test
    void testGetCustomAttributesByResource() throws AttributeException {
        CustomAttributeProperties properties = expirationDateCustomAttribute.getProperties();
        properties.setProtectionLevel(ProtectionLevel.ENCRYPTED);
        attributeEngine.updateCustomAttributeDefinition(expirationDateCustomAttribute, List.of(Resource.CERTIFICATE));

        List<CustomAttribute> customAttributes = attributeEngine
                .getCustomAttributesByResource(Resource.CERTIFICATE, SecurityResourceFilter.create());
        Assertions.assertEquals(3, customAttributes.size());
        Assertions
                .assertTrue(customAttributes
                        .stream()
                        .anyMatch(attr -> attr.getUuid().equals(departmentCustomAttribute.getUuid())));
        Assertions
                .assertTrue(customAttributes
                        .stream()
                        .anyMatch(attr -> attr.getUuid().equals(orderNoCustomAttribute.getUuid())));
        Assertions
                .assertTrue(customAttributes
                        .stream()
                        .anyMatch(attr -> attr.getUuid().equals(expirationDateCustomAttribute.getUuid())));

        AttributeDefinition attributeDefinition = attributeDefinitionRepository
                .findByConnectorUuidAndAttributeUuid(null, UUID.fromString(expirationDateCustomAttribute.getUuid()))
                .orElseThrow();
        Assertions
                .assertNull(((List<AttributeContent>) attributeDefinition.getDefinition().getContent())
                        .getFirst()
                        .getData());
    }

    @Test
    void testGetResponseAttributesFromBaseAttributes() {
        DataAttributeV2 dataAttributeV2 = new DataAttributeV2();
        dataAttributeV2.setUuid(UUID.randomUUID().toString());
        dataAttributeV2.setName("name");
        DataAttributeProperties properties = new DataAttributeProperties();
        properties.setLabel("label");
        dataAttributeV2.setProperties(properties);
        dataAttributeV2.setContent(List.of(new StringAttributeContentV2("data")));
        dataAttributeV2.setContentType(AttributeContentType.STRING);
        List<ResponseAttribute> responseAttributes = AttributeEngine
                .getResponseAttributesFromBaseAttributes(List.of(departmentCustomAttribute, dataAttributeV2));
        Assertions.assertEquals(2, responseAttributes.size());
        Assertions.assertEquals(departmentCustomAttribute.getContent(), responseAttributes.getFirst().getContent());
        Assertions.assertEquals(dataAttributeV2.getContent(), responseAttributes.getLast().getContent());
        Assertions.assertEquals(dataAttributeV2.getProperties().getLabel(), responseAttributes.getLast().getLabel());
    }

    @Test
    void validateCodeBlockAttributeContent() throws AttributeException {
        DataAttributeV2 codeBlockData = new DataAttributeV2();
        codeBlockData.setContentType(AttributeContentType.CODEBLOCK);
        codeBlockData.setUuid(UUID.randomUUID().toString());
        codeBlockData.setName("testAttribute");
        codeBlockData.setType(AttributeType.DATA);

        DataAttributeProperties props = new DataAttributeProperties();
        props.setLabel("Test Label");
        props.setRequired(true);
        props.setReadOnly(false);
        props.setVisible(false);
        props.setList(false);
        codeBlockData.setProperties(props);
        UUID connectorUuid = connectorAuthority.getUuid();
        List<BaseAttribute> codeBlockDataList = List.of(codeBlockData);
        attributeEngine.updateDataAttributeDefinitions(connectorUuid, null, codeBlockDataList);

        RequestAttributeV2 requestAttribute = new RequestAttributeV2();
        requestAttribute.setUuid(UUID.fromString(codeBlockData.getUuid()));
        requestAttribute.setName(codeBlockData.getName());
        requestAttribute.setContentType(codeBlockData.getContentType());
        requestAttribute.setContent(List.of(new StringAttributeContentV2("bad content")));

        List<RequestAttribute> requestAttributeList = List.of(requestAttribute);
        Assertions
                .assertThrows(ValidationException.class, () -> attributeEngine
                        .validateUpdateDataAttributes(connectorUuid, null, codeBlockDataList, requestAttributeList));

        CodeBlockAttributeContentV2 attributeContent = new CodeBlockAttributeContentV2();
        attributeContent.setData(new CodeBlockAttributeContentData(null, ""));
        requestAttribute.setContent(List.of(attributeContent));
        Assertions
                .assertThrows(ValidationException.class, () -> attributeEngine
                        .validateUpdateDataAttributes(connectorUuid, null, codeBlockDataList, requestAttributeList));

        attributeContent.setData(new CodeBlockAttributeContentData(ProgrammingLanguageEnum.PYTHON, "abc"));
        requestAttribute.setContent(List.of(attributeContent));
        Assertions
                .assertDoesNotThrow(() -> attributeEngine
                        .validateUpdateDataAttributes(connectorUuid, null, codeBlockDataList, requestAttributeList));
    }

    @Test
    void testDeleteAllObjectAttributeContent() throws NotFoundException, CertificateException, IOException {
        attributeEngine.deleteObjectAttributeContent(Resource.CERTIFICATE, certificate.getUuid());
        CertificateDetail certificateDetailDto = certificateService
                .getCertificate(SecuredUUID.fromUUID(certificate.getUuid()));

        Assertions.assertTrue(certificateDetailDto.getMetadata().isEmpty());
        Assertions.assertTrue(certificateDetailDto.getCustomAttributes().isEmpty());
    }

    @Test
    void testDeleteObjectCustomAttributesContent()
            throws NotFoundException, CertificateException, IOException, AttributeException {
        RequestAttributeV3 departmentAttributeDto = new RequestAttributeV3();
        departmentAttributeDto.setUuid(UUID.fromString(departmentCustomAttribute.getUuid()));
        departmentAttributeDto.setName(departmentCustomAttribute.getName());
        departmentAttributeDto.setContent(List.of(new StringAttributeContentV3("Sales")));

        RequestAttributeV3 orderNoAttributeDto = new RequestAttributeV3();
        orderNoAttributeDto.setUuid(UUID.fromString(orderNoCustomAttribute.getUuid()));
        orderNoAttributeDto.setName(orderNoCustomAttribute.getName());
        orderNoAttributeDto.setContent(List.of(new FloatAttributeContentV3(555f)));
        attributeEngine
                .updateObjectCustomAttributesContent(Resource.CERTIFICATE, certificate.getUuid(),
                        List.of(departmentAttributeDto, orderNoAttributeDto));

        SecurityResourceFilter filter = new SecurityResourceFilter(List.of(departmentCustomAttribute.getUuid()),
                List.of(), true);
        attributeEngine.deleteObjectAllowedCustomAttributeContent(filter, Resource.CERTIFICATE, certificate.getUuid());
        CertificateDetail certificateDetailDto = certificateService
                .getCertificate(SecuredUUID.fromUUID(certificate.getUuid()));
        Assertions.assertEquals(1, certificateDetailDto.getCustomAttributes().size());
        Assertions
                .assertEquals(orderNoCustomAttribute.getUuid(),
                        certificateDetailDto.getCustomAttributes().getFirst().getUuid().toString());

        filter = new SecurityResourceFilter(List.of(),
                List.of(expirationDateCustomAttribute.getUuid(), orderNoCustomAttribute.getUuid()), false);
        attributeEngine.deleteObjectAllowedCustomAttributeContent(filter, Resource.CERTIFICATE, certificate.getUuid());
        certificateDetailDto = certificateService.getCertificate(SecuredUUID.fromUUID(certificate.getUuid()));
        Assertions.assertEquals(1, certificateDetailDto.getCustomAttributes().size());
        Assertions
                .assertEquals(orderNoCustomAttribute.getUuid(),
                        certificateDetailDto.getCustomAttributes().getFirst().getUuid().toString());
    }

    @Test
    void updateCustomAttributes_preservesInaccessibleContent_withExplicitFilter() throws Exception {
        // given
        String originalDepartment = "Sales";
        String updatedDepartment = "Engineering";
        float inaccessibleOrderNumber = 555f;
        var department = customAttributeRequest(departmentCustomAttribute,
                new StringAttributeContentV3(originalDepartment));
        var orderNumber = customAttributeRequest(orderNoCustomAttribute,
                new FloatAttributeContentV3(inaccessibleOrderNumber));
        attributeEngine
                .updateObjectCustomAttributesContent(Resource.CERTIFICATE, certificate.getUuid(),
                        List.of(department, orderNumber));
        var filter = new SecurityResourceFilter(List.of(departmentCustomAttribute.getUuid()), List.of(), true);
        var update = customAttributeRequest(departmentCustomAttribute, new StringAttributeContentV3(updatedDepartment));

        // when
        var visible = attributeEngine
                .updateObjectCustomAttributesContent(Resource.CERTIFICATE, certificate.getUuid(), List.of(update),
                        filter);

        // then
        assertThat(visible).singleElement().satisfies(attribute -> {
            List<AttributeContent> content = attribute.getContent();
            Object departmentName = content.getFirst().getData();
            assertThat(departmentName).isEqualTo(updatedDepartment);
        });
        var persisted = attributeEngine.getObjectCustomAttributesContent(Resource.CERTIFICATE, certificate.getUuid());
        assertThat(persisted)
                .hasSize(2)
                .filteredOn(attribute -> attribute.getName().equals(orderNoCustomAttribute.getName()))
                .singleElement()
                .satisfies(attribute -> {
                    assertThat(attribute.getName()).isEqualTo(orderNoCustomAttribute.getName());
                    List<AttributeContent> content = attribute.getContent();
                    Object persistedOrderNumber = content.getFirst().getData();
                    assertThat(persistedOrderNumber).isEqualTo(inaccessibleOrderNumber);
                });
    }

    @Test
    void loadCustomAttributePermissions_suspendsAmbientTransaction() {
        // given
        var permissionCallTransactions = new ArrayList<Boolean>();
        var allowed = new com.otilm.core.security.authz.opa.dto.OpaObjectAccessResult();
        allowed.setActionAllowedForGroupOfObjects(true);
        allowed.setAllowedObjects(List.of());
        allowed.setForbiddenObjects(List.of());
        doAnswer(invocation -> {
            permissionCallTransactions.add(TransactionSynchronizationManager.isActualTransactionActive());
            return allowed;
        }).when(opaClient).checkObjectAccess(any(), any(), any(), any());
        var transaction = new TransactionTemplate(transactionManager);

        // when
        transaction.executeWithoutResult(status -> {
            attributeEngine.loadCustomAttributesSecurityResourceFilter();
            assertThat(TransactionSynchronizationManager.isActualTransactionActive()).isTrue();
        });

        // then
        assertThat(permissionCallTransactions).containsExactly(false);
    }

    private static RequestAttributeV3 customAttributeRequest(CustomAttributeV3 definition,
            BaseAttributeContentV3<?> content) {
        return new RequestAttributeV3(UUID.fromString(definition.getUuid()), definition.getName(),
                definition.getContentType(), List.of(content));
    }

    @Test
    void testDeleteDefinitionAttributeContent() throws NotFoundException, CertificateException, IOException {
        attributeEngine
                .deleteAttributeDefinition(AttributeType.CUSTOM, UUID.fromString(departmentCustomAttribute.getUuid()));
        CertificateDetail certificateDetailDto = certificateService
                .getCertificate(SecuredUUID.fromUUID(certificate.getUuid()));

        Assertions.assertEquals(3, certificateDetailDto.getMetadata().size());
        Assertions.assertTrue(certificateDetailDto.getCustomAttributes().isEmpty());

        attributeEngine
                .deleteAttributeDefinition(AttributeType.META, connectorDiscovery.getUuid(),
                        UUID.fromString(networkDiscoveryMeta.getUuid()), networkDiscoveryMeta.getName());

        Assertions.assertFalse(certificateDetailDto.getMetadata().isEmpty());
        Assertions.assertTrue(certificateDetailDto.getCustomAttributes().isEmpty());

        certificateDetailDto = certificateService.getCertificate(SecuredUUID.fromUUID(certificate.getUuid()));
        Assertions.assertEquals(2, certificateDetailDto.getMetadata().size());
        Assertions.assertTrue(certificateDetailDto.getCustomAttributes().isEmpty());
    }

    private void loadCustomAttributesData() throws AttributeException, NotFoundException {
        departmentCustomAttribute = new CustomAttributeV3();
        departmentCustomAttribute.setUuid(UUID.randomUUID().toString());
        departmentCustomAttribute.setName("department");
        departmentCustomAttribute.setType(AttributeType.CUSTOM);
        departmentCustomAttribute.setContentType(AttributeContentType.STRING);

        CustomAttributeProperties customProps1 = new CustomAttributeProperties();
        customProps1.setLabel("Department");
        customProps1.setRequired(true);
        departmentCustomAttribute.setProperties(customProps1);

        orderNoCustomAttribute = new CustomAttributeV3();
        orderNoCustomAttribute.setUuid(UUID.randomUUID().toString());
        orderNoCustomAttribute.setName("order_no");
        orderNoCustomAttribute.setType(AttributeType.CUSTOM);
        orderNoCustomAttribute.setContentType(AttributeContentType.FLOAT);

        CustomAttributeProperties customProps2 = new CustomAttributeProperties();
        customProps2.setLabel("Order number");
        orderNoCustomAttribute.setProperties(customProps2);

        expirationDateCustomAttribute = new CustomAttributeV3();
        expirationDateCustomAttribute.setUuid(UUID.randomUUID().toString());
        expirationDateCustomAttribute.setName("expiration_date");
        expirationDateCustomAttribute.setType(AttributeType.CUSTOM);
        expirationDateCustomAttribute.setContentType(AttributeContentType.DATE);
        expirationDateCustomAttribute.setContent(List.of(new DateAttributeContentV3(LocalDate.EPOCH)));

        CustomAttributeProperties customProps3 = new CustomAttributeProperties();
        customProps3.setLabel("Expiration date");
        customProps3.setReadOnly(true);
        expirationDateCustomAttribute.setProperties(customProps3);

        attributeEngine.updateCustomAttributeDefinition(orderNoCustomAttribute, List.of(Resource.CERTIFICATE));
        attributeEngine
                .updateCustomAttributeDefinition(departmentCustomAttribute,
                        List.of(Resource.CERTIFICATE, Resource.AUTHORITY));
        attributeEngine.updateCustomAttributeDefinition(expirationDateCustomAttribute, List.of(Resource.CERTIFICATE));

        RequestAttributeV3 departmentAttributeDto = new RequestAttributeV3();
        departmentAttributeDto.setUuid(UUID.fromString(departmentCustomAttribute.getUuid()));
        departmentAttributeDto.setName(departmentCustomAttribute.getName());
        departmentAttributeDto.setContent(List.of(new StringAttributeContentV3("Sales")));
        attributeEngine
                .updateObjectCustomAttributesContent(Resource.CERTIFICATE, certificate.getUuid(),
                        List.of(departmentAttributeDto));
    }

    @Test
    void testDeleteConnectorAttributeDefinitionsContent() throws AttributeException, NotFoundException {
        // Create a DATA attribute definition for connectorDiscovery
        DataAttributeV3 dataAttribute = new DataAttributeV3();
        dataAttribute.setUuid(UUID.randomUUID().toString());
        dataAttribute.setName("data_attr");
        dataAttribute.setType(AttributeType.DATA);
        dataAttribute.setContentType(AttributeContentType.STRING);
        DataAttributeProperties dataProps = new DataAttributeProperties();
        dataProps.setLabel("Data Attr");
        dataAttribute.setProperties(dataProps);

        attributeEngine.updateDataAttributeDefinitions(connectorDiscovery.getUuid(), null, List.of(dataAttribute));

        // Create content for it
        RequestAttributeV3 requestAttribute = new RequestAttributeV3();
        requestAttribute.setUuid(UUID.fromString(dataAttribute.getUuid()));
        requestAttribute.setName(dataAttribute.getName());
        requestAttribute.setContent(List.of(new StringAttributeContentV3("data_value")));
        attributeEngine
                .updateObjectDataAttributesContent(ObjectAttributeContentInfo
                        .builder(Resource.CERTIFICATE, certificate.getUuid())
                        .connector(connectorDiscovery.getUuid())
                        .build(), List.of(requestAttribute));

        // Verify it exists
        Assertions
                .assertFalse(attributeDefinitionRepository
                        .findByTypeAndConnectorUuidAndAttributeUuidAndName(AttributeType.DATA,
                                connectorDiscovery.getUuid(), UUID.fromString(dataAttribute.getUuid()),
                                dataAttribute.getName())
                        .isEmpty());
        Assertions
                .assertFalse(attributeContent2ObjectRepository
                        .getObjectDataAttributesContentNoOperation(AttributeType.DATA, connectorDiscovery.getUuid(),
                                Resource.CERTIFICATE, certificate.getUuid(), null)
                        .isEmpty());

        // Delete connector attribute definitions content
        attributeEngine.deleteConnectorAttributeDefinitionsContent(connectorDiscovery.getUuid());

        // Verify it's gone
        Assertions
                .assertTrue(attributeDefinitionRepository
                        .findByTypeAndConnectorUuidAndAttributeUuidAndName(AttributeType.DATA,
                                connectorDiscovery.getUuid(), UUID.fromString(dataAttribute.getUuid()),
                                dataAttribute.getName())
                        .isEmpty());
        Assertions
                .assertTrue(attributeContent2ObjectRepository
                        .getObjectDataAttributesContentNoOperation(AttributeType.DATA, connectorDiscovery.getUuid(),
                                Resource.CERTIFICATE, certificate.getUuid(), null)
                        .isEmpty());
    }

    @Test
    void testDeleteConnectorAttributeDefinitionsContent_removesGroupDefinitions() throws AttributeException {
        GroupAttributeV3 groupAttribute = new GroupAttributeV3();
        groupAttribute.setUuid(UUID.randomUUID().toString());
        groupAttribute.setName("group_attr");
        AttributeCallback callback = new AttributeCallback();
        callback.setCallbackContext("/callback");
        callback.setCallbackMethod("GET");
        groupAttribute.setAttributeCallback(callback);

        attributeEngine.updateDataAttributeDefinitions(connectorDiscovery.getUuid(), null, List.of(groupAttribute));

        Assertions
                .assertTrue(attributeDefinitionRepository
                        .findByTypeAndConnectorUuidAndAttributeUuidAndName(AttributeType.GROUP,
                                connectorDiscovery.getUuid(), UUID.fromString(groupAttribute.getUuid()),
                                groupAttribute.getName())
                        .isPresent());

        attributeEngine.deleteConnectorAttributeDefinitionsContent(connectorDiscovery.getUuid());

        Assertions
                .assertTrue(
                        attributeDefinitionRepository
                                .findByTypeAndConnectorUuidAndAttributeUuidAndName(AttributeType.GROUP,
                                        connectorDiscovery.getUuid(), UUID.fromString(groupAttribute.getUuid()),
                                        groupAttribute.getName())
                                .isEmpty(),
                        "GROUP attribute definitions must be removed with the connector, otherwise deleting the connector violates fk_attribute_definition_connector");
    }

    @Test
    void testBulkDeleteObjectAttributeContent() throws AttributeException, NotFoundException {
        // Use existing certificate and create another one
        X509CertificateEntity certificate2 = aCertificate()
                .withFingerprint("fingerprint2")
                .withSubjectDn("CN=test2")
                .withIssuerDn("CN=test2")
                .withSerialNumber("2")
                .build();
        certificate2 = certificateRepository.save(certificate2);

        // Add some attributes to both
        RequestAttributeV3 departmentAttributeDto = new RequestAttributeV3();
        departmentAttributeDto.setUuid(UUID.fromString(departmentCustomAttribute.getUuid()));
        departmentAttributeDto.setName(departmentCustomAttribute.getName());
        departmentAttributeDto.setContent(List.of(new StringAttributeContentV3("Sales")));

        attributeEngine
                .updateObjectCustomAttributesContent(Resource.CERTIFICATE, certificate.getUuid(),
                        List.of(departmentAttributeDto));
        attributeEngine
                .updateObjectCustomAttributesContent(Resource.CERTIFICATE, certificate2.getUuid(),
                        List.of(departmentAttributeDto));

        // Verify content exists
        Assertions
                .assertFalse(attributeContent2ObjectRepository
                        .getObjectCustomAttributesContent(AttributeType.CUSTOM, Resource.CERTIFICATE,
                                certificate.getUuid(), null, null)
                        .isEmpty());
        Assertions
                .assertFalse(attributeContent2ObjectRepository
                        .getObjectCustomAttributesContent(AttributeType.CUSTOM, Resource.CERTIFICATE,
                                certificate2.getUuid(), null, null)
                        .isEmpty());

        // Bulk delete
        attributeEngine
                .bulkDeleteObjectAttributeContent(Resource.CERTIFICATE,
                        List.of(certificate.getUuid(), certificate2.getUuid()));

        // Verify content is gone
        Assertions
                .assertTrue(attributeContent2ObjectRepository
                        .getObjectCustomAttributesContent(AttributeType.CUSTOM, Resource.CERTIFICATE,
                                certificate.getUuid(), null, null)
                        .isEmpty());
        Assertions
                .assertTrue(attributeContent2ObjectRepository
                        .getObjectCustomAttributesContent(AttributeType.CUSTOM, Resource.CERTIFICATE,
                                certificate2.getUuid(), null, null)
                        .isEmpty());
    }

    @Test
    void testDeleteObjectAttributesContent() throws AttributeException, NotFoundException {
        // Create content for a data attribute
        DataAttributeV3 dataAttribute = new DataAttributeV3();
        dataAttribute.setUuid(UUID.randomUUID().toString());
        dataAttribute.setName("data_attr_del");
        dataAttribute.setType(AttributeType.DATA);
        dataAttribute.setContentType(AttributeContentType.STRING);
        DataAttributeProperties dataProps = new DataAttributeProperties();
        dataProps.setLabel("Data Attr Del");
        dataAttribute.setProperties(dataProps);

        attributeEngine.updateDataAttributeDefinitions(connectorDiscovery.getUuid(), null, List.of(dataAttribute));

        ObjectAttributeContentInfo contentInfo = ObjectAttributeContentInfo
                .builder(Resource.CERTIFICATE, certificate.getUuid())
                .connector(connectorDiscovery.getUuid())
                .build();
        RequestAttributeV3 requestAttribute = new RequestAttributeV3();
        requestAttribute.setUuid(UUID.fromString(dataAttribute.getUuid()));
        requestAttribute.setName(dataAttribute.getName());
        requestAttribute.setContent(List.of(new StringAttributeContentV3("data_value")));
        attributeEngine
                .updateObjectDataAttributesContent(ObjectAttributeContentInfo
                        .builder(Resource.CERTIFICATE, certificate.getUuid())
                        .connector(connectorDiscovery.getUuid())
                        .build(), List.of(requestAttribute));

        // Verify content exists
        Assertions
                .assertFalse(attributeContent2ObjectRepository
                        .getObjectDataAttributesContentNoOperation(AttributeType.DATA, connectorDiscovery.getUuid(),
                                Resource.CERTIFICATE, certificate.getUuid(), null)
                        .isEmpty());

        // Delete object attributes content
        attributeEngine.deleteObjectAttributesContent(AttributeType.DATA, contentInfo);

        // Verify content is gone
        Assertions
                .assertTrue(attributeContent2ObjectRepository
                        .getObjectDataAttributesContentNoOperation(AttributeType.DATA, connectorDiscovery.getUuid(),
                                Resource.CERTIFICATE, certificate.getUuid(), null)
                        .isEmpty());
    }

    @Test
    void testDeleteOperationObjectAttributesContent() throws AttributeException, NotFoundException {
        // Create content for a data attribute with operation
        DataAttributeV3 dataAttribute = new DataAttributeV3();
        dataAttribute.setUuid(UUID.randomUUID().toString());
        dataAttribute.setName("data_attr_op_purp");
        dataAttribute.setType(AttributeType.DATA);
        dataAttribute.setContentType(AttributeContentType.STRING);
        DataAttributeProperties dataProps = new DataAttributeProperties();
        dataProps.setLabel("Data Attr Op Purp");
        dataAttribute.setProperties(dataProps);

        String operation = "testOperation";
        String purpose = "testPurpose";
        attributeEngine.updateDataAttributeDefinitions(connectorDiscovery.getUuid(), operation, List.of(dataAttribute));

        ObjectAttributeContentInfo contentInfo = ObjectAttributeContentInfo
                .builder(Resource.CERTIFICATE, certificate.getUuid())
                .connector(connectorDiscovery.getUuid())
                .operation(operation)
                .purpose(purpose)
                .build();
        RequestAttributeV3 requestAttribute = new RequestAttributeV3();
        requestAttribute.setUuid(UUID.fromString(dataAttribute.getUuid()));
        requestAttribute.setName(dataAttribute.getName());
        requestAttribute.setContent(List.of(new StringAttributeContentV3("op_purp_value")));
        attributeEngine
                .updateObjectDataAttributesContent(ObjectAttributeContentInfo
                        .builder(Resource.CERTIFICATE, certificate.getUuid())
                        .connector(connectorDiscovery.getUuid())
                        .operation(operation)
                        .purpose(purpose)
                        .build(), List.of(requestAttribute));

        // Verify content exists
        Assertions
                .assertFalse(attributeContent2ObjectRepository
                        .getObjectDataAttributesContent(AttributeType.DATA, connectorDiscovery.getUuid(), operation,
                                purpose, Resource.CERTIFICATE, certificate.getUuid(), null)
                        .isEmpty());

        // Delete operation object attributes content with purpose
        attributeEngine.deleteOperationObjectAttributesContent(AttributeType.DATA, contentInfo);

        // Verify content is gone
        Assertions
                .assertTrue(attributeContent2ObjectRepository
                        .getObjectDataAttributesContent(AttributeType.DATA, connectorDiscovery.getUuid(), operation,
                                purpose, Resource.CERTIFICATE, certificate.getUuid(), null)
                        .isEmpty());
    }

    /**
     * Verifies that {@code getObjectCustomAttributesContent} correctly filters results when a non-null
     * {@code allowedDefinitionUuids} or {@code forbiddenDefinitionUuids} list is provided, and that passing
     * {@code null} for both returns all attributes.
     */
    @Test
    void testGetObjectCustomAttributesContentFiltering() throws AttributeException, NotFoundException {
        // Assign content to both department and orderNo custom attributes on the certificate.
        // (expirationDateCustomAttribute is read-only and already has content from setup, but its
        // content is assigned to Resource.CERTIFICATE via loadCustomAttributesData so all three
        // definitions are linked. We assign runtime content only to the two non-read-only ones.)
        RequestAttributeV3 dept = new RequestAttributeV3();
        dept.setUuid(UUID.fromString(departmentCustomAttribute.getUuid()));
        dept.setName(departmentCustomAttribute.getName());
        dept.setContent(List.of(new StringAttributeContentV3("Engineering")));

        RequestAttributeV3 orderNo = new RequestAttributeV3();
        orderNo.setUuid(UUID.fromString(orderNoCustomAttribute.getUuid()));
        orderNo.setName(orderNoCustomAttribute.getName());
        orderNo.setContent(List.of(new FloatAttributeContentV3(42f)));

        attributeEngine
                .updateObjectCustomAttributesContent(Resource.CERTIFICATE, certificate.getUuid(),
                        List.of(dept, orderNo));

        UUID deptUuid = UUID.fromString(departmentCustomAttribute.getUuid());
        UUID orderUuid = UUID.fromString(orderNoCustomAttribute.getUuid());

        // ── null / null → returns all stored attributes ──────────────────────
        var all = attributeContent2ObjectRepository
                .getObjectCustomAttributesContent(AttributeType.CUSTOM, Resource.CERTIFICATE, certificate.getUuid(),
                        null, null);
        Assertions.assertTrue(all.size() >= 2, "null/null filter must return all attributes (got " + all.size() + ")");

        // ── allowedDefinitionUuids = [dept] → only dept is returned ──────────
        var allowed = attributeContent2ObjectRepository
                .getObjectCustomAttributesContent(AttributeType.CUSTOM, Resource.CERTIFICATE, certificate.getUuid(),
                        List.of(deptUuid), null);
        Assertions.assertEquals(1, allowed.size(), "allow-list with only dept UUID must return exactly one attribute");
        Assertions
                .assertEquals(deptUuid, allowed.getFirst().uuid(), "the returned attribute must be the department one");

        // ── forbiddenDefinitionUuids = [dept] → dept is excluded ─────────────
        var forbidden = attributeContent2ObjectRepository
                .getObjectCustomAttributesContent(AttributeType.CUSTOM, Resource.CERTIFICATE, certificate.getUuid(),
                        null, List.of(deptUuid));
        boolean containsDept = forbidden.stream().anyMatch(c -> deptUuid.equals(c.uuid()));
        Assertions.assertFalse(containsDept, "deny-list must not return the department attribute");
        boolean containsOrderNo = forbidden.stream().anyMatch(c -> orderUuid.equals(c.uuid()));
        Assertions.assertTrue(containsOrderNo, "deny-list must still return the orderNo attribute");
    }

    @Test
    void testGetResponseAttributesFromRequestAttributes() {
        RequestAttributeV2 requestAttributeV2 = new RequestAttributeV2();
        requestAttributeV2.setContent(List.of(new DateAttributeContentV2(LocalDate.now())));
        RequestAttributeV3 requestAttributeV3 = new RequestAttributeV3();
        requestAttributeV3.setContent(List.of(new StringAttributeContentV3("STR")));
        List<ResponseAttribute> responseAttributes = AttributeEngine
                .getResponseAttributesFromRequestAttributes(List.of(requestAttributeV2, requestAttributeV3));
        Assertions.assertEquals(2, responseAttributes.size());
        Assertions.assertNotNull(responseAttributes.getFirst().getContent());
        Assertions.assertNotNull(responseAttributes.getLast().getContent());

    }

    @Test
    void testNotUpdatingAttributeDefinitionWhenLoading() {
        AttributeDefinition attributeDefinition = getAttributeDefinition("name", "label", AttributeType.CUSTOM,
                departmentCustomAttribute);
        LocalDateTime updatedAt = attributeDefinition.getUpdatedAt();

        AttributeRelation attributeRelation = new AttributeRelation();
        attributeRelation.setAttributeDefinition(attributeDefinition);
        attributeRelation.setResource(Resource.ACME_ACCOUNT);
        attributeRelationRepository.save(attributeRelation);

        attributeEngine.getCustomAttributesByResource(attributeRelation.getResource(), SecurityResourceFilter.create());
        attributeDefinition = attributeDefinitionRepository
                .findByAttributeUuid(attributeDefinition.getAttributeUuid())
                .get();
        Assertions
                .assertEquals(updatedAt.truncatedTo(ChronoUnit.MILLIS),
                        attributeDefinition.getUpdatedAt().truncatedTo(ChronoUnit.MILLIS));

        DataAttributeV2 dataAttribute = new DataAttributeV2();
        dataAttribute.setContentType(AttributeContentType.STRING);
        dataAttribute.setContent(List.of(new BaseAttributeContentV2<>("ref", "data")));
        AttributeDefinition attributeDataDefinition = getAttributeDefinition("nameData", "labelData",
                AttributeType.DATA, dataAttribute);
        LocalDateTime updatedAtData = attributeDataDefinition.getUpdatedAt();

        attributeEngine.getDataAttributeDefinition(null, attributeDataDefinition.getName());
        attributeDataDefinition = attributeDefinitionRepository
                .findByAttributeUuid(attributeDataDefinition.getAttributeUuid())
                .get();
        Assertions
                .assertEquals(updatedAtData.truncatedTo(ChronoUnit.MILLIS),
                        attributeDataDefinition.getUpdatedAt().truncatedTo(ChronoUnit.MILLIS));
    }

    @NotNull
    private AttributeDefinition getAttributeDefinition(String name, String label, AttributeType attributeType,
            BaseAttribute definition) {
        AttributeDefinition attributeDefinition = new AttributeDefinition();
        attributeDefinition.setName(name);
        attributeDefinition.setAttributeUuid(UUID.randomUUID());
        attributeDefinition.setLabel(label);
        attributeDefinition.setType(attributeType);
        attributeDefinition.setContentType(AttributeContentType.STRING);
        attributeDefinition.setDefinition(definition);
        attributeDefinitionRepository.save(attributeDefinition);
        return attributeDefinition;
    }

    private void loadMetadata() throws AttributeException {
        networkDiscoveryMeta = new MetadataAttributeV3();
        networkDiscoveryMeta.setName("discoverySource");
        networkDiscoveryMeta.setUuid("000043aa-6022-11ed-9b6a-0242ac120002");
        networkDiscoveryMeta.setContentType(AttributeContentType.STRING);
        networkDiscoveryMeta.setType(AttributeType.META);
        networkDiscoveryMeta.setDescription("Source from where the certificate is discovered");
        MetadataAttributeProperties metaProps1 = new MetadataAttributeProperties();
        metaProps1.setLabel("Discovery Source");
        metaProps1.setVisible(true);
        metaProps1.setGlobal(true);
        networkDiscoveryMeta.setProperties(metaProps1);
        networkDiscoveryMeta.setContent(List.of(new StringAttributeContentV3("localhost:0443")));
        attributeEngine
                .updateMetadataAttribute(networkDiscoveryMeta,
                        ObjectAttributeContentInfo
                                .builder(Resource.CERTIFICATE, certificate.getUuid())
                                .connector(connectorDiscovery.getUuid())
                                .source(Resource.DISCOVERY, networkDiscoveryUuid)
                                .build());

        MetadataAttributeV2 authorityDiscoveryMeta = new MetadataAttributeV2();
        authorityDiscoveryMeta.setName("username");
        authorityDiscoveryMeta.setUuid("df2fbaa2-60fd-11ed-9b6a-0242ac120002");
        authorityDiscoveryMeta.setContentType(AttributeContentType.STRING);
        authorityDiscoveryMeta.setType(AttributeType.META);
        authorityDiscoveryMeta.setDescription("Username of certificate");
        MetadataAttributeProperties metaProps2 = new MetadataAttributeProperties();
        metaProps2.setLabel("Username");
        metaProps2.setVisible(true);
        authorityDiscoveryMeta.setProperties(metaProps2);
        authorityDiscoveryMeta.setContent(List.of(new StringAttributeContentV2("tst-username")));
        attributeEngine
                .updateMetadataAttribute(authorityDiscoveryMeta,
                        ObjectAttributeContentInfo
                                .builder(Resource.CERTIFICATE, certificate.getUuid())
                                .connector(connectorAuthority.getUuid())
                                .source(Resource.DISCOVERY, authorityDiscoveryUuid)
                                .build());

        MetadataAttributeV2 authorityIssueMeta = new MetadataAttributeV2();
        authorityIssueMeta.setUuid("b42ab690-60fd-11ed-9b6a-0242ac120002");
        authorityIssueMeta.setName("ejbcaUsername");
        authorityIssueMeta.setDescription("EJBCA Username");
        authorityIssueMeta.setType(AttributeType.META);
        authorityIssueMeta.setContentType(AttributeContentType.STRING);
        authorityIssueMeta.setContent(List.of(new StringAttributeContentV2("tst-ejbcaUsername==")));
        MetadataAttributeProperties metaProps3 = new MetadataAttributeProperties();
        metaProps3.setVisible(true);
        metaProps3.setLabel("EJBCA Username");
        authorityIssueMeta.setProperties(metaProps3);
        attributeEngine
                .updateMetadataAttribute(authorityIssueMeta,
                        ObjectAttributeContentInfo
                                .builder(Resource.CERTIFICATE, certificate.getUuid())
                                .connector(connectorAuthority.getUuid())
                                .build());
    }

    @Test
    void updateMetadataAttributeDefinition_doesNotMutateCallerContent() throws AttributeException {
        // Arrange
        MetadataAttributeV3 metadataAttribute = new MetadataAttributeV3();
        metadataAttribute.setUuid(UUID.randomUUID().toString());
        metadataAttribute.setName("copyFixMeta");
        metadataAttribute.setType(AttributeType.META);
        metadataAttribute.setContentType(AttributeContentType.STRING);
        MetadataAttributeProperties props = new MetadataAttributeProperties();
        props.setLabel("Copy Fix Meta");
        props.setVisible(true);
        metadataAttribute.setProperties(props);
        metadataAttribute.setContent(List.of(new StringAttributeContentV3("replay-value")));

        // Act
        AttributeDefinition attributeDefinition = attributeEngine
                .updateMetadataAttributeDefinition(metadataAttribute, connectorAuthority.getUuid());

        // Assert: the caller's object must keep its content for later use (e.g. register->issue replay)
        Assertions.assertEquals(1, metadataAttribute.getContent().size());
        Assertions
                .assertEquals("replay-value",
                        ((StringAttributeContentV3) metadataAttribute.getContent().getFirst()).getData());

        // Assert: the persisted definition must not carry content
        MetadataAttributeV3 storedDefinition = (MetadataAttributeV3) attributeDefinition.getDefinition();
        Assertions.assertTrue(storedDefinition.getContent().isEmpty());

        // Assert: reloading from the DB confirms the stripped copy (not the mutated caller object) was actually flushed
        AttributeDefinition reloaded = attributeDefinitionRepository
                .findByAttributeUuid(attributeDefinition.getAttributeUuid())
                .orElseThrow();
        MetadataAttributeV3 reloadedDefinition = (MetadataAttributeV3) reloaded.getDefinition();
        Assertions.assertTrue(reloadedDefinition.getContent().isEmpty());
    }

    @Test
    void updateMetadataAttributeDefinition_skipsUpdateWhenUnchangedButPersistsOnChange() {
        // given: a metadata definition already registered in its own committed transaction
        UUID attributeUuid = UUID.randomUUID();
        inNewTransaction(() -> updateMetadata(attributeUuid, "Skip Fix Meta"));

        Statistics statistics = entityManagerFactory.unwrap(SessionFactory.class).getStatistics();
        boolean statisticsWereEnabled = statistics.isStatisticsEnabled();
        statistics.setStatisticsEnabled(true);
        try {
            // when: the identical definition is resubmitted in a fresh transaction that forces a flush
            statistics.clear();
            inNewTransaction(() -> {
                updateMetadata(attributeUuid, "Skip Fix Meta");
                entityManager.flush(); // a still-dirty definition would emit its UPDATE here
            });

            // then: no UPDATE is issued for the unchanged definition row
            assertThat(attributeDefinitionUpdateCount(statistics))
                    .as("resubmitting an identical metadata definition must not issue a redundant UPDATE (issue #1819)")
                    .isZero();

            // when: the label changes and the definition is resubmitted
            statistics.clear();
            inNewTransaction(() -> {
                updateMetadata(attributeUuid, "Skip Fix Meta (changed)");
                entityManager.flush();
            });

            // then: exactly one UPDATE hits the definition row and the change is really in the database,
            // proving the skip is not swallowing genuine updates
            assertThat(attributeDefinitionUpdateCount(statistics))
                    .as("changing the label must persist an UPDATE on the definition row")
                    .isEqualTo(1);
            AttributeDefinition reloaded = attributeDefinitionRepository
                    .findByAttributeUuid(attributeUuid)
                    .orElseThrow();
            assertThat(reloaded.getLabel()).isEqualTo("Skip Fix Meta (changed)");
        } finally {
            statistics.setStatisticsEnabled(statisticsWereEnabled);
        }
    }

    @Test
    void updateMetadataAttributeDefinition_persistsChangeAfterUnchangedResubmitInSameTransaction() {
        // given: a metadata definition already registered in its own committed transaction
        UUID attributeUuid = UUID.randomUUID();
        inNewTransaction(() -> updateMetadata(attributeUuid, "Same Tx Meta"));

        // when: a single transaction (single persistence context) resubmits the definition unchanged
        // and then submits a genuine change to the same managed entity
        inNewTransaction(() -> {
            updateMetadata(attributeUuid, "Same Tx Meta");
            updateMetadata(attributeUuid, "Same Tx Meta (changed)");
        });

        // then: the later change survives the earlier unchanged-skip within the same persistence context
        AttributeDefinition reloaded = inNewTransaction(
                () -> attributeDefinitionRepository.findByAttributeUuid(attributeUuid).orElseThrow());
        assertThat(reloaded.getLabel())
                .as("a change following an unchanged resubmit in the same transaction must not be dropped at flush")
                .isEqualTo("Same Tx Meta (changed)");
    }

    private static long attributeDefinitionUpdateCount(Statistics statistics) {
        return statistics.getEntityStatistics(AttributeDefinition.class.getName()).getUpdateCount();
    }

    private void updateMetadata(UUID attributeUuid, String label) {
        MetadataAttributeV3 metadataAttribute = new MetadataAttributeV3();
        metadataAttribute.setUuid(attributeUuid.toString());
        metadataAttribute.setName("skipFixMeta");
        metadataAttribute.setType(AttributeType.META);
        metadataAttribute.setContentType(AttributeContentType.STRING);
        MetadataAttributeProperties props = new MetadataAttributeProperties();
        props.setLabel(label);
        props.setVisible(true);
        metadataAttribute.setProperties(props);
        metadataAttribute.setContent(List.of(new StringAttributeContentV3("skip-value")));
        try {
            attributeEngine.updateMetadataAttributeDefinition(metadataAttribute, connectorAuthority.getUuid());
        } catch (AttributeException e) {
            throw new IllegalStateException(e);
        }
    }

    private void inNewTransaction(Runnable work) {
        TransactionTemplate template = new TransactionTemplate(transactionManager);
        template.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
        template.executeWithoutResult(status -> work.run());
    }

    private <T> T inNewTransaction(Supplier<T> work) {
        TransactionTemplate template = new TransactionTemplate(transactionManager);
        template.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
        return template.execute(status -> work.get());
    }

    @Test
    void updateMetadataAttribute_encryptedProtectionLevelStoresContentEncryptedAtRest() throws AttributeException {
        MetadataAttributeV3 metadataAttribute = new MetadataAttributeV3();
        metadataAttribute.setUuid(UUID.randomUUID().toString());
        metadataAttribute.setName("encryptedMeta");
        metadataAttribute.setType(AttributeType.META);
        metadataAttribute.setContentType(AttributeContentType.STRING);
        MetadataAttributeProperties props = new MetadataAttributeProperties();
        props.setLabel("Encrypted Meta");
        props.setVisible(true);
        props.setProtectionLevel(ProtectionLevel.ENCRYPTED);
        metadataAttribute.setProperties(props);
        metadataAttribute.setContent(List.of(new StringAttributeContentV3("sensitive-meta-value")));

        ObjectAttributeContentInfo contentInfo = ObjectAttributeContentInfo
                .builder(Resource.CERTIFICATE, certificate.getUuid())
                .connector(connectorAuthority.getUuid())
                .build();
        attributeEngine.updateMetadataAttribute(metadataAttribute, contentInfo);

        AttributeDefinition definition = attributeDefinitionRepository
                .findByConnectorUuidAndAttributeUuid(connectorAuthority.getUuid(),
                        UUID.fromString(metadataAttribute.getUuid()))
                .orElseThrow();
        Assertions
                .assertEquals(ProtectionLevel.ENCRYPTED, definition.getProtectionLevel(),
                        "declared metadata protection level must be persisted on the definition");

        AttributeContentItem contentItem = attributeContentItemRepository
                .findByAttributeDefinitionUuid(definition.getUuid())
                .getFirst();
        Assertions
                .assertNotNull(contentItem.getEncryptedData(),
                        "metadata content declared ENCRYPTED must be encrypted at rest");
        Assertions
                .assertNull(contentItem.getJson().getData(),
                        "stored json must be the encrypted-content placeholder, not plaintext");

        MetadataAttribute readAttribute = attributeEngine
                .getMetadataAttributesDefinitionContent(contentInfo)
                .stream()
                .filter(a -> a.getName().equals(metadataAttribute.getName()))
                .findFirst()
                .orElseThrow();
        List<AttributeContent> readContent = readAttribute.getContent();
        Assertions
                .assertEquals("sensitive-meta-value", readContent.getFirst().getData(),
                        "definition content read must return the decrypted value");

        var mappedItem = attributeEngine
                .getMappedMetadataContent(contentInfo)
                .stream()
                .flatMap(dto -> dto.getItems().stream())
                .filter(item -> item.getName().equals(metadataAttribute.getName()))
                .findFirst()
                .orElseThrow();
        Assertions
                .assertEquals("sensitive-meta-value", mappedItem.getContent().getFirst().getData(),
                        "mapped metadata read must return the decrypted value");
    }

    @Test
    void updateMetadataAttributeDefinition_encryptsExistingContentOnProtectionLevelUpgrade() throws AttributeException {
        // given: metadata registered without protection — plaintext content at rest (the legacy state)
        MetadataAttributeV3 metadataAttribute = new MetadataAttributeV3();
        metadataAttribute.setUuid(UUID.randomUUID().toString());
        metadataAttribute.setName("upgradedMeta");
        metadataAttribute.setType(AttributeType.META);
        metadataAttribute.setContentType(AttributeContentType.STRING);
        MetadataAttributeProperties props = new MetadataAttributeProperties();
        props.setLabel("Upgraded Meta");
        props.setVisible(true);
        // an explicitly null declared level must be treated as NONE
        props.setProtectionLevel(null);
        metadataAttribute.setProperties(props);
        metadataAttribute.setContent(List.of(new StringAttributeContentV3("previously-plaintext")));

        ObjectAttributeContentInfo contentInfo = ObjectAttributeContentInfo
                .builder(Resource.CERTIFICATE, certificate.getUuid())
                .connector(connectorAuthority.getUuid())
                .build();
        attributeEngine.updateMetadataAttribute(metadataAttribute, contentInfo);

        AttributeDefinition definition = attributeDefinitionRepository
                .findByConnectorUuidAndAttributeUuid(connectorAuthority.getUuid(),
                        UUID.fromString(metadataAttribute.getUuid()))
                .orElseThrow();
        Assertions
                .assertEquals(ProtectionLevel.NONE,
                        ((MetadataAttribute) definition.getDefinition()).getProperties().getProtectionLevel(),
                        "persisted definition must carry the normalized protection level, not the declared null");
        AttributeContentItem plaintextItem = attributeContentItemRepository
                .findByAttributeDefinitionUuid(definition.getUuid())
                .getFirst();
        Assertions.assertNull(plaintextItem.getEncryptedData());
        Assertions.assertEquals("previously-plaintext", plaintextItem.getJson().getData());

        // when: the connector re-registers the same metadata now declaring ENCRYPTED
        props.setProtectionLevel(ProtectionLevel.ENCRYPTED);
        attributeEngine.updateMetadataAttributeDefinition(metadataAttribute, connectorAuthority.getUuid());

        // then: the definition carries the new level and already-stored plaintext is encrypted
        definition = attributeDefinitionRepository
                .findByConnectorUuidAndAttributeUuid(connectorAuthority.getUuid(),
                        UUID.fromString(metadataAttribute.getUuid()))
                .orElseThrow();
        Assertions.assertEquals(ProtectionLevel.ENCRYPTED, definition.getProtectionLevel());
        AttributeContentItem healedItem = attributeContentItemRepository
                .findByAttributeDefinitionUuid(definition.getUuid())
                .getFirst();
        Assertions
                .assertNotNull(healedItem.getEncryptedData(),
                        "already-stored plaintext must be encrypted on protection-level upgrade");
        Assertions
                .assertNull(healedItem.getJson().getData(),
                        "plaintext json must be replaced by the encrypted-content placeholder");

        // and: the value still reads back decrypted
        MetadataAttribute readAttribute = attributeEngine
                .getMetadataAttributesDefinitionContent(contentInfo)
                .stream()
                .filter(a -> a.getName().equals(metadataAttribute.getName()))
                .findFirst()
                .orElseThrow();
        List<AttributeContent> readContent = readAttribute.getContent();
        Assertions.assertEquals("previously-plaintext", readContent.getFirst().getData());
    }

    @Test
    void updateMetadataAttributeDefinition_encryptsExistingContentWithVersionAwarePlaceholderForV2()
            throws AttributeException {
        // given: a version 2 metadata attribute registered without protection — plaintext at rest
        MetadataAttributeV2 metadataAttribute = new MetadataAttributeV2();
        metadataAttribute.setUuid(UUID.randomUUID().toString());
        metadataAttribute.setName("upgradedMetaV2");
        metadataAttribute.setType(AttributeType.META);
        metadataAttribute.setContentType(AttributeContentType.STRING);
        MetadataAttributeProperties props = new MetadataAttributeProperties();
        props.setLabel("Upgraded Meta V2");
        props.setVisible(true);
        metadataAttribute.setProperties(props);
        metadataAttribute.setContent(List.of(new StringAttributeContentV2("v2-plaintext")));

        ObjectAttributeContentInfo contentInfo = ObjectAttributeContentInfo
                .builder(Resource.CERTIFICATE, certificate.getUuid())
                .connector(connectorAuthority.getUuid())
                .build();
        attributeEngine.updateMetadataAttribute(metadataAttribute, contentInfo);

        // when: the connector re-registers the same metadata declaring ENCRYPTED
        props.setProtectionLevel(ProtectionLevel.ENCRYPTED);
        attributeEngine.updateMetadataAttributeDefinition(metadataAttribute, connectorAuthority.getUuid());

        // then: the placeholder matches the definition version instead of being hard-coded to v3
        AttributeDefinition definition = attributeDefinitionRepository
                .findByConnectorUuidAndAttributeUuid(connectorAuthority.getUuid(),
                        UUID.fromString(metadataAttribute.getUuid()))
                .orElseThrow();
        AttributeContentItem healedItem = attributeContentItemRepository
                .findByAttributeDefinitionUuid(definition.getUuid())
                .getFirst();
        Assertions.assertNotNull(healedItem.getEncryptedData());
        Assertions
                .assertInstanceOf(BaseAttributeContentV2.class, healedItem.getJson(),
                        "encrypted-content placeholder of a v2 definition must be a v2 content item");
        Assertions.assertNull(healedItem.getJson().getData());

        // and: the value still reads back decrypted
        MetadataAttribute readAttribute = attributeEngine
                .getMetadataAttributesDefinitionContent(contentInfo)
                .stream()
                .filter(a -> a.getName().equals(metadataAttribute.getName()))
                .findFirst()
                .orElseThrow();
        List<AttributeContent> readContent = readAttribute.getContent();
        Assertions.assertEquals("v2-plaintext", readContent.getFirst().getData());
    }

    @Test
    void updateMetadataAttributeDefinition_decryptsExistingContentOnProtectionLevelDowngrade()
            throws AttributeException {
        // given: metadata registered as ENCRYPTED with stored content
        MetadataAttributeV3 metadataAttribute = new MetadataAttributeV3();
        metadataAttribute.setUuid(UUID.randomUUID().toString());
        metadataAttribute.setName("downgradedMeta");
        metadataAttribute.setType(AttributeType.META);
        metadataAttribute.setContentType(AttributeContentType.STRING);
        MetadataAttributeProperties props = new MetadataAttributeProperties();
        props.setLabel("Downgraded Meta");
        props.setVisible(true);
        props.setProtectionLevel(ProtectionLevel.ENCRYPTED);
        metadataAttribute.setProperties(props);
        metadataAttribute.setContent(List.of(new StringAttributeContentV3("protected-then-plain")));

        ObjectAttributeContentInfo contentInfo = ObjectAttributeContentInfo
                .builder(Resource.CERTIFICATE, certificate.getUuid())
                .connector(connectorAuthority.getUuid())
                .build();
        attributeEngine.updateMetadataAttribute(metadataAttribute, contentInfo);

        // when: the connector re-registers the same metadata declaring NONE
        props.setProtectionLevel(ProtectionLevel.NONE);
        attributeEngine.updateMetadataAttributeDefinition(metadataAttribute, connectorAuthority.getUuid());

        // then: the definition carries the new level and stored content is decrypted in place
        AttributeDefinition definition = attributeDefinitionRepository
                .findByConnectorUuidAndAttributeUuid(connectorAuthority.getUuid(),
                        UUID.fromString(metadataAttribute.getUuid()))
                .orElseThrow();
        Assertions.assertEquals(ProtectionLevel.NONE, definition.getProtectionLevel());
        AttributeContentItem downgradedItem = attributeContentItemRepository
                .findByAttributeDefinitionUuid(definition.getUuid())
                .getFirst();
        Assertions
                .assertNull(downgradedItem.getEncryptedData(),
                        "ciphertext must be cleared on protection-level downgrade");
        Assertions
                .assertEquals("protected-then-plain", downgradedItem.getJson().getData(),
                        "stored json must hold the decrypted value");

        // and: the value still reads back
        MetadataAttribute readAttribute = attributeEngine
                .getMetadataAttributesDefinitionContent(contentInfo)
                .stream()
                .filter(a -> a.getName().equals(metadataAttribute.getName()))
                .findFirst()
                .orElseThrow();
        List<AttributeContent> readContent = readAttribute.getContent();
        Assertions.assertEquals("protected-then-plain", readContent.getFirst().getData());
    }

    @Test
    void updateMetadataAttribute_deduplicatesRepeatedEncryptedContent() throws AttributeException {
        MetadataAttributeV3 metadataAttribute = new MetadataAttributeV3();
        metadataAttribute.setUuid(UUID.randomUUID().toString());
        metadataAttribute.setName("dedupEncryptedMeta");
        metadataAttribute.setType(AttributeType.META);
        metadataAttribute.setContentType(AttributeContentType.STRING);
        MetadataAttributeProperties props = new MetadataAttributeProperties();
        props.setLabel("Dedup Encrypted Meta");
        props.setVisible(true);
        props.setProtectionLevel(ProtectionLevel.ENCRYPTED);
        metadataAttribute.setProperties(props);
        metadataAttribute.setContent(List.of(new StringAttributeContentV3("same-encrypted-value")));

        // the same encrypted metadata registered repeatedly for the same object must not accumulate rows
        ObjectAttributeContentInfo contentInfo = ObjectAttributeContentInfo
                .builder(Resource.CERTIFICATE, certificate.getUuid())
                .connector(connectorAuthority.getUuid())
                .build();
        attributeEngine.updateMetadataAttribute(metadataAttribute, contentInfo);
        attributeEngine.updateMetadataAttribute(metadataAttribute, contentInfo);

        AttributeDefinition definition = attributeDefinitionRepository
                .findByConnectorUuidAndAttributeUuid(connectorAuthority.getUuid(),
                        UUID.fromString(metadataAttribute.getUuid()))
                .orElseThrow();
        Assertions
                .assertEquals(1,
                        attributeContentItemRepository.findByAttributeDefinitionUuid(definition.getUuid()).size(),
                        "re-registering identical encrypted content must reuse the existing content item");

        // different content must still create a second item
        metadataAttribute.setContent(List.of(new StringAttributeContentV3("different-encrypted-value")));
        attributeEngine.updateMetadataAttribute(metadataAttribute, contentInfo);
        Assertions
                .assertEquals(2,
                        attributeContentItemRepository.findByAttributeDefinitionUuid(definition.getUuid()).size());
    }

    @Test
    void metadataReadsSkipContentItemsWithUndecryptableCiphertext() throws AttributeException {
        MetadataAttributeV3 metadataAttribute = new MetadataAttributeV3();
        metadataAttribute.setUuid(UUID.randomUUID().toString());
        metadataAttribute.setName("corruptCiphertextMeta");
        metadataAttribute.setType(AttributeType.META);
        metadataAttribute.setContentType(AttributeContentType.STRING);
        MetadataAttributeProperties props = new MetadataAttributeProperties();
        props.setLabel("Corrupt Ciphertext Meta");
        props.setVisible(true);
        props.setProtectionLevel(ProtectionLevel.ENCRYPTED);
        metadataAttribute.setProperties(props);
        metadataAttribute.setContent(List.of(new StringAttributeContentV3("will-be-corrupted")));

        ObjectAttributeContentInfo contentInfo = ObjectAttributeContentInfo
                .builder(Resource.CERTIFICATE, certificate.getUuid())
                .connector(connectorAuthority.getUuid())
                .build();
        attributeEngine.updateMetadataAttribute(metadataAttribute, contentInfo);

        AttributeDefinition definition = attributeDefinitionRepository
                .findByConnectorUuidAndAttributeUuid(connectorAuthority.getUuid(),
                        UUID.fromString(metadataAttribute.getUuid()))
                .orElseThrow();
        AttributeContentItem contentItem = attributeContentItemRepository
                .findByAttributeDefinitionUuid(definition.getUuid())
                .getFirst();
        contentItem.setEncryptedData("not-a-valid-secret");
        attributeContentItemRepository.save(contentItem);

        // a single undecryptable ciphertext must not fail the whole read; the item degrades to the placeholder and is
        // skipped
        List<MetadataAttribute> definitionContent = Assertions
                .assertDoesNotThrow(() -> attributeEngine.getMetadataAttributesDefinitionContent(contentInfo));
        Assertions
                .assertTrue(definitionContent.stream().noneMatch(a -> a.getName().equals(metadataAttribute.getName())));

        List<MetadataResponseDto> mappedMetadata = Assertions
                .assertDoesNotThrow(() -> attributeEngine.getMappedMetadataContent(contentInfo));
        Assertions
                .assertTrue(mappedMetadata
                        .stream()
                        .flatMap(dto -> dto.getItems().stream())
                        .noneMatch(item -> item.getName().equals(metadataAttribute.getName())));
    }

    @Test
    void getDefinitionObjectAttributeContentDecryptsEncryptedContent() throws AttributeException, NotFoundException {
        DataAttributeV3 secretAttribute = new DataAttributeV3();
        secretAttribute.setUuid(UUID.randomUUID().toString());
        secretAttribute.setName("encryptedDefinitionContent");
        secretAttribute.setType(AttributeType.DATA);
        secretAttribute.setContentType(AttributeContentType.STRING);
        DataAttributeProperties properties = new DataAttributeProperties();
        properties.setProtectionLevel(ProtectionLevel.ENCRYPTED);
        properties.setLabel("Encrypted Definition Content");
        secretAttribute.setProperties(properties);
        attributeEngine.updateDataAttributeDefinitions(connectorAuthority.getUuid(), null, List.of(secretAttribute));

        RequestAttributeV3 requestAttribute = new RequestAttributeV3();
        requestAttribute.setUuid(UUID.fromString(secretAttribute.getUuid()));
        requestAttribute.setName(secretAttribute.getName());
        requestAttribute.setContentType(secretAttribute.getContentType());
        requestAttribute.setContent(List.of(new StringAttributeContentV3("encrypted-at-rest")));
        attributeEngine
                .updateObjectDataAttributesContent(ObjectAttributeContentInfo
                        .builder(Resource.CERTIFICATE, certificate.getUuid())
                        .connector(connectorAuthority.getUuid())
                        .build(), List.of(requestAttribute));

        DataAttribute readAttribute = attributeEngine
                .getDefinitionObjectAttributeContent(AttributeType.DATA, connectorAuthority.getUuid(), null,
                        Resource.CERTIFICATE, certificate.getUuid())
                .stream()
                .filter(a -> a.getName().equals(secretAttribute.getName()))
                .findFirst()
                .orElseThrow();
        List<AttributeContent> readContent = readAttribute.getContent();
        Assertions
                .assertEquals("encrypted-at-rest", readContent.getFirst().getData(),
                        "definition object content read must return the decrypted value");

        // an undecryptable ciphertext must not fail the read or surface the null-data placeholder
        AttributeDefinition definition = attributeDefinitionRepository
                .findByConnectorUuidAndAttributeUuid(connectorAuthority.getUuid(),
                        UUID.fromString(secretAttribute.getUuid()))
                .orElseThrow();
        AttributeContentItem contentItem = attributeContentItemRepository
                .findByAttributeDefinitionUuid(definition.getUuid())
                .getFirst();
        contentItem.setEncryptedData("not-a-valid-secret");
        attributeContentItemRepository.save(contentItem);

        List<DataAttribute> degradedRead = Assertions
                .assertDoesNotThrow(() -> attributeEngine
                        .getDefinitionObjectAttributeContent(AttributeType.DATA, connectorAuthority.getUuid(), null,
                                Resource.CERTIFICATE, certificate.getUuid()));
        Assertions
                .assertTrue(degradedRead.stream().noneMatch(a -> a.getName().equals(secretAttribute.getName())),
                        "the item with undecryptable ciphertext must be skipped, not returned with null data");
    }

    @Test
    void getRequestDataAttributesContentReturnsCorrectResponse() throws AttributeException {
        // Arrange
        DataAttributeV2 dataAttribute = new DataAttributeV2();
        dataAttribute.setUuid(UUID.randomUUID().toString());
        dataAttribute.setName("testAttribute");
        dataAttribute.setType(AttributeType.DATA);
        dataAttribute.setContentType(AttributeContentType.STRING);

        DataAttributeProperties props = new DataAttributeProperties();
        props.setLabel("Test Label");
        props.setRequired(true);
        props.setReadOnly(false);
        props.setVisible(false);
        props.setList(false);
        dataAttribute.setProperties(props);
        attributeEngine.updateDataAttributeDefinitions(connectorAuthority.getUuid(), null, List.of(dataAttribute));

        RequestAttributeV2 requestAttribute = new RequestAttributeV2();
        requestAttribute.setUuid(UUID.fromString(dataAttribute.getUuid()));
        requestAttribute.setName(dataAttribute.getName());
        requestAttribute.setContentType(dataAttribute.getContentType());
        requestAttribute.setContent(List.of(new StringAttributeContentV2("testValue")));

        // Act
        List<ResponseAttribute> responseAttributes = attributeEngine
                .getRequestDataAttributesContent(List.of(dataAttribute), List.of(requestAttribute));

        // Assert
        Assertions.assertEquals(1, responseAttributes.size());
        Assertions.assertEquals(dataAttribute.getUuid(), responseAttributes.getFirst().getUuid().toString());
        Assertions.assertEquals(dataAttribute.getName(), responseAttributes.getFirst().getName());
        Assertions.assertEquals(dataAttribute.getProperties().getLabel(), responseAttributes.getFirst().getLabel());
        Assertions.assertEquals(requestAttribute.getContent(), responseAttributes.getFirst().getContent());
    }

    @Test
    void testAttributeEncryption() throws AttributeException {
        testAttributeEncryption(AttributeContentType.STRING, new StringAttributeContentV3("sensitiveData"),
                "sensitiveData");
        testAttributeEncryption(AttributeContentType.INTEGER, new IntegerAttributeContentV3(1), 1);
        testAttributeEncryption(AttributeContentType.TEXT, new TextAttributeContentV3("text"), "text");
        testAttributeEncryption(AttributeContentType.DATE,
                new DateAttributeContentV3(LocalDate.of(2024, Month.JANUARY, 1)), LocalDate.of(2024, Month.JANUARY, 1));
        testAttributeEncryption(AttributeContentType.TIME, new TimeAttributeContentV3(LocalTime.of(12, 0)),
                LocalTime.of(12, 0));
        testAttributeEncryption(AttributeContentType.DATETIME,
                new DateTimeAttributeContentV3(ZonedDateTime.parse("2024-01-01T12:00:00+00:00")),
                ZonedDateTime.parse("2024-01-01T12:00:00+00:00"));
        FileAttributeContentData fileAttributeContentData = new FileAttributeContentData();
        fileAttributeContentData.setContent("test");
        fileAttributeContentData.setFileName("filename.txt");
        fileAttributeContentData.setMimeType("text/plain");
        testAttributeEncryption(AttributeContentType.FILE,
                new FileAttributeContentV3("filename.txt", fileAttributeContentData), fileAttributeContentData);
        testAttributeEncryption(AttributeContentType.FLOAT, new FloatAttributeContentV3(1.5f), 1.5f);
        testAttributeEncryption(AttributeContentType.OBJECT, new ObjectAttributeContentV3("{\"key\":\"value\"}"),
                "{\"key\":\"value\"}");
        CodeBlockAttributeContentData codeBlockAttributeContentData = new CodeBlockAttributeContentData(
                ProgrammingLanguageEnum.PYTHON, "print('Hello, World!')");
        testAttributeEncryption(AttributeContentType.CODEBLOCK,
                new CodeBlockAttributeContentV3("ref", codeBlockAttributeContentData), codeBlockAttributeContentData);
        testAttributeEncryption(AttributeContentType.BOOLEAN, new BooleanAttributeContentV3(true), true);
    }

    private void testAttributeEncryption(AttributeContentType contentType, BaseAttributeContentV3<?> contentV3,
            Object data) throws AttributeException {
        DataAttributeV3 secretAttribute = new DataAttributeV3();
        secretAttribute.setUuid(UUID.randomUUID().toString());
        secretAttribute.setName("secretAttribute");
        secretAttribute.setType(AttributeType.DATA);
        secretAttribute.setContentType(contentType);
        DataAttributeProperties properties = new DataAttributeProperties();
        properties.setProtectionLevel(ProtectionLevel.ENCRYPTED);
        properties.setLabel("Secret Attribute");
        secretAttribute.setProperties(properties);
        attributeEngine.updateDataAttributeDefinitions(connectorAuthority.getUuid(), null, List.of(secretAttribute));
        RequestAttributeV3 requestAttribute = new RequestAttributeV3();
        requestAttribute.setUuid(UUID.fromString(secretAttribute.getUuid()));
        requestAttribute.setName(secretAttribute.getName());
        requestAttribute.setContentType(secretAttribute.getContentType());
        requestAttribute.setContent(List.of(contentV3));
        List<ResponseAttribute> responseAttributes = attributeEngine
                .updateObjectDataAttributesContent(ObjectAttributeContentInfo
                        .builder(Resource.CERTIFICATE, certificate.getUuid())
                        .connector(connectorAuthority.getUuid())
                        .build(), List.of(requestAttribute));
        Assertions.assertEquals(1, responseAttributes.size());
        ResponseAttributeV3 responseAttribute = (ResponseAttributeV3) responseAttributes.getFirst();
        Assertions.assertNotNull(responseAttribute.getContent().getFirst().getData());
        UUID definitionUuid = attributeDefinitionRepository
                .findByAttributeUuid(UUID.fromString(secretAttribute.getUuid()))
                .orElseThrow()
                .getUuid();
        AttributeContentItem attributeContentItem = attributeContentItemRepository
                .findByAttributeDefinitionUuid(definitionUuid)
                .getFirst();
        Assertions.assertNotEquals(contentV3, attributeContentItem.getJson());
        Assertions.assertNotNull(attributeContentItem.getEncryptedData());

        // Decrypt check
        List<RequestAttribute> decryptedAttributes = attributeEngine
                .getRequestObjectDataAttributesContent(ObjectAttributeContentInfo
                        .builder(Resource.CERTIFICATE, certificate.getUuid())
                        .connector(connectorAuthority.getUuid())
                        .build());
        List<BaseAttributeContentV3<?>> content1 = decryptedAttributes.getFirst().getContent();
        Assertions.assertEquals(data, content1.getFirst().getData());
    }

    @Test
    void validateRequestDataAttributesThrowsValidationExceptionForMissingRequiredAttributes()
            throws AttributeException {
        // Arrange
        DataAttributeV2 requiredAttribute = new DataAttributeV2();
        requiredAttribute.setUuid(UUID.randomUUID().toString());
        requiredAttribute.setName("requiredAttribute");
        requiredAttribute.setType(AttributeType.DATA);
        requiredAttribute.setContentType(AttributeContentType.STRING);
        RegexpAttributeConstraint constraint = new RegexpAttributeConstraint();
        constraint.setData("^[a-zA-Z]+$");
        requiredAttribute.setConstraints(List.of(constraint));

        DataAttributeProperties props = new DataAttributeProperties();
        props.setLabel("Required Label");
        props.setRequired(true);
        props.setReadOnly(false);
        props.setVisible(false);
        props.setList(false);
        requiredAttribute.setProperties(props);
        UUID connectorUuid = connectorAuthority.getUuid();
        List<BaseAttribute> requiredAttributeList = List.of(requiredAttribute);
        attributeEngine.updateDataAttributeDefinitions(connectorUuid, null, requiredAttributeList);

        RequestAttributeV2 requestAttribute = new RequestAttributeV2();
        requestAttribute.setUuid(UUID.randomUUID());
        requestAttribute.setName("unrelatedAttribute");
        requestAttribute.setContentType(AttributeContentType.STRING);
        requestAttribute.setContent(List.of(new StringAttributeContentV2("value")));

        // Act
        List<RequestAttribute> requestAttributeList = List.of(requestAttribute);
        Executable executable = () -> AttributeEngine
                .validateRequestDataAttributes(requiredAttributeList, requestAttributeList, true);

        // Assert
        Assertions.assertThrows(ValidationException.class, executable);

        // Test constraints

        requestAttribute.setUuid(UUID.fromString(requiredAttribute.getUuid()));
        requestAttribute.setName(requiredAttribute.getName());
        Assertions
                .assertDoesNotThrow(() -> attributeEngine
                        .validateUpdateDataAttributes(connectorUuid, null, requiredAttributeList,
                                requestAttributeList));

        requestAttribute.setContent(List.of(new StringAttributeContentV2("value123")));
        Assertions
                .assertThrows(ValidationException.class,
                        () -> attributeEngine
                                .validateUpdateDataAttributes(connectorUuid, null, requiredAttributeList,
                                        requestAttributeList));

    }

    @Test
    void requestAttributeWithoutUuidAndUnmatchedNameIsReportedAsValidationError() {
        RequestAttributeV2 noUuid = new RequestAttributeV2(null, "unknownAttribute", AttributeContentType.STRING,
                List.of(new StringAttributeContentV2("value")));
        List<BaseAttribute> definitions = List.of();
        List<RequestAttribute> values = List.of(noUuid);

        ValidationException thrown = Assertions
                .assertThrows(ValidationException.class, () -> attributeEngine
                        .validateUpdateDataAttributes(UUID.randomUUID(), null, definitions, values));

        Assertions
                .assertTrue(
                        thrown
                                .getErrors()
                                .stream()
                                .anyMatch(e -> e.getErrorDescription().contains("unknownAttribute")
                                        && e.getErrorDescription().contains("no uuid")),
                        "expected a missing-uuid error, got: " + thrown.getErrors());
    }

    @Test
    void testUpdateAttributeDefinition() throws AttributeException {
        DataAttributeV3 validAttribute = new DataAttributeV3();
        validAttribute.setUuid(UUID.randomUUID().toString());
        validAttribute.setName("validAttribute");
        validAttribute.setType(AttributeType.DATA);
        validAttribute.setContentType(AttributeContentType.STRING);

        DataAttributeProperties props = new DataAttributeProperties();
        props.setLabel("Valid Label");
        props.setRequired(true);
        props.setReadOnly(false);
        props.setVisible(false);
        props.setList(false);
        validAttribute.setProperties(props);

        List<BaseAttributeConstraint<?>> constraints = new ArrayList<>();
        RegexpAttributeConstraint constraint = new RegexpAttributeConstraint("", "", ".");
        constraints.add(constraint);
        validAttribute.setConstraints(constraints);

        attributeEngine.updateDataAttributeDefinitions(connectorAuthority.getUuid(), null, List.of(validAttribute));

        validAttribute.setConstraints(null);
        validAttribute.setAttributeCallback(new AttributeCallback());
        attributeEngine.updateDataAttributeDefinitions(connectorAuthority.getUuid(), null, List.of(validAttribute));

        DataAttribute dataAttribute = attributeEngine
                .getDataAttributeDefinition(connectorAuthority.getUuid(), validAttribute.getName());
        Assertions.assertNotNull(dataAttribute.getAttributeCallback());
        Assertions.assertNull(dataAttribute.getConstraints());
    }

    @Test
    void validateRequestDataAttributesPassesForValidAttributes() throws AttributeException {
        // Arrange
        DataAttributeV2 validAttribute = new DataAttributeV2();
        validAttribute.setUuid(UUID.randomUUID().toString());
        validAttribute.setName("validAttribute");
        validAttribute.setType(AttributeType.DATA);
        validAttribute.setContentType(AttributeContentType.STRING);

        DataAttributeProperties props = new DataAttributeProperties();
        props.setLabel("Valid Label");
        props.setRequired(true);
        props.setReadOnly(false);
        props.setVisible(false);
        props.setList(false);
        validAttribute.setProperties(props);

        List<DataAttributeV2> validAttributeList = List.of(validAttribute);
        attributeEngine.updateDataAttributeDefinitions(connectorAuthority.getUuid(), null, validAttributeList);

        RequestAttributeV2 requestAttribute = new RequestAttributeV2();
        requestAttribute.setUuid(UUID.fromString(validAttribute.getUuid()));
        requestAttribute.setName(validAttribute.getName());
        requestAttribute.setContentType(validAttribute.getContentType());
        requestAttribute.setContent(List.of(new StringAttributeContentV2("validValue")));

        // Act & Assert
        Assertions
                .assertDoesNotThrow(() -> AttributeEngine
                        .validateRequestDataAttributes(validAttributeList, List.of(requestAttribute), true));
    }

    @Test
    void testGetResourceSearchableFields() throws AttributeException {
        // Arrange
        DataAttributeV3 dataAttribute = new DataAttributeV3();
        dataAttribute.setUuid(UUID.randomUUID().toString());
        dataAttribute.setName("dataAttribute");
        dataAttribute.setType(AttributeType.DATA);
        dataAttribute.setContentType(AttributeContentType.STRING);
        DataAttributeProperties dataProps = new DataAttributeProperties();
        dataProps.setLabel("Data Label");
        dataAttribute.setProperties(dataProps);
        attributeEngine.updateDataAttributeDefinitions(connectorAuthority.getUuid(), null, List.of(dataAttribute));

        // Create relation for DATA attribute so it's found by the query
        AttributeDefinition dataAttrDef = attributeDefinitionRepository
                .findByTypeAndConnectorUuidAndName(AttributeType.DATA, connectorAuthority.getUuid(),
                        dataAttribute.getName())
                .orElseThrow();
        AttributeRelation dataRelation = new AttributeRelation();
        dataRelation.setAttributeDefinition(dataAttrDef);
        dataRelation.setResource(Resource.CERTIFICATE);
        attributeRelationRepository.save(dataRelation);

        // Metadata already loaded in setUp via loadMetadata()

        // Act
        List<SearchFieldDataByGroupDto> searchableFields = attributeEngine
                .getResourceSearchableFields(Resource.CERTIFICATE, false);

        // Assert
        Assertions.assertNotNull(searchableFields);
        Assertions.assertFalse(searchableFields.isEmpty());

        var customFields = searchableFields
                .stream()
                .filter(f -> f.getFilterFieldSource() == FilterFieldSource.CUSTOM)
                .toList();
        var dataFields = searchableFields
                .stream()
                .filter(f -> f.getFilterFieldSource() == FilterFieldSource.DATA)
                .toList();
        var metaFields = searchableFields
                .stream()
                .filter(f -> f.getFilterFieldSource() == FilterFieldSource.META)
                .toList();

        Assertions.assertFalse(customFields.isEmpty());
        Assertions.assertEquals(1, customFields.size());
        Assertions.assertFalse(dataFields.isEmpty());
        Assertions.assertEquals(1, dataFields.size());
        Assertions.assertFalse(metaFields.isEmpty());
        Assertions.assertEquals(1, metaFields.size());
    }

    @Test
    void testGetResourceSettableFields() throws AttributeException {
        // Arrange
        DataAttributeV3 dataAttribute = new DataAttributeV3();
        dataAttribute.setUuid(UUID.randomUUID().toString());
        dataAttribute.setName("dataAttribute");
        dataAttribute.setType(AttributeType.DATA);
        dataAttribute.setContentType(AttributeContentType.STRING);
        DataAttributeProperties dataProps = new DataAttributeProperties();
        dataProps.setLabel("Data Label");
        dataAttribute.setProperties(dataProps);
        attributeEngine.updateDataAttributeDefinitions(connectorAuthority.getUuid(), null, List.of(dataAttribute));

        // Create relation for DATA attribute so it's found by the query
        AttributeDefinition dataAttrDef = attributeDefinitionRepository
                .findByTypeAndConnectorUuidAndName(AttributeType.DATA, connectorAuthority.getUuid(),
                        dataAttribute.getName())
                .orElseThrow();
        AttributeRelation dataRelation = new AttributeRelation();
        dataRelation.setAttributeDefinition(dataAttrDef);
        dataRelation.setResource(Resource.CERTIFICATE);
        attributeRelationRepository.save(dataRelation);

        // Act
        List<SearchFieldDataByGroupDto> settableFields = attributeEngine
                .getResourceSearchableFields(Resource.CERTIFICATE, true);

        // Assert
        Assertions.assertNotNull(settableFields);

        var customFields = settableFields
                .stream()
                .filter(f -> f.getFilterFieldSource() == FilterFieldSource.CUSTOM)
                .toList();
        var dataFields = settableFields
                .stream()
                .filter(f -> f.getFilterFieldSource() == FilterFieldSource.DATA)
                .toList();
        var metaFields = settableFields
                .stream()
                .filter(f -> f.getFilterFieldSource() == FilterFieldSource.META)
                .toList();

        Assertions.assertFalse(customFields.isEmpty());
        Assertions.assertEquals(1, customFields.size());
        Assertions.assertTrue(dataFields.isEmpty());
        Assertions.assertTrue(metaFields.isEmpty());
    }

    @Nested
    class ValidateMappedField {

        // Snapshot of the process-wide OidHandler cache taken before this class mutates it.
        private static final Map<OidCategory, Map<String, OidRecord>> savedOidCache = new EnumMap<>(OidCategory.class);

        @BeforeAll
        static void initOidCache() {
            for (OidCategory category : OidCategory.values()) {
                Map<String, OidRecord> existing = OidHandler.getOidCache(category);
                savedOidCache.put(category, existing == null ? null : new HashMap<>(existing));
                if (existing == null) {
                    OidHandler.cacheOidCategory(category, new HashMap<>());
                }
            }
        }

        @AfterAll
        static void restoreOidCache() {
            for (OidCategory category : OidCategory.values()) {
                Map<String, OidRecord> saved = savedOidCache.get(category);
                if (saved != null) {
                    OidHandler.cacheOidCategory(category, saved);
                }
            }
        }

        @BeforeEach
        void setUp() {
            // Re-seed OID entries that field-mapping tests depend on. The OID cache is loaded from DB
            // on Spring context startup; entries added here are not in the DB, so they must be
            // explicitly placed in the cache each time setUp() runs (before each test).
            ensureOidCached(OidCategory.RDN_ATTRIBUTE_TYPE, "2.5.4.3",
                    OidRecord.builder().displayName("Common Name").code("CN").altCodes(List.of()).build());
            ensureOidCached(OidCategory.CERTIFICATE_EXTENSION, REGISTERED_EXTENSION_OID,
                    OidRecord.builder().displayName("Test Extension").build());
        }

        // ── validateFieldMapping / validateMappedField ────────────────────────────

        @Test
        void testFieldMapping_missingObjectType_throws() {
            DataAttributeV3 attr = fieldMappingAttribute("fm_no_obj_type");
            FieldMapping fm = new FieldMapping();
            fm.setObjectType(null);
            fm.setFields(List.of(rdnField("CN")));
            attr.setFieldMapping(fm);

            UUID connectorUuid = connectorAuthority.getUuid();
            AttributeException ex = Assertions
                    .assertThrows(AttributeException.class,
                            () -> attributeEngine
                                    .updateDataAttributeDefinitions(connectorUuid, AttributeOperation.CERTIFICATE_ISSUE,
                                            List.of(attr)));
            Assertions.assertTrue(ex.getMessage().contains("fieldMapping.objectType is required"), ex::getMessage);
        }

        @Test
        void testFieldMapping_emptyFields_throws() {
            DataAttributeV3 attr = fieldMappingAttribute("fm_empty_fields");
            FieldMapping fm = new FieldMapping();
            fm.setObjectType(ObjectType.X509_CERTIFICATE);
            fm.setFields(List.of());
            attr.setFieldMapping(fm);

            UUID connectorUuid = connectorAuthority.getUuid();
            AttributeException ex = Assertions
                    .assertThrows(AttributeException.class,
                            () -> attributeEngine
                                    .updateDataAttributeDefinitions(connectorUuid, AttributeOperation.CERTIFICATE_ISSUE,
                                            List.of(attr)));
            Assertions.assertTrue(ex.getMessage().contains("fieldMapping.fields must not be empty"), ex::getMessage);
        }

        @Test
        void testFieldMapping_rdnField_missingRdn_throws() {
            DataAttributeV3 attr = fieldMappingAttribute("fm_rdn_no_rdn");
            attr.setFieldMapping(fieldMappingWith(rdnField(null)));

            UUID connectorUuid = connectorAuthority.getUuid();
            AttributeException ex = Assertions
                    .assertThrows(AttributeException.class,
                            () -> attributeEngine
                                    .updateDataAttributeDefinitions(connectorUuid, AttributeOperation.CERTIFICATE_ISSUE,
                                            List.of(attr)));
            Assertions.assertTrue(ex.getMessage().contains("fieldMapping RDN field is missing rdn"), ex::getMessage);
        }

        @Test
        void testFieldMapping_rdnField_unknownCode_throws() {
            DataAttributeV3 attr = fieldMappingAttribute("fm_rdn_bad_code");
            attr.setFieldMapping(fieldMappingWith(rdnField("UNKNOWNCODE")));

            UUID connectorUuid = connectorAuthority.getUuid();
            AttributeException ex = Assertions
                    .assertThrows(AttributeException.class,
                            () -> attributeEngine
                                    .updateDataAttributeDefinitions(connectorUuid, AttributeOperation.CERTIFICATE_ISSUE,
                                            List.of(attr)));
            Assertions.assertTrue(ex.getMessage().contains("is not a known RDN code"), ex::getMessage);
        }

        @Test
        void testFieldMapping_rdnField_validCode_ok() {
            DataAttributeV3 attr = fieldMappingAttribute("fm_rdn_valid_code");
            attr.setFieldMapping(fieldMappingWith(rdnField("CN")));

            UUID connectorUuid = connectorAuthority.getUuid();
            Assertions
                    .assertDoesNotThrow(() -> attributeEngine
                            .updateDataAttributeDefinitions(connectorUuid, AttributeOperation.CERTIFICATE_ISSUE,
                                    List.of(attr)));
        }

        @Test
        void testFieldMapping_rdnField_dottedOid_ok() {
            DataAttributeV3 attr = fieldMappingAttribute("fm_rdn_dotted_oid");
            attr.setFieldMapping(fieldMappingWith(rdnField("1.2.840.113549.1.9.1")));

            UUID connectorUuid = connectorAuthority.getUuid();
            Assertions
                    .assertDoesNotThrow(() -> attributeEngine
                            .updateDataAttributeDefinitions(connectorUuid, AttributeOperation.CERTIFICATE_ISSUE,
                                    List.of(attr)));
        }

        @Test
        void testFieldMapping_sanField_missingGeneralNameType_throws() {
            DataAttributeV3 attr = fieldMappingAttribute("fm_san_no_type");
            SanMappedField san = new SanMappedField();
            san.setFieldType(FieldType.SAN);
            san.setGeneralNameType(null);
            attr.setFieldMapping(fieldMappingWith(san));

            UUID connectorUuid = connectorAuthority.getUuid();
            AttributeException ex = Assertions
                    .assertThrows(AttributeException.class,
                            () -> attributeEngine
                                    .updateDataAttributeDefinitions(connectorUuid, AttributeOperation.CERTIFICATE_ISSUE,
                                            List.of(attr)));
            Assertions
                    .assertTrue(ex.getMessage().contains("fieldMapping SAN field is missing generalNameType"),
                            ex::getMessage);
        }

        @Test
        void testFieldMapping_sanField_otherNameMissingOid_throws() {
            DataAttributeV3 attr = fieldMappingAttribute("fm_san_othername_no_oid");
            SanMappedField san = new SanMappedField();
            san.setFieldType(FieldType.SAN);
            san.setGeneralNameType(GeneralNameType.OTHER_NAME);
            san.setOtherNameOid(null);
            attr.setFieldMapping(fieldMappingWith(san));

            UUID connectorUuid = connectorAuthority.getUuid();
            AttributeException ex = Assertions
                    .assertThrows(AttributeException.class,
                            () -> attributeEngine
                                    .updateDataAttributeDefinitions(connectorUuid, AttributeOperation.CERTIFICATE_ISSUE,
                                            List.of(attr)));
            Assertions
                    .assertTrue(ex.getMessage().contains("is missing otherNameOid or it is not a valid OID"),
                            ex::getMessage);
        }

        @Test
        void testFieldMapping_sanField_otherNameNotOid_throws() {
            DataAttributeV3 attr = fieldMappingAttribute("fm_san_othername_not_oid");
            SanMappedField san = new SanMappedField();
            san.setFieldType(FieldType.SAN);
            san.setGeneralNameType(GeneralNameType.OTHER_NAME);
            san.setOtherNameOid("not an oid");
            attr.setFieldMapping(fieldMappingWith(san));

            UUID connectorUuid = connectorAuthority.getUuid();
            AttributeException ex = Assertions
                    .assertThrows(AttributeException.class,
                            () -> attributeEngine
                                    .updateDataAttributeDefinitions(connectorUuid, AttributeOperation.CERTIFICATE_ISSUE,
                                            List.of(attr)));
            Assertions
                    .assertTrue(ex.getMessage().contains("is missing otherNameOid or it is not a valid OID"),
                            ex::getMessage);
        }

        @Test
        void testFieldMapping_sanField_otherNameWithOid_ok() {
            DataAttributeV3 attr = fieldMappingAttribute("fm_san_othername_with_oid");
            SanMappedField san = new SanMappedField();
            san.setFieldType(FieldType.SAN);
            san.setGeneralNameType(GeneralNameType.OTHER_NAME);
            san.setOtherNameOid("1.2.3.4");
            attr.setFieldMapping(fieldMappingWith(san));

            UUID connectorUuid = connectorAuthority.getUuid();
            Assertions
                    .assertDoesNotThrow(() -> attributeEngine
                            .updateDataAttributeDefinitions(connectorUuid, AttributeOperation.CERTIFICATE_ISSUE,
                                    List.of(attr)));
        }

        @Test
        void testFieldMapping_sanField_dns_ok() {
            DataAttributeV3 attr = fieldMappingAttribute("fm_san_dns");
            SanMappedField san = new SanMappedField();
            san.setFieldType(FieldType.SAN);
            san.setGeneralNameType(GeneralNameType.DNS);
            attr.setFieldMapping(fieldMappingWith(san));

            UUID connectorUuid = connectorAuthority.getUuid();
            Assertions
                    .assertDoesNotThrow(() -> attributeEngine
                            .updateDataAttributeDefinitions(connectorUuid, AttributeOperation.CERTIFICATE_ISSUE,
                                    List.of(attr)));
        }

        @Test
        void testFieldMapping_extensionField_missingOid_throws() {
            DataAttributeV3 attr = fieldMappingAttribute("fm_ext_no_oid");
            ExtensionMappedField ext = new ExtensionMappedField();
            ext.setFieldType(FieldType.EXTENSION);
            ext.setExtensionOid(null);
            attr.setFieldMapping(fieldMappingWith(ext));

            UUID connectorUuid = connectorAuthority.getUuid();
            AttributeException ex = Assertions
                    .assertThrows(AttributeException.class,
                            () -> attributeEngine
                                    .updateDataAttributeDefinitions(connectorUuid, AttributeOperation.CERTIFICATE_ISSUE,
                                            List.of(attr)));
            Assertions
                    .assertTrue(ex.getMessage().contains("fieldMapping EXTENSION field is missing extensionOid"),
                            ex::getMessage);
        }

        @Test
        void testFieldMapping_extensionField_unregisteredOid_throws() {
            DataAttributeV3 attr = fieldMappingAttribute("fm_ext_unreg_oid");
            ExtensionMappedField ext = new ExtensionMappedField();
            ext.setFieldType(FieldType.EXTENSION);
            ext.setExtensionOid("9.9.9.99");
            attr.setFieldMapping(fieldMappingWith(ext));

            UUID connectorUuid = connectorAuthority.getUuid();
            AttributeException ex = Assertions
                    .assertThrows(AttributeException.class,
                            () -> attributeEngine
                                    .updateDataAttributeDefinitions(connectorUuid, AttributeOperation.CERTIFICATE_ISSUE,
                                            List.of(attr)));
            Assertions.assertTrue(ex.getMessage().contains("is not registered in the OID registry"), ex::getMessage);
        }

        @Test
        void testFieldMapping_extensionField_duplicateOidInOneMapping_throws() {
            DataAttributeV3 attr = fieldMappingAttribute("fm_ext_dup_oid");
            attr
                    .setFieldMapping(fieldMappingWith(extensionField(REGISTERED_EXTENSION_OID),
                            extensionField(REGISTERED_EXTENSION_OID)));

            UUID connectorUuid = connectorAuthority.getUuid();
            AttributeException ex = Assertions
                    .assertThrows(AttributeException.class,
                            () -> attributeEngine
                                    .updateDataAttributeDefinitions(connectorUuid, AttributeOperation.CERTIFICATE_ISSUE,
                                            List.of(attr)));
            Assertions
                    .assertTrue(ex.getMessage().contains(REGISTERED_EXTENSION_OID)
                            && ex.getMessage().contains("more than once"), ex::getMessage);
        }

        @Test
        void testFieldMapping_extensionField_registeredOid_ok() {
            DataAttributeV3 attr = fieldMappingAttribute("fm_ext_reg_oid");
            ExtensionMappedField ext = new ExtensionMappedField();
            ext.setFieldType(FieldType.EXTENSION);
            ext.setExtensionOid(REGISTERED_EXTENSION_OID);
            attr.setFieldMapping(fieldMappingWith(ext));

            UUID connectorUuid = connectorAuthority.getUuid();
            Assertions
                    .assertDoesNotThrow(() -> attributeEngine
                            .updateDataAttributeDefinitions(connectorUuid, AttributeOperation.CERTIFICATE_ISSUE,
                                    List.of(attr)));
        }

        @Test
        void testFieldMapping_legacyOpaqueMappingOnStructuredExtension_reRegistersButIsNotAuthorable() {
            for (String structuredOid : List.of("2.5.29.15", "2.5.29.37")) {
                DataAttributeV3 attr = fieldMappingAttribute("fm_legacy_" + structuredOid);
                attr.setFieldMapping(fieldMappingWith(extensionField(structuredOid)));

                Assertions
                        .assertDoesNotThrow(() -> attributeEngine
                                .updateDataAttributeDefinitions(null, AttributeOperation.CERTIFICATE_ISSUE,
                                        List.of(attr)),
                                structuredOid);

                List<BaseAttribute> authored = List.of(attr);
                ValidationException ex = Assertions
                        .assertThrows(ValidationException.class,
                                () -> AttributeEngine.validateRequestAttributeDefinitions(authored), structuredOid);
                Assertions.assertTrue(ex.getMessage().contains("structured mapping target"), ex::getMessage);
            }
        }

        // ── contentType must be STRING for fieldMapping attributes ────────────────

        @Test
        void testFieldMapping_nonStringContentType_throws() {
            DataAttributeV3 attr = fieldMappingAttribute("fm_integer");
            attr.setContentType(AttributeContentType.INTEGER);
            attr.setFieldMapping(fieldMappingWith(rdnField("CN")));

            UUID connectorUuid = connectorAuthority.getUuid();
            AttributeException ex = Assertions
                    .assertThrows(AttributeException.class,
                            () -> attributeEngine
                                    .updateDataAttributeDefinitions(connectorUuid, AttributeOperation.CERTIFICATE_ISSUE,
                                            List.of(attr)));
            Assertions
                    .assertTrue(ex
                            .getMessage()
                            .contains("fieldMapping is only valid for attributes with STRING or TEXT content type"),
                            ex::getMessage);
        }

        // ── fieldMapping validated regardless of operation ───────────────────────

        @Test
        void testFieldMapping_nonRequestOperation_validatesFieldMapping() {
            // A fieldMapping declares projection intent; a malformed one is an authoring error
            // whatever operation the definition registers under (issuance definitions register
            // with operation=null), so validation must not be gated on the operation
            DataAttributeV3 attr = fieldMappingAttribute("fm_non_req_op");
            FieldMapping fm = new FieldMapping();
            fm.setObjectType(null);
            fm.setFields(List.of());
            attr.setFieldMapping(fm);

            UUID connectorUuid = connectorAuthority.getUuid();
            AttributeException ex = Assertions
                    .assertThrows(AttributeException.class,
                            () -> attributeEngine.updateDataAttributeDefinitions(connectorUuid, null, List.of(attr)));
            Assertions.assertTrue(ex.getMessage().contains("fieldMapping.objectType is required"), ex::getMessage);
        }

        @Test
        void testFieldMapping_nonRequestOperation_acceptsValidMapping() {
            // The register build registers issuance definitions with operation=null; a well-formed
            // mapping must be accepted there, not merely rejected when malformed
            DataAttributeV3 attr = fieldMappingAttribute("fm_non_req_op_valid");
            attr.setFieldMapping(fieldMappingWith(rdnField("CN")));

            UUID connectorUuid = connectorAuthority.getUuid();
            Assertions
                    .assertDoesNotThrow(
                            () -> attributeEngine.updateDataAttributeDefinitions(connectorUuid, null, List.of(attr)));
        }

        @Test
        void testFieldMapping_signOperation_validatesFieldMapping() {
            DataAttributeV3 attr = fieldMappingAttribute("fm_sign_op");
            FieldMapping fm = new FieldMapping();
            fm.setObjectType(null);
            fm.setFields(List.of(rdnField("CN")));
            attr.setFieldMapping(fm);

            UUID connectorUuid = connectorAuthority.getUuid();
            AttributeException ex = Assertions
                    .assertThrows(AttributeException.class, () -> attributeEngine
                            .updateDataAttributeDefinitions(connectorUuid, AttributeOperation.SIGN, List.of(attr)));
            Assertions.assertTrue(ex.getMessage().contains("fieldMapping.objectType is required"), ex::getMessage);
        }

        // ── validateResourceAttributeProperties relaxation ───────────────────────

        @Test
        void testResourceAttribute_withStaticListValueSource_noCallbackRequired() {
            DataAttributeV3 attr = new DataAttributeV3();
            attr.setUuid(UUID.randomUUID().toString());
            attr.setName("fm_static_list_resource");
            attr.setType(AttributeType.DATA);
            attr.setContentType(AttributeContentType.RESOURCE);
            DataAttributeProperties props = new DataAttributeProperties();
            props.setLabel("Resource Attr");
            props.setResource(AttributeResource.AUTHORITY);
            attr.setProperties(props);

            ValueSource valueSource = new ValueSource();
            valueSource.setKind(ValueSourceType.STATIC_LIST);
            attr.setValueSource(valueSource);

            UUID connectorUuid = connectorAuthority.getUuid();
            Assertions
                    .assertDoesNotThrow(
                            () -> attributeEngine.updateDataAttributeDefinitions(connectorUuid, null, List.of(attr)));
        }

        @Test
        void testResourceAttribute_withNoneValueSource_callbackRequired() {
            DataAttributeV3 attr = new DataAttributeV3();
            attr.setUuid(UUID.randomUUID().toString());
            attr.setName("fm_none_src_resource");
            attr.setType(AttributeType.DATA);
            attr.setContentType(AttributeContentType.RESOURCE);
            DataAttributeProperties props = new DataAttributeProperties();
            props.setLabel("Resource Attr");
            props.setResource(AttributeResource.AUTHORITY);
            attr.setProperties(props);

            ValueSource valueSource = new ValueSource();
            valueSource.setKind(ValueSourceType.NONE);
            attr.setValueSource(valueSource);

            UUID connectorUuid = connectorAuthority.getUuid();
            AttributeException ex = Assertions
                    .assertThrows(AttributeException.class,
                            () -> attributeEngine.updateDataAttributeDefinitions(connectorUuid, null, List.of(attr)));
            Assertions.assertTrue(ex.getMessage().contains("missing callback"), ex::getMessage);
        }

        // ── helpers ───────────────────────────────────────────────────────────────

        private DataAttributeV3 fieldMappingAttribute(String name) {
            DataAttributeV3 attr = new DataAttributeV3();
            attr.setUuid(UUID.randomUUID().toString());
            attr.setName(name);
            attr.setType(AttributeType.DATA);
            attr.setContentType(AttributeContentType.STRING);
            DataAttributeProperties props = new DataAttributeProperties();
            props.setLabel(name);
            attr.setProperties(props);
            return attr;
        }

        private FieldMapping fieldMappingWith(MappedField... fields) {
            FieldMapping fm = new FieldMapping();
            fm.setObjectType(ObjectType.X509_CERTIFICATE);
            fm.setFields(List.of(fields));
            return fm;
        }

        private RdnMappedField rdnField(String rdn) {
            RdnMappedField f = new RdnMappedField();
            f.setFieldType(FieldType.RDN);
            f.setRdn(rdn);
            return f;
        }

        private ExtensionMappedField extensionField(String extensionOid) {
            ExtensionMappedField f = new ExtensionMappedField();
            f.setFieldType(FieldType.EXTENSION);
            f.setExtensionOid(extensionOid);
            return f;
        }
    }

    @Test
    void jsonExtensionValueIsShapeCheckedThroughTheRealValidationPath() throws Exception {
        // The unit-level tests drive the per-definition worker directly. This one goes through
        // validateUpdateDataAttributes, because validateAttributesContent drains the definition mapping as it
        // matches attributes - running the type check after it silently sees no definitions at all.
        Map<String, OidRecord> savedCache = OidHandler.getOidCache(OidCategory.CERTIFICATE_EXTENSION);
        try {
            OidHandler.cacheOidCategory(OidCategory.CERTIFICATE_EXTENSION, new HashMap<>());
            OidHandler
                    .cacheOid(OidCategory.CERTIFICATE_EXTENSION, "1.3.6.1.4.1.99999.5.5",
                            OidRecord
                                    .builder()
                                    .displayName("Shape Checked Extension")
                                    .valueEncoding(ExtensionValueEncoding.DER)
                                    .valueSchema("""
                                            M DEFINITIONS IMPLICIT TAGS ::= BEGIN
                                            Ext ::= SEQUENCE { a INTEGER, b INTEGER }
                                            END""")
                                    .build());

            ExtensionMappedField field = new ExtensionMappedField();
            field.setFieldType(FieldType.EXTENSION);
            field.setExtensionOid("1.3.6.1.4.1.99999.5.5");
            FieldMapping mapping = new FieldMapping();
            mapping.setObjectType(ObjectType.X509_CERTIFICATE);
            mapping.setFields(List.of(field));

            DataAttributeV3 definition = new DataAttributeV3();
            definition.setUuid(UUID.randomUUID().toString());
            definition.setName("shapeCheckedExtension");
            definition.setContentType(AttributeContentType.STRING);
            DataAttributeProperties properties = new DataAttributeProperties();
            properties.setLabel("Shape Checked Extension");
            definition.setProperties(properties);
            definition.setFieldMapping(mapping);

            RequestAttributeV3 tooShort = new RequestAttributeV3(UUID.fromString(definition.getUuid()),
                    definition.getName(), AttributeContentType.STRING,
                    List.of(new StringAttributeContentV3("{\"a\":1}")));

            List<BaseAttribute> definitions = List.of(definition);
            List<RequestAttribute> values = List.of(tooShort);
            ValidationException thrown = Assertions
                    .assertThrows(ValidationException.class,
                            () -> attributeEngine.validateUpdateDataAttributes(null, null, definitions, values));
            Assertions
                    .assertTrue(
                            thrown
                                    .getErrors()
                                    .stream()
                                    .anyMatch(e -> e.getErrorDescription().contains("$.b")
                                            && e.getErrorDescription().contains("required")),
                            "expected the extension's type to reject the missing member, got: " + thrown.getErrors());

            RequestAttributeV3 valid = new RequestAttributeV3(UUID.fromString(definition.getUuid()),
                    definition.getName(), AttributeContentType.STRING,
                    List.of(new StringAttributeContentV3("{\"a\":1,\"b\":2}")));
            Assertions
                    .assertDoesNotThrow(() -> attributeEngine
                            .validateUpdateDataAttributes(null, null, List.of(definition), List.of(valid)));
        } finally {
            OidHandler
                    .cacheOidCategory(OidCategory.CERTIFICATE_EXTENSION,
                            savedCache != null ? new HashMap<>(savedCache) : new HashMap<>());
        }
    }

    @Test
    void getOperationDataAttributesContent_readsAnOperationsContent_whicheverConnectorStoredIt() throws Exception {
        // given
        UUID objectUuid = UUID.randomUUID();
        UUID connectorUuid = connectorDiscovery.getUuid();
        DataAttributeV3 connectorOwned = DataAttributeV3Builder.aDataAttribute().withName("signatureAlgorithm").build();
        DataAttributeV3 coreOwned = DataAttributeV3Builder.aDataAttribute().withName("data_sigDigest").build();
        DataAttributeV3 otherOperation = DataAttributeV3Builder.aDataAttribute().withName("formatting").build();
        storeOperationContent(objectUuid, connectorUuid, AttributeOperation.SIGN, connectorOwned);
        storeOperationContent(objectUuid, null, AttributeOperation.SIGN, coreOwned);
        storeOperationContent(objectUuid, connectorUuid, AttributeOperation.WORKFLOW_FORMATTING, otherOperation);

        // when
        List<ResponseAttribute> read = attributeEngine
                .getOperationDataAttributesContent(ObjectAttributeContentInfo
                        .builder(Resource.CERTIFICATE_REQUEST, objectUuid)
                        .operation(AttributeOperation.SIGN)
                        .build());

        // then
        Assertions
                .assertEquals(Set.of("signatureAlgorithm", "data_sigDigest"),
                        read.stream().map(ResponseAttribute::getName).collect(Collectors.toSet()));
    }

    @Test
    void copyObjectAttributeContent_copiesEachValueUnderItsPurpose() throws Exception {
        // given
        UUID source = UUID.randomUUID();
        UUID target = UUID.randomUUID();
        UUID connectorUuid = connectorDiscovery.getUuid();
        DataAttributeV3 primary = DataAttributeV3Builder.aDataAttribute().withName("signatureAlgorithm").build();
        DataAttributeV3 alternative = DataAttributeV3Builder.aDataAttribute().withName("altSignatureAlgorithm").build();
        storeOperationContent(source, connectorUuid, AttributeOperation.SIGN, null, primary);
        storeOperationContent(source, connectorUuid, AttributeOperation.SIGN,
                AttributeContentPurpose.CERTIFICATE_REQUEST_ALT_KEY, alternative);

        // when
        attributeEngine.copyObjectAttributeContent(Resource.CERTIFICATE_REQUEST, source, target);

        // then
        Assertions.assertEquals(Set.of("signatureAlgorithm"), signAttributeNames(target, null));
        Assertions
                .assertEquals(Set.of("altSignatureAlgorithm"),
                        signAttributeNames(target, AttributeContentPurpose.CERTIFICATE_REQUEST_ALT_KEY));
    }

    private Set<String> signAttributeNames(UUID objectUuid, String purpose) {
        return attributeEngine
                .getOperationDataAttributesContent(ObjectAttributeContentInfo
                        .builder(Resource.CERTIFICATE_REQUEST, objectUuid)
                        .operation(AttributeOperation.SIGN)
                        .purpose(purpose)
                        .build())
                .stream()
                .map(ResponseAttribute::getName)
                .collect(Collectors.toSet());
    }

    private void storeOperationContent(UUID objectUuid, UUID connectorUuid, String operation,
            DataAttributeV3 definition) throws Exception {
        storeOperationContent(objectUuid, connectorUuid, operation, null, definition);
    }

    private void storeOperationContent(UUID objectUuid, UUID connectorUuid, String operation, String purpose,
            DataAttributeV3 definition) throws Exception {
        attributeEngine.updateDataAttributeDefinitions(connectorUuid, operation, List.of(definition));
        attributeEngine
                .updateObjectDataAttributesContent(
                        ObjectAttributeContentInfo
                                .builder(Resource.CERTIFICATE_REQUEST, objectUuid)
                                .connector(connectorUuid)
                                .operation(operation)
                                .purpose(purpose)
                                .build(),
                        List
                                .of(new RequestAttributeV3(UUID.fromString(definition.getUuid()), definition.getName(),
                                        AttributeContentType.STRING, List.of(new StringAttributeContentV3("value")))));
    }

    @Test
    void validateUpdateDataAttributes_claimsTheOperation_ofADefinitionPublishedWithoutOne() throws AttributeException {
        // given: a listing call published the definition before anything said what it serves
        UUID connectorUuid = connectorDiscovery.getUuid();
        DataAttributeV3 definition = DataAttributeV3Builder.aDataAttribute().withName("digestAlgorithm").build();
        attributeEngine.updateDataAttributeDefinitions(connectorUuid, null, List.of(definition));

        // when
        attributeEngine
                .validateUpdateDataAttributes(connectorUuid, AttributeOperation.SIGN, List.of(definition), List.of());

        // then
        Assertions.assertEquals(AttributeOperation.SIGN, storedOperation(connectorUuid, definition));
    }

    @Test
    void updateDataAttributeDefinitions_keepsAnOperationAlreadyClaimed() throws AttributeException {
        // given
        UUID connectorUuid = connectorDiscovery.getUuid();
        DataAttributeV3 definition = DataAttributeV3Builder.aDataAttribute().withName("digestAlgorithm").build();
        attributeEngine.updateDataAttributeDefinitions(connectorUuid, AttributeOperation.SIGN, List.of(definition));

        // when: a later listing republishes it without an operation, then another operation validates against it
        attributeEngine.updateDataAttributeDefinitions(connectorUuid, null, List.of(definition));
        attributeEngine
                .validateUpdateDataAttributes(connectorUuid, AttributeOperation.WORKFLOW_FORMATTING,
                        List.of(definition), List.of());

        // then
        Assertions.assertEquals(AttributeOperation.SIGN, storedOperation(connectorUuid, definition));
    }

    @Test
    void validateUpdateDataAttributes_keepsTheOperationClaimed_whenAnotherOperationFillsACallbackDefinition()
            throws AttributeException {
        // given: a callback delivered the definition, and a first write claimed it
        UUID connectorUuid = connectorDiscovery.getUuid();
        DataAttributeV3 definition = DataAttributeV3Builder.aDataAttribute().withName("digestAlgorithm").build();
        attributeEngine.updateDataAttributeDefinitions(connectorUuid, null, List.of(definition));
        RequestAttribute content = RequestAttributeV3Builder
                .aCustomAttribute()
                .withUuid(definition.getUuid())
                .withName(definition.getName())
                .withStringContent("SHA-256")
                .build();
        attributeEngine
                .validateUpdateDataAttributes(connectorUuid, AttributeOperation.SIGN, List.of(), List.of(content));

        // when
        attributeEngine
                .validateUpdateDataAttributes(connectorUuid, AttributeOperation.WORKFLOW_FORMATTING, List.of(),
                        List.of(content));

        // then
        Assertions.assertEquals(AttributeOperation.SIGN, storedOperation(connectorUuid, definition));
    }

    @Test
    void updateDataAttributeDefinitions_keepsAClaimThatCommitsWhileARepublishRuns() throws AttributeException {
        // given
        UUID connectorUuid = connectorDiscovery.getUuid();
        DataAttributeV3 definition = DataAttributeV3Builder.aDataAttribute().withName("digestAlgorithm").build();
        attributeEngine.updateDataAttributeDefinitions(connectorUuid, null, List.of(definition));

        // when: the republish has loaded the definition before the claim commits
        inNewTransaction(() -> {
            storedOperation(connectorUuid, definition);
            inNewTransaction(() -> publish(connectorUuid, AttributeOperation.SIGN, definition));
            publish(connectorUuid, null, definition);
        });

        // then
        Assertions.assertEquals(AttributeOperation.SIGN, storedOperation(connectorUuid, definition));
    }

    @Test
    void updateDataAttributeDefinitions_keepsTheFirstCommittedClaim_whenAnotherOperationClaimsConcurrently()
            throws AttributeException {
        // given
        UUID connectorUuid = connectorDiscovery.getUuid();
        DataAttributeV3 definition = DataAttributeV3Builder.aDataAttribute().withName("digestAlgorithm").build();
        attributeEngine.updateDataAttributeDefinitions(connectorUuid, null, List.of(definition));

        // when: the second claim has loaded the definition before the first claim commits
        inNewTransaction(() -> {
            storedOperation(connectorUuid, definition);
            inNewTransaction(() -> publish(connectorUuid, AttributeOperation.SIGN, definition));
            publish(connectorUuid, AttributeOperation.WORKFLOW_FORMATTING, definition);
        });

        // then
        Assertions.assertEquals(AttributeOperation.SIGN, storedOperation(connectorUuid, definition));
    }

    @Test
    void validateUpdateDataAttributes_advancesUpdatedAt_whenItClaimsTheOperation() throws AttributeException {
        // given: a callback delivered the definition before any operation claimed it
        UUID connectorUuid = connectorDiscovery.getUuid();
        DataAttributeV3 definition = DataAttributeV3Builder.aDataAttribute().withName("digestAlgorithm").build();
        attributeEngine.updateDataAttributeDefinitions(connectorUuid, null, List.of(definition));
        LocalDateTime published = LocalDateTime.of(2020, 1, 1, 0, 0);
        UUID definitionUuid = storedDefinition(connectorUuid, definition).getUuid();
        inNewTransaction(() -> entityManager
                .createQuery("UPDATE AttributeDefinition ad SET ad.updatedAt = :published WHERE ad.uuid = :uuid")
                .setParameter("published", published)
                .setParameter("uuid", definitionUuid)
                .executeUpdate());
        RequestAttribute content = RequestAttributeV3Builder
                .aCustomAttribute()
                .withUuid(definition.getUuid())
                .withName(definition.getName())
                .withStringContent("SHA-256")
                .build();

        // when
        attributeEngine
                .validateUpdateDataAttributes(connectorUuid, AttributeOperation.SIGN, List.of(), List.of(content));

        // then
        AttributeDefinition claimed = storedDefinition(connectorUuid, definition);
        Assertions.assertEquals(AttributeOperation.SIGN, claimed.getOperation());
        Assertions.assertTrue(claimed.getUpdatedAt().isAfter(published), "updated_at: " + claimed.getUpdatedAt());
    }

    // ── RefusedAttributeNames ─────────────────────────────────────────────────

    @Nested
    class RefusedAttributeNames {

        @Test
        void namesTheAttribute_whenItIsSentInAnotherVersionThanItsDefinition() {
            // given
            DataAttributeV3 definition = aDataAttribute().withName("placement").build();
            var sentAsV2 = new RequestAttributeV2(UUID.fromString(definition.getUuid()), definition.getName(),
                    AttributeContentType.STRING, List.of(new StringAttributeContentV2("value")));
            publish(null, null, definition);

            // when
            ThrowingCallable validate = () -> attributeEngine
                    .validateUpdateDataAttributes(null, null, List.of(definition), List.of(sentAsV2));

            // then
            assertThatThrownBy(validate)
                    .isInstanceOfSatisfying(ValidationException.class,
                            refusal -> assertThat(extractRefusedNames(refusal)).containsExactly(definition.getName()))
                    .hasMessageContaining("must be sent with");
        }

        @Test
        void namesTheAttribute_whenARequiredAttributeIsMissing() {
            // given
            DataAttributeV3 requiredDefinition = aDataAttribute().withName("placement").build();
            requiredDefinition.getProperties().setRequired(true);
            publish(null, null, requiredDefinition);

            // when
            ThrowingCallable validate = () -> attributeEngine
                    .validateUpdateDataAttributes(null, null, List.of(requiredDefinition), List.of());

            // then
            assertThatThrownBy(validate)
                    .isInstanceOfSatisfying(ValidationException.class,
                            refusal -> assertThat(extractRefusedNames(refusal))
                                    .containsExactly(requiredDefinition.getName()))
                    .hasMessageContaining("is not provided");
        }

        @Test
        void namesTheCustomAttribute_whenTheResourceIsNotAssociatedWithIt() {
            // given
            var notAssociated = customAttributeRequest(departmentCustomAttribute,
                    new StringAttributeContentV3("Sales"));

            // when
            ThrowingCallable validate = () -> attributeEngine
                    .validateCustomAttributesContent(Resource.SIGNING_PROFILE, List.of(notAssociated));

            // then
            assertThatThrownBy(validate)
                    .isInstanceOfSatisfying(ValidationException.class,
                            refusal -> assertThat(extractRefusedNames(refusal))
                                    .containsExactly(departmentCustomAttribute.getName()))
                    .hasMessageContaining("is not associated with it");
        }

        @Test
        void namesTheAttributeWithItsDefinitionsMessage_whenItsContentBreaksAConstraint() {
            // given
            var definitionsMessage = "Unicode version must be six digits";
            DataAttributeV3 definition = buildDefinitionRequiringSixDigits(definitionsMessage);
            var notSixDigits = buildRequestWithContent(definition, "abc");
            publish(null, null, definition);

            // when
            ThrowingCallable validate = () -> attributeEngine
                    .validateUpdateDataAttributes(null, null, List.of(definition), List.of(notSixDigits));

            // then
            assertThatThrownBy(validate)
                    .isInstanceOfSatisfying(ValidationException.class,
                            refusal -> assertThat(extractRefusedCauses(refusal))
                                    .containsExactly(new ProblemCauseDto(definition.getName(), definitionsMessage)));
        }

        @Test
        void namesTheAttributeInTheMessage_whenItsContentBreaksAConstraint() {
            // given
            var definitionsMessage = "Unicode version must be six digits";
            DataAttributeV3 definition = buildDefinitionRequiringSixDigits(definitionsMessage);
            var notSixDigits = buildRequestWithContent(definition, "abc");
            publish(null, null, definition);

            // when
            ThrowingCallable validate = () -> attributeEngine
                    .validateUpdateDataAttributes(null, null, List.of(definition), List.of(notSixDigits));

            // then
            assertThatThrownBy(validate)
                    .isInstanceOfSatisfying(ValidationException.class,
                            refusal -> assertThat(refusal.getErrors())
                                    .extracting(ValidationError::getErrorDescription)
                                    .containsExactly(definition.getName() + ": " + definitionsMessage));
        }

        @Test
        void namesTheAttribute_whenItsExtensionValueBreaksTheExtensionsType() {
            // given
            var extensionOid = "1.3.6.1.4.1.99999.5.6";
            Map<String, OidRecord> savedCache = OidHandler.getOidCache(OidCategory.CERTIFICATE_EXTENSION);
            try {
                ensureOidCached(OidCategory.CERTIFICATE_EXTENSION, extensionOid,
                        OidRecord
                                .builder()
                                .displayName("Two Integers Extension")
                                .valueEncoding(ExtensionValueEncoding.DER)
                                .valueSchema("""
                                        M DEFINITIONS IMPLICIT TAGS ::= BEGIN
                                        Ext ::= SEQUENCE { a INTEGER, b INTEGER }
                                        END""")
                                .build());
                DataAttributeV3 definition = buildDefinitionMappedToExtension(extensionOid);
                var missingMember = buildRequestWithContent(definition, "{\"a\":1}");
                publish(null, null, definition);

                // when
                ThrowingCallable validate = () -> attributeEngine
                        .validateUpdateDataAttributes(null, null, List.of(definition), List.of(missingMember));

                // then
                assertThatThrownBy(validate)
                        .isInstanceOfSatisfying(ValidationException.class,
                                refusal -> assertThat(extractRefusedNames(refusal))
                                        .containsExactly(definition.getName()))
                        .hasMessageContaining("Extension value of attribute");
            } finally {
                OidHandler
                        .cacheOidCategory(OidCategory.CERTIFICATE_EXTENSION,
                                savedCache != null ? new HashMap<>(savedCache) : new HashMap<>());
            }
        }

        // ── Helpers ───────────────────────────────────────────────────────────

        private static List<String> extractRefusedNames(ValidationException refusal) {
            return refusal
                    .getErrors()
                    .stream()
                    .filter(ValidationErrorWithProblemCause.class::isInstance)
                    .map(error -> ((ValidationErrorWithProblemCause) error).cause().getName())
                    .toList();
        }

        private static DataAttributeV3 buildDefinitionRequiringSixDigits(String errorMessage) {
            DataAttributeV3 definition = aDataAttribute().withName("unicodeVersion").build();
            definition.setConstraints(List.of(new RegexpAttributeConstraint(null, errorMessage, "^[0-9]{6}$")));
            return definition;
        }

        private static DataAttributeV3 buildDefinitionMappedToExtension(String extensionOid) {
            ExtensionMappedField field = new ExtensionMappedField();
            field.setFieldType(FieldType.EXTENSION);
            field.setExtensionOid(extensionOid);
            FieldMapping mapping = new FieldMapping();
            mapping.setObjectType(ObjectType.X509_CERTIFICATE);
            mapping.setFields(List.of(field));
            DataAttributeV3 definition = aDataAttribute().withName("serviceIdentity").build();
            definition.setFieldMapping(mapping);
            return definition;
        }

        private static RequestAttribute buildRequestWithContent(DataAttributeV3 definition, String content) {
            return aCustomAttribute()
                    .withUuid(UUID.fromString(definition.getUuid()))
                    .withName(definition.getName())
                    .withStringContent(content)
                    .build();
        }

        private static List<ProblemCauseDto> extractRefusedCauses(ValidationException refusal) {
            return refusal
                    .getErrors()
                    .stream()
                    .filter(ValidationErrorWithProblemCause.class::isInstance)
                    .map(error -> ((ValidationErrorWithProblemCause) error).cause())
                    .toList();
        }
    }

    // ── DataAttributeIdentity ─────────────────────────────────────────────────

    @Nested
    class DataAttributeIdentity {

        @Test
        void rejectsDataAttribute_whenUuidIdentifiesAReplacedDefinition() {
            // given
            var replacedUuid = UUID.randomUUID();
            DataAttributeV3 replaced = aDataAttribute().withUuid(replacedUuid).withName("identifiedAttribute").build();
            DataAttributeV3 current = aDataAttribute().withName(replaced.getName()).build();
            var request = aCustomAttribute()
                    .withUuid(replacedUuid)
                    .withName(replaced.getName())
                    .withStringContent("value")
                    .build();
            publish(null, null, replaced);
            publish(null, null, current);

            // when
            ThrowingCallable validate = () -> attributeEngine
                    .validateUpdateDataAttributes(null, null, List.of(current), List.of(request));

            // then
            assertThatThrownBy(validate)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining("identifiedAttribute")
                    .hasMessageContaining(replacedUuid.toString());
        }

        @Test
        void reportsOnlyTheUuidMismatch_whenRequiredAttributeHasAnotherUuid() {
            // given
            DataAttributeV3 requiredDefinition = aDataAttribute().withName("identifiedAttribute").build();
            requiredDefinition.getProperties().setRequired(true);
            var mismatchedUuid = UUID.randomUUID();
            var request = aCustomAttribute()
                    .withUuid(mismatchedUuid)
                    .withName(requiredDefinition.getName())
                    .withStringContent("value")
                    .build();
            publish(null, null, requiredDefinition);

            // when
            ThrowingCallable validate = () -> attributeEngine
                    .validateUpdateDataAttributes(null, null, List.of(requiredDefinition), List.of(request));

            // then
            assertThatThrownBy(validate)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining(mismatchedUuid.toString())
                    .hasMessageNotContaining("is not provided");
        }

        @Test
        void rejectsDataAttribute_whenUuidIsNotTheDefinitionsUuid() {
            // given
            DataAttributeV3 definition = aDataAttribute().withName("identifiedAttribute").build();
            var staleUuid = UUID.randomUUID();
            var request = aCustomAttribute()
                    .withUuid(staleUuid)
                    .withName(definition.getName())
                    .withStringContent("value")
                    .build();
            publish(null, null, definition);

            // when
            ThrowingCallable validate = () -> attributeEngine
                    .validateUpdateDataAttributes(null, null, List.of(definition), List.of(request));

            // then
            assertThatThrownBy(validate)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining("identifiedAttribute")
                    .hasMessageContaining(staleUuid.toString());
        }

        @Test
        void rejectsDataAttribute_whenUuidIsMissing() {
            // given
            DataAttributeV3 definition = aDataAttribute().withName("identifiedAttribute").build();
            var requestWithoutUuid = aCustomAttribute()
                    .withName(definition.getName())
                    .withStringContent("value")
                    .build();
            publish(null, null, definition);

            // when
            ThrowingCallable validate = () -> attributeEngine
                    .validateUpdateDataAttributes(null, null, List.of(definition), List.of(requestWithoutUuid));

            // then
            assertThatThrownBy(validate)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining("identifiedAttribute")
                    .hasMessageContaining("no uuid");
        }

        @Test
        void throwsValidationException_whenCreatingContentWithAnotherUuid() {
            // given
            DataAttributeV3 definition = aDataAttribute().withName("identifiedAttribute").build();
            var mismatchedUuid = UUID.randomUUID();
            var request = aCustomAttribute()
                    .withUuid(mismatchedUuid)
                    .withName(definition.getName())
                    .withStringContent("value")
                    .build();
            publish(null, null, definition);
            var info = ObjectAttributeContentInfo.builder(Resource.CERTIFICATE, certificate.getUuid()).build();

            // when
            ThrowingCallable create = () -> attributeEngine.createObjectDataAttributesContent(info, List.of(request));

            // then
            assertThatThrownBy(create)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining("identifiedAttribute")
                    .hasMessageContaining(mismatchedUuid.toString());
        }

        @Test
        void throwsValidationException_whenUpdatingContentWithAnotherUuid() {
            // given
            DataAttributeV3 definition = aDataAttribute().withName("identifiedAttribute").build();
            var mismatchedUuid = UUID.randomUUID();
            var request = aCustomAttribute()
                    .withUuid(mismatchedUuid)
                    .withName(definition.getName())
                    .withStringContent("value")
                    .build();
            publish(null, null, definition);
            var info = ObjectAttributeContentInfo.builder(Resource.CERTIFICATE, certificate.getUuid()).build();

            // when
            ThrowingCallable update = () -> attributeEngine.updateObjectDataAttributesContent(info, List.of(request));

            // then
            assertThatThrownBy(update)
                    .isInstanceOf(ValidationException.class)
                    .hasMessageContaining("identifiedAttribute")
                    .hasMessageContaining(mismatchedUuid.toString());
        }
    }

    // ── DefinitionRewrites ────────────────────────────────────────────────────

    @Nested
    class DefinitionRewrites {

        @Test
        void skipsUpdate_whenConnectorResubmitsAnUnchangedDataAttribute() {
            // given
            UUID attributeUuid = UUID.randomUUID();
            inNewTransaction(() -> register(createIssueAttribute(attributeUuid)));

            // when
            long updates = countDefinitionUpdates(() -> register(createIssueAttribute(attributeUuid)));

            // then
            assertThat(updates).isZero();
        }

        @Test
        void skipsUpdate_whenConnectorResubmitsUnchangedDefaultContent() {
            // given
            UUID attributeUuid = UUID.randomUUID();
            var defaultValue = "default value";
            inNewTransaction(() -> register(setDefaultValue(createIssueAttribute(attributeUuid), defaultValue)));

            // when
            long updates = countDefinitionUpdates(
                    () -> register(setDefaultValue(createIssueAttribute(attributeUuid), defaultValue)));

            // then
            assertThat(updates).isZero();
        }

        @Test
        void skipsUpdate_whenConnectorResubmitsUnchangedEncryptedDefaultContent() {
            // given
            UUID attributeUuid = UUID.randomUUID();
            var secretDefault = "secret default";
            inNewTransaction(() -> register(
                    setEncryptedProtection(setDefaultValue(createIssueAttribute(attributeUuid), secretDefault))));

            // when
            long updates = countDefinitionUpdates(() -> register(
                    setEncryptedProtection(setDefaultValue(createIssueAttribute(attributeUuid), secretDefault))));

            // then
            assertThat(updates).isZero();
        }

        @Test
        void handsBackPlaceholders_whenConnectorResubmitsUnchangedEncryptedDefaultContent() {
            // given
            UUID attributeUuid = UUID.randomUUID();
            var secretDefault = "secret default";
            inNewTransaction(() -> register(
                    setEncryptedProtection(setDefaultValue(createIssueAttribute(attributeUuid), secretDefault))));
            DataAttributeV2 resubmitted = setEncryptedProtection(
                    setDefaultValue(createIssueAttribute(attributeUuid), secretDefault));

            // when
            inNewTransaction(() -> register(resubmitted));

            // then
            assertThat(resubmitted.getContent()).singleElement().satisfies(content -> {
                assertThat(content.getReference()).isEqualTo(DEFAULT_CONTENT_REFERENCE);
                assertThat(content.getData()).isNull();
            });
        }

        @Test
        void storesNewDescription_whenConnectorChangesIt() {
            // given
            UUID attributeUuid = UUID.randomUUID();
            inNewTransaction(() -> register(createIssueAttribute(attributeUuid)));
            var changedDescription = "Changed description";
            DataAttributeV2 changed = createIssueAttribute(attributeUuid);
            changed.setDescription(changedDescription);

            // when
            inNewTransaction(() -> register(changed));

            // then
            AttributeDefinition reloaded = inNewTransaction(
                    () -> attributeDefinitionRepository.findByAttributeUuid(attributeUuid).orElseThrow());
            assertThat(reloaded.getDefinition().getDescription()).isEqualTo(changedDescription);
        }

        @Test
        void storesNewDescriptionWithoutOptions_whenConnectorChangesAnExtensibleListAttribute() {
            // given
            UUID attributeUuid = UUID.randomUUID();
            inNewTransaction(() -> register(makeExtensibleListWithOption(createIssueAttribute(attributeUuid))));
            var changedDescription = "Changed description";
            DataAttributeV2 changed = makeExtensibleListWithOption(createIssueAttribute(attributeUuid));
            changed.setDescription(changedDescription);

            // when
            inNewTransaction(() -> register(changed));

            // then
            AttributeDefinition reloaded = inNewTransaction(
                    () -> attributeDefinitionRepository.findByAttributeUuid(attributeUuid).orElseThrow());
            List<AttributeContent> storedOptions = reloaded.getDefinition().getContent();
            assertThat(reloaded.getDefinition().getDescription()).isEqualTo(changedDescription);
            assertThat(storedOptions).isNull();
        }

        @ParameterizedTest(name = "{1}")
        @MethodSource("changedIssueAttributes")
        void writesDefinition_whenConnectorChangesIt(UnaryOperator<DataAttributeV2> original,
                UnaryOperator<DataAttributeV2> change) {
            // given
            UUID attributeUuid = UUID.randomUUID();
            inNewTransaction(() -> register(original.apply(createIssueAttribute(attributeUuid))));

            // when
            long updates = countDefinitionUpdates(
                    () -> register(change.apply(original.apply(createIssueAttribute(attributeUuid)))));

            // then
            assertThat(updates).isEqualTo(1);
        }

        @Test
        void skipsUpdate_whenConnectorResubmitsAnUnchangedGroupAttribute() {
            // given
            UUID attributeUuid = UUID.randomUUID();
            inNewTransaction(() -> register(createGroupAttribute(attributeUuid)));

            // when
            long updates = countDefinitionUpdates(() -> register(createGroupAttribute(attributeUuid)));

            // then
            assertThat(updates).isZero();
        }

        @Test
        void storesNewCallback_whenConnectorChangesAGroupAttribute() {
            // given
            UUID attributeUuid = UUID.randomUUID();
            inNewTransaction(() -> register(createGroupAttribute(attributeUuid)));
            var changedCallbackContext = "/changed-callback";
            GroupAttributeV3 changed = createGroupAttribute(attributeUuid);
            changed.getAttributeCallback().setCallbackContext(changedCallbackContext);

            // when
            long updates = countDefinitionUpdates(() -> register(changed));

            // then
            AttributeDefinition reloaded = inNewTransaction(
                    () -> attributeDefinitionRepository.findByAttributeUuid(attributeUuid).orElseThrow());
            AttributeCallback storedCallback = AttributeVersionHelper
                    .getGroupAttributeCallback(reloaded.getDefinition());
            assertThat(updates).isEqualTo(1);
            assertThat(storedCallback.getCallbackContext()).isEqualTo(changedCallbackContext);
        }

        @ParameterizedTest(name = "{0} {1}")
        @MethodSource("encryptedDefaultsAsConnectorsSendThem")
        void skipsUpdate_whenConnectorResubmitsAnUnchangedEncryptedDefaultOfThatType(AttributeContentType contentType,
                Serializable sentValue) {
            // given
            UUID attributeUuid = UUID.randomUUID();
            inNewTransaction(
                    () -> register(createAttributeWithEncryptedDefault(attributeUuid, contentType, sentValue)));

            // when
            long updates = countDefinitionUpdates(
                    () -> register(createAttributeWithEncryptedDefault(attributeUuid, contentType, sentValue)));

            // then
            assertThat(updates).isZero();
        }

        @ParameterizedTest(name = "{0}")
        @MethodSource("undecryptableCiphertexts")
        void rewritesEncryptedDefault_whenItsStoredCiphertextDoesNotDecrypt(List<String> storedCiphertext) {
            // given
            UUID attributeUuid = UUID.randomUUID();
            var secretDefault = "secret default";
            inNewTransaction(() -> register(
                    setEncryptedProtection(setDefaultValue(createIssueAttribute(attributeUuid), secretDefault))));
            inNewTransaction(() -> replaceStoredCiphertext(attributeUuid, storedCiphertext));

            // when
            long updates = countDefinitionUpdates(() -> register(
                    setEncryptedProtection(setDefaultValue(createIssueAttribute(attributeUuid), secretDefault))));

            // then
            AttributeDefinition reloaded = inNewTransaction(
                    () -> attributeDefinitionRepository.findByAttributeUuid(attributeUuid).orElseThrow());
            String storedPlaintext = SecretsUtil
                    .decodeAndDecryptSecretString(reloaded.getEncryptedData().getFirst(), SecretEncodingVersion.V1);
            assertThat(updates).isEqualTo(1);
            assertThat(storedPlaintext).isEqualTo(secretDefault);
        }

        // ── Helpers ───────────────────────────────────────────────────────────

        private static final String DEFAULT_CONTENT_REFERENCE = "default";

        /**
         * Values as connector JSON deserializes them: dates and times as text, numbers as {@code Double} or
         * {@code Integer}, objects as maps.
         */
        private static Stream<Arguments> encryptedDefaultsAsConnectorsSendThem() {
            return Stream
                    .of(Arguments.of(AttributeContentType.DATE, "2026-11-26"),
                            Arguments.of(AttributeContentType.TIME, "10:15:30"),
                            Arguments.of(AttributeContentType.DATETIME, "2026-11-26T10:15:30Z"),
                            Arguments.of(AttributeContentType.DATETIME, "2026-11-26T10:15:30.000Z"),
                            Arguments.of(AttributeContentType.FLOAT, 1.5d),
                            Arguments.of(AttributeContentType.FLOAT, 3.14159265d),
                            Arguments.of(AttributeContentType.FLOAT, 2),
                            Arguments.of(AttributeContentType.OBJECT, new LinkedHashMap<>(Map.of("size", 1))),
                            Arguments.of(AttributeContentType.SECRET, new LinkedHashMap<>(Map.of("secret", "s3cr3t"))));
        }

        /** Stored ciphertext that does not decrypt: an entry a hand edit left empty, and text that is no ciphertext. */
        private static Stream<Named<List<String>>> undecryptableCiphertexts() {
            return Stream
                    .of(Named.of("missing entry", Arrays.asList((String) null)),
                            Named.of("not ciphertext", List.of("not-a-valid-secret")));
        }

        private static Stream<Arguments> changedIssueAttributes() {
            UnaryOperator<DataAttributeV2> plain = UnaryOperator.identity();
            UnaryOperator<DataAttributeV2> withDefault = attribute -> setDefaultValue(attribute, "first");
            UnaryOperator<DataAttributeV2> encryptedWithDefault = attribute -> setEncryptedProtection(
                    setDefaultValue(attribute, "first secret"));
            UnaryOperator<DataAttributeV2> changeDescription = attribute -> {
                attribute.setDescription("Changed description");
                return attribute;
            };
            UnaryOperator<DataAttributeV2> changeGroupProperty = attribute -> {
                attribute.getProperties().setGroup("Changed group");
                return attribute;
            };
            UnaryOperator<DataAttributeV2> addConstraint = attribute -> {
                attribute
                        .setConstraints(List
                                .of(new RegexpAttributeConstraint("Lower case", "Only lower case letters",
                                        "^[a-z]+$")));
                return attribute;
            };
            UnaryOperator<DataAttributeV2> addCallback = attribute -> {
                AttributeCallback callback = new AttributeCallback();
                callback.setCallbackContext("/v1/values");
                callback.setCallbackMethod("GET");
                attribute.setAttributeCallback(callback);
                return attribute;
            };
            UnaryOperator<DataAttributeV2> changeDefault = attribute -> setDefaultValue(attribute, "second");
            UnaryOperator<DataAttributeV2> changeEncryptedDefault = attribute -> setDefaultValue(attribute,
                    "second secret");
            UnaryOperator<DataAttributeV2> encryptedDecimalDefault = attribute -> {
                attribute.setContentType(AttributeContentType.FLOAT);
                return setEncryptedProtection(setDefaultValue(attribute, 3.14159265d));
            };
            UnaryOperator<DataAttributeV2> changeBeyondFloatPrecision = attribute -> setDefaultValue(attribute,
                    3.14159266d);
            return Stream
                    .of(Arguments.of(plain, named("description", changeDescription)),
                            Arguments.of(plain, named("property no column mirrors", changeGroupProperty)),
                            Arguments.of(plain, named("constraint", addConstraint)),
                            Arguments.of(plain, named("callback", addCallback)),
                            Arguments.of(withDefault, named("default content", changeDefault)),
                            Arguments
                                    .of(encryptedWithDefault,
                                            named("encrypted default content", changeEncryptedDefault)),
                            Arguments
                                    .of(encryptedDecimalDefault, named("encrypted decimal beyond float precision",
                                            changeBeyondFloatPrecision)));
        }

        private static Named<UnaryOperator<DataAttributeV2>> named(String change,
                UnaryOperator<DataAttributeV2> operator) {
            return Named.of(change, operator);
        }

        /** An issue attribute as an authority connector declares it on every issuance: a fresh instance each time. */
        private static DataAttributeV2 createIssueAttribute(UUID attributeUuid) {
            DataAttributeV2 issueAttribute = new DataAttributeV2();
            issueAttribute.setUuid(attributeUuid.toString());
            issueAttribute.setName("perIssuance");
            issueAttribute.setDescription("Issue attribute");
            issueAttribute.setContentType(AttributeContentType.STRING);
            DataAttributeProperties properties = new DataAttributeProperties();
            properties.setLabel("Per issuance");
            issueAttribute.setProperties(properties);
            return issueAttribute;
        }

        /** Sets default content typed as a connector response deserializes it. */
        private static DataAttributeV2 setDefaultValue(DataAttributeV2 attribute, Serializable value) {
            BaseAttributeContentV2<Serializable> content = new BaseAttributeContentV2<>();
            content.setReference(DEFAULT_CONTENT_REFERENCE);
            content.setData(value);
            attribute.setContent(List.of(content));
            return attribute;
        }

        /** Declares the protection level a connector sets for content the platform must encrypt at rest. */
        private static DataAttributeV2 setEncryptedProtection(DataAttributeV2 attribute) {
            attribute.getProperties().setProtectionLevel(ProtectionLevel.ENCRYPTED);
            return attribute;
        }

        private static DataAttributeV2 createAttributeWithEncryptedDefault(UUID attributeUuid,
                AttributeContentType contentType, Serializable defaultValue) {
            DataAttributeV2 attribute = setEncryptedProtection(
                    setDefaultValue(createIssueAttribute(attributeUuid), defaultValue));
            attribute.setContentType(contentType);
            return attribute;
        }

        private static DataAttributeV2 makeExtensibleListWithOption(DataAttributeV2 attribute) {
            setDefaultValue(attribute, "option");
            attribute.getProperties().setList(true);
            attribute.getProperties().setExtensibleList(true);
            return attribute;
        }

        private static GroupAttributeV3 createGroupAttribute(UUID attributeUuid) {
            GroupAttributeV3 groupAttribute = new GroupAttributeV3();
            groupAttribute.setUuid(attributeUuid.toString());
            groupAttribute.setName("perIssuanceGroup");
            AttributeCallback callback = new AttributeCallback();
            callback.setCallbackContext("/callback");
            callback.setCallbackMethod("GET");
            groupAttribute.setAttributeCallback(callback);
            return groupAttribute;
        }

        private void register(BaseAttribute attribute) {
            publish(connectorAuthority.getUuid(), null, attribute);
        }

        private void replaceStoredCiphertext(UUID attributeUuid, List<String> ciphertext) {
            AttributeDefinition stored = attributeDefinitionRepository.findByAttributeUuid(attributeUuid).orElseThrow();
            stored.setEncryptedData(ciphertext);
            attributeDefinitionRepository.save(stored);
        }

        /** Counts the attribute definition rows the work updates when it runs in its own transaction. */
        private long countDefinitionUpdates(Runnable work) {
            Statistics statistics = entityManagerFactory.unwrap(SessionFactory.class).getStatistics();
            boolean statisticsWereEnabled = statistics.isStatisticsEnabled();
            statistics.setStatisticsEnabled(true);
            try {
                statistics.clear();
                inNewTransaction(() -> {
                    work.run();
                    entityManager.flush();
                });
                return attributeDefinitionUpdateCount(statistics);
            } finally {
                statistics.setStatisticsEnabled(statisticsWereEnabled);
            }
        }
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private void publish(UUID connectorUuid, String operation, BaseAttribute definition) {
        try {
            attributeEngine.updateDataAttributeDefinitions(connectorUuid, operation, List.of(definition));
        } catch (AttributeException e) {
            throw new IllegalStateException(e);
        }
    }

    private String storedOperation(UUID connectorUuid, DataAttributeV3 definition) {
        return storedDefinition(connectorUuid, definition).getOperation();
    }

    private AttributeDefinition storedDefinition(UUID connectorUuid, DataAttributeV3 definition) {
        return attributeDefinitionRepository
                .findByTypeAndConnectorUuidAndAttributeUuidAndName(AttributeType.DATA, connectorUuid,
                        UUID.fromString(definition.getUuid()), definition.getName())
                .orElseThrow();
    }

    private RequestAttributeV3 registerDataAttributeWithValue(String name) throws AttributeException {
        DataAttributeV3 attribute = aDataAttribute().withName(name).build();
        attributeEngine.updateDataAttributeDefinitions(null, null, List.of(attribute));
        return aCustomAttribute()
                .withUuid(attribute.getUuid())
                .withName(name)
                .withStringContent(name + "-value")
                .build();
    }
}
