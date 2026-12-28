package com.otilm.core.integration.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.github.tomakehurst.wiremock.WireMockServer;
import com.github.tomakehurst.wiremock.client.WireMock;
import com.github.tomakehurst.wiremock.http.Request;
import com.otilm.api.exception.AlreadyExistException;
import com.otilm.api.exception.AttributeException;
import com.otilm.api.exception.ConnectorException;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.client.approvalprofile.ApprovalProfileDto;
import com.otilm.api.model.client.approvalprofile.ApprovalProfileRelationDto;
import com.otilm.api.model.client.attribute.RequestAttribute;
import com.otilm.api.model.client.attribute.RequestAttributeV2;
import com.otilm.api.model.client.attribute.RequestAttributeV3;
import com.otilm.api.model.client.connector.v2.ConnectorVersion;
import com.otilm.api.model.client.raprofile.ActivateAcmeForRaProfileRequestDto;
import com.otilm.api.model.client.raprofile.ActivateCmpForRaProfileRequestDto;
import com.otilm.api.model.client.raprofile.ActivateScepForRaProfileRequestDto;
import com.otilm.api.model.client.raprofile.AddRaProfileRequestDto;
import com.otilm.api.model.client.raprofile.EditRaProfileRequestDto;
import com.otilm.api.model.client.raprofile.RaProfileAcmeDetailResponseDto;
import com.otilm.api.model.client.raprofile.RaProfileCmpDetailResponseDto;
import com.otilm.api.model.client.raprofile.RaProfileScepDetailResponseDto;
import com.otilm.api.model.common.BulkActionMessageDto;
import com.otilm.api.model.common.NameAndUuidDto;
import com.otilm.api.model.common.attribute.common.AttributeVersion;
import com.otilm.api.model.common.attribute.common.BaseAttribute;
import com.otilm.api.model.common.attribute.common.content.AttributeContentType;
import com.otilm.api.model.common.attribute.common.properties.DataAttributeProperties;
import com.otilm.api.model.common.attribute.v2.DataAttributeV2;
import com.otilm.api.model.common.attribute.v2.content.BaseAttributeContentV2;
import com.otilm.api.model.common.attribute.v2.content.StringAttributeContentV2;
import com.otilm.api.model.common.attribute.v3.DataAttributeV3;
import com.otilm.api.model.common.attribute.v3.mapping.FieldMapping;
import com.otilm.api.model.common.attribute.v3.mapping.FieldType;
import com.otilm.api.model.common.attribute.v3.mapping.ObjectType;
import com.otilm.api.model.common.attribute.v3.mapping.RdnMappedField;
import com.otilm.api.model.common.attribute.v3.mapping.ValueSourceType;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.certificate.CertificateType;
import com.otilm.api.model.core.certificate.SupportedCertificateTypeDto;
import com.otilm.api.model.core.connector.ConnectorStatus;
import com.otilm.api.model.core.connector.FunctionGroupCode;
import com.otilm.api.model.core.raprofile.AttributeSetMergeMode;
import com.otilm.api.model.core.raprofile.RaProfileCertificateRequestAttributesUpdateDto;
import com.otilm.api.model.core.raprofile.RaProfileCertificateValidationSettingsUpdateDto;
import com.otilm.api.model.core.raprofile.RaProfileDto;
import com.otilm.api.model.core.raprofile.ValueSourceBindingDto;
import com.otilm.core.attribute.engine.AttributeEngine;
import com.otilm.core.attribute.engine.records.ObjectAttributeContentInfo;
import com.otilm.core.dao.entity.ApprovalProfile;
import com.otilm.core.dao.entity.ApprovalProfileRelation;
import com.otilm.core.dao.entity.AuthorityInstanceReference;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.entity.CertificateContent;
import com.otilm.core.dao.entity.ComplianceProfile;
import com.otilm.core.dao.entity.Connector;
import com.otilm.core.dao.entity.Connector2FunctionGroup;
import com.otilm.core.dao.entity.FunctionGroup;
import com.otilm.core.dao.entity.RaProfile;
import com.otilm.core.dao.entity.RaProfileProtocolAttribute;
import com.otilm.core.dao.entity.acme.AcmeProfile;
import com.otilm.core.dao.entity.cmp.CmpProfile;
import com.otilm.core.dao.entity.scep.ScepProfile;
import com.otilm.core.dao.repository.AcmeProfileRepository;
import com.otilm.core.dao.repository.ApprovalProfileRelationRepository;
import com.otilm.core.dao.repository.AuthorityInstanceReferenceRepository;
import com.otilm.core.dao.repository.CertificateContentRepository;
import com.otilm.core.dao.repository.CertificateRepository;
import com.otilm.core.dao.repository.ComplianceProfileAssociationRepository;
import com.otilm.core.dao.repository.ComplianceProfileRepository;
import com.otilm.core.dao.repository.Connector2FunctionGroupRepository;
import com.otilm.core.dao.repository.ConnectorInterfaceRepository;
import com.otilm.core.dao.repository.ConnectorRepository;
import com.otilm.core.dao.repository.FunctionGroupRepository;
import com.otilm.core.dao.repository.RaProfileProtocolAttributeRepository;
import com.otilm.core.dao.repository.RaProfileRepository;
import com.otilm.core.dao.repository.cmp.CmpProfileRepository;
import com.otilm.core.dao.repository.scep.ScepProfileRepository;
import com.otilm.core.model.auth.ResourceAction;
import com.otilm.core.security.authz.SecuredParentUUID;
import com.otilm.core.security.authz.SecuredUUID;
import com.otilm.core.security.authz.SecurityFilter;
import com.otilm.core.service.ApprovalProfileData;
import com.otilm.core.service.ApprovalProfileExternalService;
import com.otilm.core.service.AuthorityInstanceExternalService;
import com.otilm.core.service.RaProfileExternalService;
import com.otilm.core.service.RaProfileInternalService;
import com.otilm.core.service.writer.RaProfileWriter;
import com.otilm.core.util.AttributeDefinitionUtils;
import com.otilm.core.util.CertificateUtil;
import com.otilm.core.util.CvcFixtures;
import com.otilm.core.util.LockContention;
import com.otilm.core.util.LoopbackWireMock;
import com.otilm.core.util.MetaDefinitions;
import com.otilm.core.util.PkiFixtures;
import com.otilm.core.util.WireMockResponseGate;
import com.otilm.core.util.builders.AuthorityFixtures;
import com.otilm.core.util.builders.ComplianceProfileFixtures;
import com.otilm.core.util.builders.V3ConnectorStubs;
import com.otilm.core.util.mocks.AuthorityV2ConnectorStubs;
import java.nio.charset.StandardCharsets;
import java.security.cert.CertificateEncodingException;
import java.security.cert.X509Certificate;
import java.util.Base64;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.concurrent.DelegatingSecurityContextCallable;
import org.springframework.security.concurrent.DelegatingSecurityContextExecutorService;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.context.request.RequestAttributes;
import org.springframework.web.context.request.RequestContextHolder;

import static com.otilm.core.util.PkiFixtures.intermediateCa;
import static com.otilm.core.util.PkiFixtures.rootCa;
import static com.otilm.core.util.builders.CertificateBuilder.aCertificate;
import static com.otilm.core.util.builders.DataAttributeV3Builder.aDataAttribute;
import static com.otilm.core.util.builders.RequestAttributeV3Builder.aDataAttributeValue;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.awaitility.Awaitility.await;

class RaProfileServiceITest extends ApprovalProfileData {

    private static final String RA_PROFILE_NAME = "testRaProfile1";

    private static final UUID CA_ATTRIBUTE_UUID = UUID.fromString("3a5b1f0e-7c2d-4e8a-9b6f-1d2c3e4f5a60");
    private static final String CA_ATTRIBUTE_NAME = "certificationAuthority";
    private static final String OPEN_TRANSACTIONS = "SELECT count(*) FROM pg_stat_activity "
            + "WHERE datname = current_database() AND pid <> pg_backend_pid() AND state = 'idle in transaction'";
    private static final BaseAttribute CA_ATTRIBUTE_DEFINITION = aDataAttribute()
            .withUuid(CA_ATTRIBUTE_UUID)
            .withName(CA_ATTRIBUTE_NAME)
            .build();

    @Autowired
    private RaProfileExternalService raProfileService;

    @Autowired
    private RaProfileInternalService raProfileInternalService;

    @Autowired
    private AuthorityInstanceExternalService authorityInstanceService;

    @Autowired
    private ApprovalProfileExternalService approvalProfileService;

    @Autowired
    private RaProfileRepository raProfileRepository;
    @Autowired
    private RaProfileWriter raProfileWriter;
    @Autowired
    private CertificateRepository certificateRepository;
    @Autowired
    private CertificateContentRepository certificateContentRepository;
    @Autowired
    private AuthorityInstanceReferenceRepository authorityInstanceReferenceRepository;
    @Autowired
    private ConnectorRepository connectorRepository;
    @Autowired
    private FunctionGroupRepository functionGroupRepository;
    @Autowired
    private Connector2FunctionGroupRepository connector2FunctionGroupRepository;
    @Autowired
    private ConnectorInterfaceRepository connectorInterfaceRepository;
    @Autowired
    private AcmeProfileRepository acmeProfileRepository;
    @Autowired
    private ScepProfileRepository scepProfileRepository;
    @Autowired
    private CmpProfileRepository cmpProfileRepository;
    @Autowired
    private RaProfileProtocolAttributeRepository raProfileProtocolAttributeRepository;
    @Autowired
    private LockContention lockContention;
    @Autowired
    private JdbcTemplate jdbcTemplate;
    @Autowired
    private AttributeEngine attributeEngine;
    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private ApprovalProfileRelationRepository approvalProfileRelationRepository;
    @Autowired
    private ComplianceProfileRepository complianceProfileRepository;
    @Autowired
    private ComplianceProfileAssociationRepository complianceProfileAssociationRepository;
    private RaProfile raProfile;
    private Certificate certificate;
    private CertificateContent certificateContent;
    private AuthorityInstanceReference authorityInstanceReference;
    private Connector connector;

    private WireMockServer mockServer;
    private final WireMockResponseGate responseGate = new WireMockResponseGate();

    @BeforeEach
    void setUp() {
        mockServer = new WireMockServer(LoopbackWireMock.options().extensions(responseGate));
        mockServer.start();

        WireMock.configureFor(LoopbackWireMock.HOST, mockServer.port());

        connector = new Connector();
        connector.setUuid(UUID.randomUUID());
        connector.setName("authorityInstanceConnector");
        connector.setUrl(LoopbackWireMock.url(mockServer));
        connector.setVersion(ConnectorVersion.V1);
        connector.setStatus(ConnectorStatus.CONNECTED);
        connector = connectorRepository.save(connector);

        FunctionGroup functionGroup = new FunctionGroup();
        functionGroup.setCode(FunctionGroupCode.AUTHORITY_PROVIDER);
        functionGroup.setName(FunctionGroupCode.AUTHORITY_PROVIDER.getCode());
        functionGroupRepository.save(functionGroup);

        Connector2FunctionGroup c2fg = new Connector2FunctionGroup();
        c2fg.setConnector(connector);
        c2fg.setConnectorUuid(connector.getUuid());
        c2fg.setFunctionGroup(functionGroup);
        c2fg.setFunctionGroupUuid(functionGroup.getUuid());
        c2fg.setKinds(MetaDefinitions.serializeArrayString(List.of("ApiKey")));
        connector2FunctionGroupRepository.save(c2fg);

        connector.getFunctionGroups().add(c2fg);
        connectorRepository.save(connector);

        certificateContent = new CertificateContent();
        certificateContent = certificateContentRepository.save(certificateContent);

        certificate = aCertificate().build();
        certificate.setCertificateContent(certificateContent);
        certificate.setSerialNumber("123456789");
        certificate = certificateRepository.save(certificate);

        authorityInstanceReference = new AuthorityInstanceReference();
        authorityInstanceReference.setAuthorityInstanceUuid("1l");
        authorityInstanceReference.setConnector(connector);
        authorityInstanceReference = authorityInstanceReferenceRepository.save(authorityInstanceReference);

        raProfile = new RaProfile();
        raProfile.setName(RA_PROFILE_NAME);
        raProfile.setAuthorityInstanceReference(authorityInstanceReference);
        raProfile.setEnabled(true);
        raProfile = raProfileRepository.save(raProfile);
    }

    @AfterEach
    void tearDown() {
        mockServer.stop();
    }

    @Test
    void testListRaProfiles() {
        List<RaProfileDto> raProfiles = raProfileService.listRaProfiles(SecurityFilter.create(), Optional.of(true));
        Assertions.assertNotNull(raProfiles);
        Assertions.assertFalse(raProfiles.isEmpty());
        Assertions.assertEquals(1, raProfiles.size());
        Assertions.assertEquals(raProfile.getUuid().toString(), raProfiles.get(0).getUuid());
    }

    @Test
    void testGetRaProfileByUuid() throws NotFoundException {
        RaProfileDto dto = raProfileService.getRaProfile(raProfile.getSecuredUuid());
        Assertions.assertNotNull(dto);
        Assertions.assertEquals(raProfile.getUuid().toString(), dto.getUuid());
    }

    @Test
    void testGetRaProfileByUuid_notFound() {
        Assertions
                .assertThrows(NotFoundException.class, () -> raProfileService
                        .getRaProfile(SecuredUUID.fromString("abfbc322-29e1-11ed-a261-0242ac120002")));
    }

    @Test
    void testAddRaProfile() throws ConnectorException, AlreadyExistException, AttributeException, NotFoundException {
        mockServer
                .stubFor(WireMock
                        .get(WireMock.urlPathMatching("/v1/authorityProvider/authorities/[^/]+/raProfile/attributes"))
                        .willReturn(WireMock.okJson("[]")));
        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v1/authorityProvider/authorities/[^/]+/caCertificates"))
                        .willReturn(WireMock.okJson("""
                                {
                                    "certificates": [
                                    ]
                                }""")));
        mockServer
                .stubFor(WireMock
                        .post(WireMock
                                .urlPathMatching(
                                        "/v1/authorityProvider/authorities/[^/]+/raProfile/attributes/validate"))
                        .willReturn(WireMock.aResponse().withStatus(200)));

        AddRaProfileRequestDto request = new AddRaProfileRequestDto();
        request.setName("testRaProfile2");
        request.setAttributes(List.of());

        RaProfileDto dto = raProfileService.addRaProfile(authorityInstanceReference.getSecuredParentUuid(), request);
        Assertions.assertNotNull(dto);
        Assertions.assertEquals(request.getName(), dto.getName());
    }

    @Test
    void testAddRaProfile_connectorRejectsAttributes() {
        // v2 adapter path: the connector's RA-profile /validate returning false must surface as
        // ValidationException and abort the create before anything is persisted.
        mockServer
                .stubFor(WireMock
                        .post(WireMock
                                .urlPathMatching(
                                        "/v1/authorityProvider/authorities/[^/]+/raProfile/attributes/validate"))
                        .willReturn(WireMock
                                .aResponse()
                                .withStatus(422)
                                .withHeader("Content-Type", "application/json")
                                .withBody("[\"RA profile attributes validation failed\"]")));

        AddRaProfileRequestDto request = new AddRaProfileRequestDto();
        request.setName("testRaProfileRejected");
        request.setAttributes(List.of());

        SecuredParentUUID authorityInstanceUuid = authorityInstanceReference.getSecuredParentUuid();
        Assertions
                .assertThrows(ValidationException.class,
                        () -> raProfileService.addRaProfile(authorityInstanceUuid, request));
        Assertions.assertTrue(raProfileRepository.findByName("testRaProfileRejected").isEmpty());
    }

    @Test
    void testAddRaProfile_v3Authority()
            throws ConnectorException, AlreadyExistException, AttributeException, NotFoundException {
        // v3 adapter path: definitions come from the stateless v3 endpoint and there is no
        // connector-side /validate round-trip at all.
        AuthorityFixtures.Fixture v3 = AuthorityFixtures
                .v3Authority(new AuthorityFixtures.Repos(connectorRepository, functionGroupRepository,
                        connector2FunctionGroupRepository, authorityInstanceReferenceRepository, raProfileRepository,
                        connectorInterfaceRepository), mockServer);
        mockServer
                .stubFor(WireMock
                        .any(WireMock.urlPathMatching("/v3/authorityProvider(/authorities)?/raProfile/attributes"))
                        .willReturn(WireMock.okJson("[]")));

        AddRaProfileRequestDto request = new AddRaProfileRequestDto();
        request.setName("testRaProfileV3");
        request.setAttributes(List.of());

        RaProfileDto dto = raProfileService.addRaProfile(v3.authority().getSecuredParentUuid(), request);

        Assertions.assertNotNull(dto);
        Assertions.assertEquals(request.getName(), dto.getName());
        mockServer.verify(0, WireMock.anyRequestedFor(WireMock.urlMatching(".*/validate")));
    }

    @Test
    void testAddRaProfile_validationFail() {
        AddRaProfileRequestDto request = new AddRaProfileRequestDto();
        SecuredParentUUID authorityInstanceUuid = authorityInstanceReference.getSecuredParentUuid();
        Assertions
                .assertThrows(ValidationException.class,
                        () -> raProfileService.addRaProfile(authorityInstanceUuid, request));
    }

    @Test
    void testAddRaProfile_alreadyExist() {
        AddRaProfileRequestDto request = new AddRaProfileRequestDto();
        request.setName(RA_PROFILE_NAME); // raProfile with same username exist

        Assertions
                .assertThrows(AlreadyExistException.class, () -> raProfileService
                        .addRaProfile(authorityInstanceReference.getSecuredParentUuid(), request));
    }

    @Test
    void testEditRaProfile() throws ConnectorException, AttributeException, NotFoundException {
        mockServer
                .stubFor(WireMock
                        .get(WireMock.urlPathMatching("/v1/authorityProvider/authorities/[^/]+/raProfile/attributes"))
                        .willReturn(WireMock.okJson("[]")));
        mockServer
                .stubFor(WireMock
                        .post(WireMock
                                .urlPathMatching(
                                        "/v1/authorityProvider/authorities/[^/]+/raProfile/attributes/validate"))
                        .willReturn(WireMock.aResponse().withStatus(200)));

        EditRaProfileRequestDto request = new EditRaProfileRequestDto();
        request.setDescription("some description");
        request.setAttributes(List.of());

        RaProfileDto dto = raProfileService
                .editRaProfile(authorityInstanceReference.getSecuredParentUuid(), raProfile.getSecuredUuid(), request);
        Assertions.assertNotNull(dto);
        Assertions.assertEquals(request.getDescription(), dto.getDescription());
        assertThat(reloadedRaProfile())
                .returns(raProfile.getAuthorityBindingRevision(), RaProfile::getAuthorityBindingRevision);
    }

    @Test
    void testEditRaProfile_notFound() {
        EditRaProfileRequestDto request = new EditRaProfileRequestDto();

        Assertions
                .assertThrows(NotFoundException.class,
                        () -> raProfileService
                                .editRaProfile(authorityInstanceReference.getSecuredParentUuid(),
                                        SecuredUUID.fromString("abfbc322-29e1-11ed-a261-0242ac120002"), request));
    }

    @Test
    void testUpdateRaProfileValidation() throws NotFoundException {
        RaProfileCertificateValidationSettingsUpdateDto updateDto = new RaProfileCertificateValidationSettingsUpdateDto();
        updateDto.setEnabled(true);
        updateDto.setFrequency(10);
        updateDto.setExpiringThreshold(5);
        RaProfileDto raProfileDto = raProfileService
                .updateRaProfileValidationConfiguration(
                        raProfile.getAuthorityInstanceReference().getSecuredParentUuid(), raProfile.getSecuredUuid(),
                        updateDto);
        Assertions.assertEquals(updateDto.getEnabled(), raProfileDto.getCertificateValidationSettings().getEnabled());
        Assertions
                .assertEquals(updateDto.getFrequency(), raProfileDto.getCertificateValidationSettings().getFrequency());
        Assertions
                .assertEquals(updateDto.getExpiringThreshold(),
                        raProfileDto.getCertificateValidationSettings().getExpiringThreshold());

        RaProfileCertificateValidationSettingsUpdateDto updateDtoDefault = new RaProfileCertificateValidationSettingsUpdateDto();
        updateDtoDefault.setEnabled(true);
        raProfileDto = raProfileService
                .updateRaProfileValidationConfiguration(
                        raProfile.getAuthorityInstanceReference().getSecuredParentUuid(), raProfile.getSecuredUuid(),
                        updateDtoDefault);
        Assertions.assertEquals(updateDto.getEnabled(), raProfileDto.getCertificateValidationSettings().getEnabled());
        Assertions.assertEquals(1, raProfileDto.getCertificateValidationSettings().getFrequency());
        Assertions.assertEquals(30, raProfileDto.getCertificateValidationSettings().getExpiringThreshold());

        updateDto.setEnabled(false);
        raProfileDto = raProfileService
                .updateRaProfileValidationConfiguration(
                        raProfile.getAuthorityInstanceReference().getSecuredParentUuid(), raProfile.getSecuredUuid(),
                        updateDto);
        Assertions.assertEquals(updateDto.getEnabled(), raProfileDto.getCertificateValidationSettings().getEnabled());
        Assertions.assertNull(raProfileDto.getCertificateValidationSettings().getFrequency());
        Assertions.assertNull(raProfileDto.getCertificateValidationSettings().getExpiringThreshold());

    }

    @Test
    void testUpdateRaProfileRequestAttributes() throws NotFoundException {
        DataAttributeV3 definition = new DataAttributeV3();
        definition.setUuid(UUID.randomUUID().toString());
        definition.setName("server");
        definition.setContentType(AttributeContentType.STRING);
        DataAttributeProperties properties = new DataAttributeProperties();
        properties.setLabel("Server");
        definition.setProperties(properties);

        RdnMappedField field = new RdnMappedField();
        field.setFieldType(FieldType.RDN);
        field.setRdn("2.5.4.3");
        FieldMapping mapping = new FieldMapping();
        mapping.setObjectType(ObjectType.X509_CERTIFICATE);
        mapping.setFields(List.of(field));
        definition.setFieldMapping(mapping);

        ValueSourceBindingDto binding = new ValueSourceBindingDto();
        binding.setAttributeUuid("ra-attr-1");
        binding.setValueSourceType(ValueSourceType.STATIC_LIST);

        RaProfileCertificateRequestAttributesUpdateDto updateDto = new RaProfileCertificateRequestAttributesUpdateDto();
        updateDto.setRequestAttributes(List.of(definition));
        updateDto.setMergeMode(AttributeSetMergeMode.MERGE);
        updateDto.setExternalCsrValidationStrict(Boolean.TRUE);
        updateDto.setValueSourceBindings(List.of(binding));

        RaProfileDto updated = raProfileService
                .updateRaProfileRequestAttributesConfiguration(
                        raProfile.getAuthorityInstanceReference().getSecuredParentUuid(), raProfile.getSecuredUuid(),
                        updateDto);

        Assertions.assertNotNull(updated.getCertificateRequestAttributes());
        Assertions.assertEquals(1, updated.getCertificateRequestAttributes().getRequestAttributes().size());
        Assertions.assertEquals(AttributeSetMergeMode.MERGE, updated.getCertificateRequestAttributes().getMergeMode());
        Assertions
                .assertEquals(Boolean.TRUE, updated.getCertificateRequestAttributes().getExternalCsrValidationStrict());
        Assertions.assertEquals(1, updated.getCertificateRequestAttributes().getValueSourceBindings().size());

        // the configuration is embedded on the detail view too
        RaProfileDto detail = raProfileService.getRaProfile(raProfile.getSecuredUuid());
        Assertions.assertEquals(1, detail.getCertificateRequestAttributes().getRequestAttributes().size());
        Assertions
                .assertEquals("server",
                        detail.getCertificateRequestAttributes().getRequestAttributes().get(0).getName());
    }

    @Test
    void testRemoveRaProfile() throws NotFoundException {
        raProfileService.deleteRaProfile(raProfile.getSecuredUuid());
        Assertions
                .assertThrows(NotFoundException.class, () -> raProfileService.getRaProfile(raProfile.getSecuredUuid()));
    }

    @Test
    void deleteRaProfile_removesItsComplianceProfileAssociations() throws NotFoundException {
        ComplianceProfile complianceProfile = ComplianceProfileFixtures
                .associateNewComplianceProfile(complianceProfileRepository, complianceProfileAssociationRepository,
                        Resource.RA_PROFILE, raProfile.getUuid());

        raProfileService.deleteRaProfile(raProfile.getSecuredUuid());

        Assertions
                .assertFalse(complianceProfileAssociationRepository
                        .existsByResourceAndObjectUuidIn(Resource.RA_PROFILE, List.of(raProfile.getUuid())));
        Assertions.assertTrue(complianceProfileRepository.existsById(complianceProfile.getUuid()));
    }

    @Test
    void bulkDeleteRaProfile_removesTheirComplianceProfileAssociations() {
        ComplianceProfileFixtures
                .associateNewComplianceProfile(complianceProfileRepository, complianceProfileAssociationRepository,
                        Resource.RA_PROFILE, raProfile.getUuid());

        raProfileService.bulkDeleteRaProfile(List.of(raProfile.getSecuredUuid()));

        Assertions
                .assertFalse(complianceProfileAssociationRepository
                        .existsByResourceAndObjectUuidIn(Resource.RA_PROFILE, List.of(raProfile.getUuid())));
    }

    @Test
    void testRemoveRaProfile_notFound() {
        Assertions
                .assertThrows(NotFoundException.class, () -> raProfileService
                        .deleteRaProfile(SecuredUUID.fromString("abfbc322-29e1-11ed-a261-0242ac120002")));
    }

    @Test
    void testEnableRaProfile() throws NotFoundException {
        raProfileService.enableRaProfile(authorityInstanceReference.getSecuredParentUuid(), raProfile.getSecuredUuid());
        Assertions.assertEquals(true, raProfile.getEnabled());
    }

    @Test
    void testEnableRaProfile_notFound() {
        Assertions
                .assertThrows(NotFoundException.class,
                        () -> raProfileService
                                .enableRaProfile(authorityInstanceReference.getSecuredParentUuid(),
                                        SecuredUUID.fromString("abfbc322-29e1-11ed-a261-0242ac120002")));
    }

    @Test
    void testDisableRaProfile() throws NotFoundException {
        raProfileService
                .disableRaProfile(authorityInstanceReference.getSecuredParentUuid(), raProfile.getSecuredUuid());
        Assertions.assertFalse(raProfileService.getRaProfile(raProfile.getSecuredUuid()).getEnabled());
    }

    @Test
    void testDisableRaProfile_notFound() {
        Assertions
                .assertThrows(NotFoundException.class,
                        () -> raProfileService
                                .disableRaProfile(authorityInstanceReference.getSecuredParentUuid(),
                                        SecuredUUID.fromString("abfbc322-29e1-11ed-a261-0242ac120002")));
    }

    @Test
    void testBulkRemove() {
        raProfileService.bulkDeleteRaProfile(List.of(raProfile.getSecuredUuid()));
        Assertions
                .assertThrows(NotFoundException.class, () -> raProfileService.getRaProfile(raProfile.getSecuredUuid()));
    }

    @Test
    void testBulkEnable() {
        raProfileService.bulkEnableRaProfile(List.of(raProfile.getSecuredUuid()));
        Assertions.assertTrue(raProfile.getEnabled());
    }

    @Test
    void testBulkDisable() throws NotFoundException {
        raProfileService.bulkDisableRaProfile(List.of(raProfile.getSecuredUuid()));
        Assertions.assertFalse(raProfileService.getRaProfile(raProfile.getSecuredUuid()).getEnabled());
    }

    @Test
    void testGetObjectsForResource() {
        List<NameAndUuidDto> dtos = raProfileInternalService.listResourceObjects(SecurityFilter.create(), null, null);
        Assertions.assertEquals(1, dtos.size());
    }

    @Test
    void testAssociationRaProfileWithApprovalProfile() throws NotFoundException, AlreadyExistException {
        final ApprovalProfile approvalProfile = approvalProfileService.createApprovalProfile(approvalProfileRequestDto);
        final ApprovalProfileRelationDto approvalProfileRelation = raProfileService
                .associateApprovalProfile(raProfile.getAuthorityInstanceReferenceUuid().toString(),
                        raProfile.getUuid().toString(), approvalProfile.getSecuredUuid());

        Assertions.assertNotNull(approvalProfileRelation);
        Assertions.assertEquals(raProfile.getUuid(), approvalProfileRelation.getResourceUuid());
        Assertions.assertEquals(approvalProfile.getUuid().toString(), approvalProfileRelation.getApprovalProfileUuid());
        Assertions.assertEquals(Resource.RA_PROFILE, approvalProfileRelation.getResource());
    }

    @Test
    void testDisassociationRaProfileWithApprovalProfile() throws NotFoundException, AlreadyExistException {
        final ApprovalProfile approvalProfile = approvalProfileService.createApprovalProfile(approvalProfileRequestDto);
        final ApprovalProfileRelationDto approvalProfileRelation = raProfileService
                .associateApprovalProfile(raProfile.getAuthorityInstanceReferenceUuid().toString(),
                        raProfile.getUuid().toString(), approvalProfile.getSecuredUuid());
        Assertions.assertNotNull(approvalProfileRelation);

        raProfileService
                .disassociateApprovalProfile(raProfile.getAuthorityInstanceReferenceUuid().toString(),
                        raProfile.getUuid().toString(), approvalProfile.getSecuredUuid());

        final Optional<ApprovalProfileRelation> approvalProfileRelationOptional = approvalProfileRelationRepository
                .findByUuid(SecuredUUID.fromString(approvalProfileRelation.getUuid()));
        Assertions.assertFalse(approvalProfileRelationOptional.isPresent());
    }

    @Test
    void testListOfApprovalProfilesByRAProfile() throws NotFoundException, AlreadyExistException {
        final SecurityFilter securityFilter = SecurityFilter.create();
        final ApprovalProfile approvalProfile = approvalProfileService.createApprovalProfile(approvalProfileRequestDto);
        final ApprovalProfileRelationDto approvalProfileRelation = raProfileService
                .associateApprovalProfile(raProfile.getAuthorityInstanceReferenceUuid().toString(),
                        raProfile.getUuid().toString(), approvalProfile.getSecuredUuid());
        Assertions.assertNotNull(approvalProfileRelation);

        final List<ApprovalProfileDto> approvalProfiles = raProfileService
                .getAssociatedApprovalProfiles(raProfile.getAuthorityInstanceReferenceUuid().toString(),
                        raProfile.getUuid().toString(), securityFilter);

        Assertions.assertEquals(1, approvalProfiles.size());

        final ApprovalProfileDto approvalProfileDto = approvalProfiles.get(0);
        Assertions.assertEquals(approvalProfile.getUuid().toString(), approvalProfileDto.getUuid());
    }

    @Test
    void testGetAuthorityCertificateChain()
            throws ConnectorException, AlreadyExistException, AttributeException, NotFoundException {
        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v1/authorityProvider/authorities/[^/]+/caCertificates"))
                        .willReturn(WireMock
                                .okJson("""
                                        {
                                            "certificates": [
                                                {
                                                    "certificateData": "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",
                                                    "uuid": null,
                                                    "meta": null,
                                                    "certificateType": "X.509"
                                                }    ]
                                        }""")));
        mockServer
                .stubFor(WireMock
                        .get(WireMock.urlPathMatching("/v1/authorityProvider/authorities/[^/]+/raProfile/attributes"))
                        .willReturn(WireMock.okJson("[]")));
        mockServer
                .stubFor(WireMock
                        .post(WireMock
                                .urlPathMatching(
                                        "/v1/authorityProvider/authorities/[^/]+/raProfile/attributes/validate"))
                        .willReturn(WireMock.okJson("true")));

        EditRaProfileRequestDto request = new EditRaProfileRequestDto();
        request.setDescription("some description");
        request.setAttributes(List.of());
        raProfileService
                .editRaProfile(authorityInstanceReference.getSecuredParentUuid(), raProfile.getSecuredUuid(), request);

        RaProfile refreshedRaProfile = raProfileRepository.findByUuid(raProfile.getUuid()).orElse(null);
        Assertions.assertNotNull(refreshedRaProfile);
        Assertions.assertNotNull(refreshedRaProfile.getAuthorityCertificateUuid());

        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v1/authorityProvider/authorities/[^/]+/caCertificates"))
                        .willReturn(WireMock.okJson("""
                                {
                                    "certificates": [
                                    ]
                                }""")));
        raProfileService
                .editRaProfile(authorityInstanceReference.getSecuredParentUuid(), raProfile.getSecuredUuid(), request);

        refreshedRaProfile = raProfileRepository.findByUuid(raProfile.getUuid()).orElse(null);
        Assertions.assertNotNull(refreshedRaProfile);
        Assertions.assertNull(refreshedRaProfile.getAuthorityCertificateUuid());

        AddRaProfileRequestDto requestAdd = new AddRaProfileRequestDto();
        requestAdd.setName("testRaProfile2");
        requestAdd.setAttributes(List.of());
        RaProfileDto dto = raProfileService.addRaProfile(authorityInstanceReference.getSecuredParentUuid(), requestAdd);
        Assertions
                .assertEquals(refreshedRaProfile.getAuthorityCertificateUuid(),
                        raProfileRepository
                                .findByUuid(UUID.fromString(dto.getUuid()))
                                .get()
                                .getAuthorityCertificateUuid());
    }

    @Test
    void testGetAuthorityCertificateChain_v3Authority()
            throws ConnectorException, AttributeException, NotFoundException {
        // v3 adapter path: the CA chain comes from the stateless v3 endpoint (authority/RA-profile
        // attributes in the request body); the v1/v2 instance-scoped endpoint is never called.
        AuthorityFixtures.Fixture v3 = AuthorityFixtures
                .v3Authority(new AuthorityFixtures.Repos(connectorRepository, functionGroupRepository,
                        connector2FunctionGroupRepository, authorityInstanceReferenceRepository, raProfileRepository,
                        connectorInterfaceRepository), mockServer);
        mockServer
                .stubFor(WireMock
                        .any(WireMock.urlPathMatching("/v3/authorityProvider(/authorities)?/raProfile/attributes"))
                        .willReturn(WireMock.okJson("[]")));
        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v3/authorityProvider/authorities/caCertificates"))
                        .willReturn(WireMock
                                .okJson("""
                                        {
                                            "certificates": [
                                                {
                                                    "certificateData": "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",
                                                    "meta": [],
                                                    "certificateType": "X.509"
                                                }    ]
                                        }""")));

        EditRaProfileRequestDto request = new EditRaProfileRequestDto();
        request.setDescription("v3 chain");
        request.setAttributes(List.of());
        raProfileService.editRaProfile(v3.authority().getSecuredParentUuid(), v3.raProfile().getSecuredUuid(), request);

        RaProfile refreshedRaProfile = raProfileRepository.findByUuid(v3.raProfile().getUuid()).orElse(null);
        Assertions.assertNotNull(refreshedRaProfile);
        Assertions
                .assertNotNull(refreshedRaProfile.getAuthorityCertificateUuid(),
                        "v3 authority certificate chain must be linked to the RA profile");
        mockServer
                .verify(0, WireMock
                        .postRequestedFor(
                                WireMock.urlPathMatching("/v1/authorityProvider/authorities/[^/]+/caCertificates")));
    }

    @Test
    void importsTheSelectedCaChain_whenCreatingAnRaProfile() throws Exception {
        // given
        var selectedCa = "ManagementCA";
        X509Certificate selectedCaCertificate = rootCa(selectedCa).certificate();
        AuthorityV2ConnectorStubs
                .on(mockServer)
                .stubRaProfileAttributes(CA_ATTRIBUTE_DEFINITION)
                .stubCaChain(CA_ATTRIBUTE_NAME, selectedCa, encode(selectedCaCertificate));
        AddRaProfileRequestDto request = new AddRaProfileRequestDto();
        request.setName("raProfileWithSelectedCa");
        request.setAttributes(List.of(buildCaSelection(selectedCa)));

        // when
        RaProfileDto created = raProfileService
                .addRaProfile(authorityInstanceReference.getSecuredParentUuid(), request);

        // then
        assertLinkedTo(UUID.fromString(created.getUuid()), selectedCaCertificate);
    }

    @Test
    void replacesTheLinkedCaCertificate_whenAnEditSwitchesTheCa() throws Exception {
        // given
        var previousCa = "ManagementCA";
        var newCa = "IssuingCA";
        X509Certificate previousCaCertificate = rootCa(previousCa).certificate();
        X509Certificate newCaCertificate = rootCa(newCa).certificate();
        AuthorityV2ConnectorStubs
                .on(mockServer)
                .stubRaProfileAttributes(CA_ATTRIBUTE_DEFINITION)
                .stubCaChain(CA_ATTRIBUTE_NAME, previousCa, encode(previousCaCertificate))
                .stubCaChain(CA_ATTRIBUTE_NAME, newCa, encode(newCaCertificate));
        SecuredParentUUID authorityUuid = authorityInstanceReference.getSecuredParentUuid();
        raProfileService.editRaProfile(authorityUuid, raProfile.getSecuredUuid(), buildCaEditRequest(previousCa));
        assertLinkedTo(raProfile.getUuid(), previousCaCertificate);

        // when
        raProfileService.editRaProfile(authorityUuid, raProfile.getSecuredUuid(), buildCaEditRequest(newCa));

        // then
        assertLinkedTo(raProfile.getUuid(), newCaCertificate);
    }

    @Test
    void importsTheWholeChainLinkingTheIssuingCa_whenTheChainHoldsSeveralCertificates() throws Exception {
        // given
        var selectedCa = "IssuingCA";
        PkiFixtures.Ca root = rootCa("RootCA");
        X509Certificate issuingCaCertificate = intermediateCa(root, selectedCa).certificate();
        X509Certificate rootCaCertificate = root.certificate();
        AuthorityV2ConnectorStubs
                .on(mockServer)
                .stubRaProfileAttributes(CA_ATTRIBUTE_DEFINITION)
                .stubCaChain(CA_ATTRIBUTE_NAME, selectedCa, encode(issuingCaCertificate), encode(rootCaCertificate));

        // when
        raProfileService
                .editRaProfile(authorityInstanceReference.getSecuredParentUuid(), raProfile.getSecuredUuid(),
                        buildCaEditRequest(selectedCa));

        // then
        assertLinkedTo(raProfile.getUuid(), issuingCaCertificate);
        assertThat(certificateRepository.findByFingerprint(CertificateUtil.getThumbprint(rootCaCertificate)))
                .isPresent();
    }

    @Test
    void storesTheChainUpToAnUnreadableCertificate_whenTheChainHoldsOne() throws Exception {
        // given
        var selectedCa = "IssuingCA";
        var unreadable = "not a certificate";
        PkiFixtures.Ca root = rootCa("RootCA");
        X509Certificate issuingCaCertificate = intermediateCa(root, selectedCa).certificate();
        X509Certificate rootCaCertificate = root.certificate();
        AuthorityV2ConnectorStubs
                .on(mockServer)
                .stubRaProfileAttributes(CA_ATTRIBUTE_DEFINITION)
                .stubCaChain(CA_ATTRIBUTE_NAME, selectedCa, encode(issuingCaCertificate), unreadable,
                        encode(rootCaCertificate));

        // when
        raProfileService
                .editRaProfile(authorityInstanceReference.getSecuredParentUuid(), raProfile.getSecuredUuid(),
                        buildCaEditRequest(selectedCa));

        // then
        assertLinkedTo(raProfile.getUuid(), issuingCaCertificate);
        assertThat(certificateRepository.findByFingerprint(CertificateUtil.getThumbprint(rootCaCertificate))).isEmpty();
    }

    @Test
    void keepsTheLink_whenTheIssuingCertificateIsUnreadable() throws Exception {
        // given
        var linkedCa = "ManagementCA";
        var caWithUnreadableChain = "IssuingCA";
        X509Certificate linkedCaCertificate = rootCa(linkedCa).certificate();
        AuthorityV2ConnectorStubs
                .on(mockServer)
                .stubRaProfileAttributes(CA_ATTRIBUTE_DEFINITION)
                .stubCaChain(CA_ATTRIBUTE_NAME, linkedCa, encode(linkedCaCertificate))
                .stubCaChain(CA_ATTRIBUTE_NAME, caWithUnreadableChain, "not a certificate");
        SecuredParentUUID authorityUuid = authorityInstanceReference.getSecuredParentUuid();
        raProfileService.editRaProfile(authorityUuid, raProfile.getSecuredUuid(), buildCaEditRequest(linkedCa));

        // when
        raProfileService
                .editRaProfile(authorityUuid, raProfile.getSecuredUuid(), buildCaEditRequest(caWithUnreadableChain));

        // then
        assertLinkedTo(raProfile.getUuid(), linkedCaCertificate);
    }

    @Test
    void clearsTheLink_whenTheIssuingCertificateIsACvc() throws Exception {
        // given
        var x509Ca = "ManagementCA";
        var cvcCa = "CVCA";
        X509Certificate x509CaCertificate = rootCa(x509Ca).certificate();
        String cvcaCertificate = Base64.getEncoder().encodeToString(CvcFixtures.read("cvca.cvc-der"));
        AuthorityV2ConnectorStubs
                .on(mockServer)
                .stubRaProfileAttributes(CA_ATTRIBUTE_DEFINITION)
                .stubCaChain(CA_ATTRIBUTE_NAME, x509Ca, encode(x509CaCertificate))
                .stubCaChain(CA_ATTRIBUTE_NAME, cvcCa, CertificateType.CVC, cvcaCertificate);
        SecuredParentUUID authorityUuid = authorityInstanceReference.getSecuredParentUuid();
        raProfileService.editRaProfile(authorityUuid, raProfile.getSecuredUuid(), buildCaEditRequest(x509Ca));
        assertLinkedTo(raProfile.getUuid(), x509CaCertificate);

        // when
        raProfileService.editRaProfile(authorityUuid, raProfile.getSecuredUuid(), buildCaEditRequest(cvcCa));

        // then
        assertThat(reloadedRaProfile().getAuthorityCertificateUuid()).isNull();
    }

    @Test
    void clearsTheLink_whenTheIssuingCvcIsLineWrapped() throws Exception {
        // given
        var x509Ca = "ManagementCA";
        var cvcCa = "CVCA";
        X509Certificate x509CaCertificate = rootCa(x509Ca).certificate();
        String lineWrappedCvca = Base64.getMimeEncoder().encodeToString(CvcFixtures.read("cvca.cvc-der"));
        AuthorityV2ConnectorStubs
                .on(mockServer)
                .stubRaProfileAttributes(CA_ATTRIBUTE_DEFINITION)
                .stubCaChain(CA_ATTRIBUTE_NAME, x509Ca, encode(x509CaCertificate))
                .stubCaChain(CA_ATTRIBUTE_NAME, cvcCa, CertificateType.CVC, lineWrappedCvca);
        SecuredParentUUID authorityUuid = authorityInstanceReference.getSecuredParentUuid();
        raProfileService.editRaProfile(authorityUuid, raProfile.getSecuredUuid(), buildCaEditRequest(x509Ca));
        assertLinkedTo(raProfile.getUuid(), x509CaCertificate);

        // when
        raProfileService.editRaProfile(authorityUuid, raProfile.getSecuredUuid(), buildCaEditRequest(cvcCa));

        // then
        assertThat(reloadedRaProfile().getAuthorityCertificateUuid()).isNull();
    }

    @Test
    void keepsTheLink_whenTheIssuingCertificateIsAnUnreadableCvc() throws Exception {
        // given
        var linkedCa = "ManagementCA";
        var cvcCaWithUnreadableChain = "CVCA";
        X509Certificate linkedCaCertificate = rootCa(linkedCa).certificate();
        String notACvc = Base64.getEncoder().encodeToString("not a certificate".getBytes(StandardCharsets.US_ASCII));
        AuthorityV2ConnectorStubs
                .on(mockServer)
                .stubRaProfileAttributes(CA_ATTRIBUTE_DEFINITION)
                .stubCaChain(CA_ATTRIBUTE_NAME, linkedCa, encode(linkedCaCertificate))
                .stubCaChain(CA_ATTRIBUTE_NAME, cvcCaWithUnreadableChain, CertificateType.CVC, notACvc);
        SecuredParentUUID authorityUuid = authorityInstanceReference.getSecuredParentUuid();
        raProfileService.editRaProfile(authorityUuid, raProfile.getSecuredUuid(), buildCaEditRequest(linkedCa));

        // when
        raProfileService
                .editRaProfile(authorityUuid, raProfile.getSecuredUuid(), buildCaEditRequest(cvcCaWithUnreadableChain));

        // then
        assertLinkedTo(raProfile.getUuid(), linkedCaCertificate);
    }

    @Test
    void keepsTheLaterCaLinked_whenAnOvertakenImportAnswersLast() throws Exception {
        // given
        var overtakenCa = "OvertakenCA";
        var laterCa = "LaterCA";
        X509Certificate laterCaCertificate = rootCa(laterCa).certificate();
        AuthorityV2ConnectorStubs
                .on(mockServer)
                .stubRaProfileAttributes(CA_ATTRIBUTE_DEFINITION)
                .stubCaChain(CA_ATTRIBUTE_NAME, overtakenCa, encode(rootCa(overtakenCa).certificate()))
                .stubCaChain(CA_ATTRIBUTE_NAME, laterCa, encode(laterCaCertificate));
        SecuredParentUUID authorityUuid = authorityInstanceReference.getSecuredParentUuid();
        CountDownLatch release = responseGate.hold(request -> isCaChainRequestSelecting(request, overtakenCa));

        // when
        try (ExecutorService firstEditor = new DelegatingSecurityContextExecutorService(
                Executors.newSingleThreadExecutor())) {
            Future<RaProfileDto> overtakenEdit = firstEditor
                    .submit(() -> raProfileService
                            .editRaProfile(authorityUuid, raProfile.getSecuredUuid(), buildCaEditRequest(overtakenCa)));
            try {
                responseGate.awaitHeld();
                raProfileService.editRaProfile(authorityUuid, raProfile.getSecuredUuid(), buildCaEditRequest(laterCa));
            } finally {
                release.countDown();
            }
            overtakenEdit.get(10, TimeUnit.SECONDS);
        }

        // then
        assertThat(responseGate.timedOut())
                .as("the overtaken answer stays held until the later edit finishes")
                .isFalse();
        assertLinkedTo(raProfile.getUuid(), laterCaCertificate);
    }

    @Test
    void keepsTheLink_whenTheAttributesChangedSinceTheChainWasFetched() throws Exception {
        // given
        var currentCa = "IssuingCA";
        X509Certificate currentCaCertificate = rootCa(currentCa).certificate();
        AuthorityV2ConnectorStubs
                .on(mockServer)
                .stubRaProfileAttributes(CA_ATTRIBUTE_DEFINITION)
                .stubCaChain(CA_ATTRIBUTE_NAME, currentCa, encode(currentCaCertificate));
        raProfileService
                .editRaProfile(authorityInstanceReference.getSecuredParentUuid(), raProfile.getSecuredUuid(),
                        buildCaEditRequest(currentCa));
        var fetchedWithPreviousCa = List.<RequestAttribute>of(buildCaSelection("ManagementCA"));

        // when
        raProfileWriter
                .linkAuthorityCertificate(buildCurrentRaProfileAttributes(), authorityInstanceReference.getUuid(),
                        fetchedWithPreviousCa, UUID.randomUUID());

        // then
        assertLinkedTo(raProfile.getUuid(), currentCaCertificate);
    }

    @Test
    void keepsTheLink_whenTheRaProfileMovedSinceTheChainWasFetched() throws Exception {
        // given
        var currentCa = "IssuingCA";
        X509Certificate currentCaCertificate = rootCa(currentCa).certificate();
        AuthorityV2ConnectorStubs
                .on(mockServer)
                .stubRaProfileAttributes(CA_ATTRIBUTE_DEFINITION)
                .stubCaChain(CA_ATTRIBUTE_NAME, currentCa, encode(currentCaCertificate));
        raProfileService
                .editRaProfile(authorityInstanceReference.getSecuredParentUuid(), raProfile.getSecuredUuid(),
                        buildCaEditRequest(currentCa));
        var previousAuthorityUuid = UUID.randomUUID();
        var fetchedWithSameCa = List.<RequestAttribute>of(buildCaSelection(currentCa));

        // when
        raProfileWriter
                .linkAuthorityCertificate(buildCurrentRaProfileAttributes(), previousAuthorityUuid, fetchedWithSameCa,
                        UUID.randomUUID());

        // then
        assertLinkedTo(raProfile.getUuid(), currentCaCertificate);
    }

    @Test
    void importsTheSelectedCaChain_whenCreatingAnRaProfileOnAV3Authority() throws Exception {
        // given
        var selectedCa = "ManagementCA";
        AuthorityFixtures.Fixture v3 = AuthorityFixtures
                .v3Authority(new AuthorityFixtures.Repos(connectorRepository, functionGroupRepository,
                        connector2FunctionGroupRepository, authorityInstanceReferenceRepository, raProfileRepository,
                        connectorInterfaceRepository), mockServer);
        X509Certificate selectedCaCertificate = rootCa(selectedCa).certificate();
        V3ConnectorStubs.stubRaProfileAttributes(mockServer, CA_ATTRIBUTE_DEFINITION);
        V3ConnectorStubs.stubCaChain(mockServer, CA_ATTRIBUTE_NAME, selectedCa, encode(selectedCaCertificate));
        AddRaProfileRequestDto request = new AddRaProfileRequestDto();
        request.setName("v3RaProfileWithSelectedCa");
        request.setAttributes(List.of(buildCaSelection(selectedCa)));

        // when
        RaProfileDto created = raProfileService.addRaProfile(v3.authority().getSecuredParentUuid(), request);

        // then
        assertLinkedTo(UUID.fromString(created.getUuid()), selectedCaCertificate);
    }

    @Test
    void fetchesTheCaChainAfterCommitting_whenCreatingAnRaProfile() throws Exception {
        // given
        var selectedCa = "ManagementCA";
        AuthorityV2ConnectorStubs
                .on(mockServer)
                .stubRaProfileAttributes(CA_ATTRIBUTE_DEFINITION)
                .stubCaChain(CA_ATTRIBUTE_NAME, selectedCa, encode(rootCa(selectedCa).certificate()));
        AddRaProfileRequestDto request = new AddRaProfileRequestDto();
        request.setName("raProfileCommittedBeforeTheCaChain");
        request.setAttributes(List.of(buildCaSelection(selectedCa)));
        SecuredParentUUID authorityUuid = authorityInstanceReference.getSecuredParentUuid();

        // when
        SeenFromAnotherConnection seen = readWhileTheCaChainIsFetched(request.getName(),
                () -> raProfileService.addRaProfile(authorityUuid, request));

        // then
        assertCommittedSelection(seen, selectedCa);
    }

    @Test
    void fetchesTheCaChainAfterCommitting_whenEditingAnRaProfile() throws Exception {
        // given
        var selectedCa = "IssuingCA";
        AuthorityV2ConnectorStubs
                .on(mockServer)
                .stubRaProfileAttributes(CA_ATTRIBUTE_DEFINITION)
                .stubCaChain(CA_ATTRIBUTE_NAME, selectedCa, encode(rootCa(selectedCa).certificate()));
        SecuredParentUUID authorityUuid = authorityInstanceReference.getSecuredParentUuid();

        // when
        SeenFromAnotherConnection seen = readWhileTheCaChainIsFetched(raProfile.getName(), () -> raProfileService
                .editRaProfile(authorityUuid, raProfile.getSecuredUuid(), buildCaEditRequest(selectedCa)));

        // then
        assertCommittedSelection(seen, selectedCa);
    }

    @Test
    void testListIssueCertificateAttributes() throws ConnectorException, NotFoundException {
        mockServer
                .stubFor(WireMock
                        .get(WireMock
                                .urlPathMatching(
                                        "/v2/authorityProvider/authorities/[^/]+/certificates/issue/attributes"))
                        .willReturn(WireMock.okJson("""
                                []""")));

        List<BaseAttribute> attributes = raProfileService
                .listIssueCertificateAttributes(authorityInstanceReference.getSecuredParentUuid(),
                        raProfile.getSecuredUuid());
        Assertions.assertNotNull(attributes);
    }

    @Test
    void listsX509Only_whenTheAuthorityHasNoOperationThatReportsItsTypes() throws Exception {
        // given — the RA profile belongs to a v2 authority, which cannot report its certificate types

        // when
        List<SupportedCertificateTypeDto> types = raProfileService
                .listSupportedCertificateTypes(authorityInstanceReference.getSecuredParentUuid(),
                        raProfile.getSecuredUuid());

        // then
        assertThat(types).containsExactly(SupportedCertificateTypeDto.of(CertificateType.X509));
    }

    @Test
    void testListRevokeCertificateAttributes() throws ConnectorException, NotFoundException {
        mockServer
                .stubFor(WireMock
                        .get(WireMock
                                .urlPathMatching(
                                        "/v2/authorityProvider/authorities/[^/]+/certificates/revoke/attributes"))
                        .willReturn(WireMock.okJson("[]")));

        List<BaseAttribute> attributes = raProfileService
                .listRevokeCertificateAttributes(authorityInstanceReference.getSecuredParentUuid(),
                        raProfile.getSecuredUuid());

        Assertions.assertEquals(List.of(), attributes);
    }

    @Test
    void testListRenewCertificateAttributes_resolvesEmptyOnV2Authority() throws ConnectorException, NotFoundException {
        // A v2 authority has no renew schema endpoint; resolution is empty without any connector call.
        Assertions
                .assertEquals(List.of(),
                        raProfileService
                                .listRenewCertificateAttributes(authorityInstanceReference.getSecuredParentUuid(),
                                        raProfile.getSecuredUuid()));
    }

    @Test
    void testListIdentifyCertificateAttributes_resolvesEmptyOnV2Authority()
            throws ConnectorException, NotFoundException {
        // A v2 authority has no identify schema endpoint; resolution is empty without any connector call.
        Assertions
                .assertEquals(List.of(),
                        raProfileService
                                .listIdentifyCertificateAttributes(authorityInstanceReference.getSecuredParentUuid(),
                                        raProfile.getSecuredUuid()));
    }

    @Test
    void testActivateAcme() throws ConnectorException, NotFoundException, AttributeException {
        AcmeProfile acmeProfile = new AcmeProfile();
        acmeProfileRepository.save(acmeProfile);
        CmpProfile cmpProfile = new CmpProfile();
        cmpProfileRepository.save(cmpProfile);
        ScepProfile scepProfile = new ScepProfile();
        scepProfileRepository.save(scepProfile);

        mockServer
                .stubFor(WireMock
                        .post(WireMock
                                .urlPathMatching(
                                        "/v2/authorityProvider/authorities/[^/]+/certificates/issue/attributes/validate"))
                        .willReturn(WireMock.okJson("true")));
        mockServer
                .stubFor(WireMock
                        .post(WireMock
                                .urlPathMatching(
                                        "/v2/authorityProvider/authorities/[^/]+/certificates/revoke/attributes/validate"))
                        .willReturn(WireMock.okJson("true")));
        mockServer
                .stubFor(WireMock
                        .get(WireMock
                                .urlPathMatching(
                                        "/v2/authorityProvider/authorities/[^/]+/certificates/revoke/attributes"))
                        .willReturn(WireMock.okJson("[]")));
        UUID uuid = UUID.randomUUID();

        DataAttributeV2 dataAttributeV2 = new DataAttributeV2();
        dataAttributeV2.setUuid(uuid.toString());
        dataAttributeV2.setName("name");
        dataAttributeV2.setContentType(AttributeContentType.STRING);
        DataAttributeProperties properties = new DataAttributeProperties();
        properties.setLabel("label");
        dataAttributeV2.setProperties(properties);
        mockServer
                .stubFor(WireMock
                        .get(WireMock
                                .urlPathMatching(
                                        "/v2/authorityProvider/authorities/[^/]+/certificates/issue/attributes"))
                        .willReturn(WireMock.okJson(AttributeDefinitionUtils.serialize(List.of(dataAttributeV2)))));
        RequestAttributeV2 requestAttributeV2 = new RequestAttributeV2(uuid, dataAttributeV2.getName(),
                AttributeContentType.STRING, List.of(new StringAttributeContentV2("data")), AttributeVersion.V2);

        ActivateAcmeForRaProfileRequestDto request = new ActivateAcmeForRaProfileRequestDto();
        request.setIssueCertificateAttributes(List.of(requestAttributeV2));
        request.setRevokeCertificateAttributes(List.of());
        RaProfileAcmeDetailResponseDto response = raProfileService
                .activateAcmeForRaProfile(authorityInstanceReference.getSecuredParentUuid(), raProfile.getSecuredUuid(),
                        acmeProfile.getSecuredUuid(), request);
        Assertions
                .assertEquals(requestAttributeV2.getContent().getFirst().getData(),
                        ((List<BaseAttributeContentV2>) response
                                .getIssueCertificateAttributes()
                                .getFirst()
                                .getContent()).getFirst().getData());

        ActivateScepForRaProfileRequestDto requestScep = new ActivateScepForRaProfileRequestDto();
        requestScep.setIssueCertificateAttributes(List.of(requestAttributeV2));
        RaProfileScepDetailResponseDto responseScep = raProfileService
                .activateScepForRaProfile(authorityInstanceReference.getSecuredParentUuid(), raProfile.getSecuredUuid(),
                        scepProfile.getSecuredUuid(), requestScep);
        Assertions
                .assertEquals(requestAttributeV2.getContent().getFirst().getData(),
                        ((List<BaseAttributeContentV2>) responseScep
                                .getIssueCertificateAttributes()
                                .getFirst()
                                .getContent()).getFirst().getData());

        ActivateCmpForRaProfileRequestDto requestCmp = new ActivateCmpForRaProfileRequestDto();
        requestCmp.setIssueCertificateAttributes(List.of(requestAttributeV2));
        requestCmp.setRevokeCertificateAttributes(List.of());
        RaProfileCmpDetailResponseDto responseCmp = raProfileService
                .activateCmpForRaProfile(authorityInstanceReference.getSecuredParentUuid(), raProfile.getSecuredUuid(),
                        cmpProfile.getSecuredUuid(), requestCmp);
        Assertions
                .assertEquals(requestAttributeV2.getContent().getFirst().getData(),
                        ((List<BaseAttributeContentV2>) responseCmp
                                .getIssueCertificateAttributes()
                                .getFirst()
                                .getContent()).getFirst().getData());
    }

    @Test
    void refusesToActivateAcme_whenAForceDeleteRemovesTheAcmeProfileWhileTheActivationWaits() {
        // given
        stubAcmeActivationAttributes();
        AcmeProfile deletedAcmeProfile = acmeProfileRepository.save(new AcmeProfile());
        Runnable deleteTheAcmeProfile = () -> jdbcTemplate
                .update("DELETE FROM acme_profile WHERE uuid = ?", deletedAcmeProfile.getUuid());
        Runnable clearTheRaProfileAfterwards = () -> jdbcTemplate
                .update("UPDATE ra_profile SET acme_profile_uuid = NULL WHERE uuid = ?", raProfile.getUuid());
        ActivateAcmeForRaProfileRequestDto request = new ActivateAcmeForRaProfileRequestDto();
        request.setIssueCertificateAttributes(List.of());
        request.setRevokeCertificateAttributes(List.of());

        // when
        Future<RaProfileAcmeDetailResponseDto> activation = lockContention
                .callBlockedBy(deleteTheAcmeProfile,
                        propagateCurrentRequest(() -> raProfileService
                                .activateAcmeForRaProfile(authorityInstanceReference.getSecuredParentUuid(),
                                        raProfile.getSecuredUuid(), deletedAcmeProfile.getSecuredUuid(), request)),
                        clearTheRaProfileAfterwards);
        ThrowingCallable awaitActivation = () -> activation.get(30, TimeUnit.SECONDS);

        // then
        assertThatThrownBy(awaitActivation)
                .isInstanceOf(ExecutionException.class)
                .rootCause()
                .isInstanceOf(NotFoundException.class);
        assertThat(jdbcTemplate
                .queryForObject("SELECT acme_profile_uuid FROM ra_profile WHERE uuid = ?", UUID.class,
                        raProfile.getUuid()))
                .isNull();
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("authorityScopedCalls")
    void testAuthorityScopedCall_refusesAnRaProfileUnderAnotherAuthority(String endpoint, AuthorityScopedCall call) {
        SecuredParentUUID otherAuthorityUuid = anotherAuthority().getSecuredParentUuid();
        SecuredUUID raProfileUuid = raProfile.getSecuredUuid();

        NotFoundException refusal = Assertions
                .assertThrows(NotFoundException.class,
                        () -> call.call(raProfileService, otherAuthorityUuid, raProfileUuid));

        Assertions
                .assertTrue(refusal.getMessage().contains(raProfile.getUuid().toString()),
                        endpoint + ": " + refusal.getMessage());
        RaProfile unchanged = reloadedRaProfile();
        Assertions.assertTrue(unchanged.getEnabled());
        Assertions.assertEquals(authorityInstanceReference.getUuid(), unchanged.getAuthorityInstanceReferenceUuid());
        mockServer.verify(0, WireMock.anyRequestedFor(WireMock.anyUrl()));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("callsWithoutConnector")
    void testAuthorityScopedCall_acceptsAnRaProfileUnderItsOwnAuthority(String endpoint, AuthorityScopedCall call) {
        SecuredParentUUID authorityUuid = authorityInstanceReference.getSecuredParentUuid();
        SecuredUUID raProfileUuid = raProfile.getSecuredUuid();

        Assertions.assertDoesNotThrow(() -> call.call(raProfileService, authorityUuid, raProfileUuid), endpoint);
    }

    @Test
    void testDeactivateProtocols_clearsEachActivation() throws NotFoundException {
        RaProfileProtocolAttribute protocolAttribute = new RaProfileProtocolAttribute();
        protocolAttribute.setRaProfile(raProfile);
        raProfileProtocolAttributeRepository.save(protocolAttribute);
        raProfile.setAcmeProfile(acmeProfileRepository.save(new AcmeProfile()));
        raProfile.setScepProfile(scepProfileRepository.save(new ScepProfile()));
        raProfile.setCmpProfile(cmpProfileRepository.save(new CmpProfile()));
        raProfile = raProfileRepository.save(raProfile);
        SecuredParentUUID authorityUuid = authorityInstanceReference.getSecuredParentUuid();
        SecuredUUID raProfileUuid = raProfile.getSecuredUuid();

        raProfileService.deactivateAcmeForRaProfile(authorityUuid, raProfileUuid);
        raProfileService.deactivateScepForRaProfile(authorityUuid, raProfileUuid);
        raProfileService.deactivateCmpForRaProfile(authorityUuid, raProfileUuid);

        RaProfile deactivated = reloadedRaProfile();
        Assertions.assertNull(deactivated.getAcmeProfileUuid());
        Assertions.assertNull(deactivated.getScepProfileUuid());
        Assertions.assertNull(deactivated.getCmpProfileUuid());
    }

    @Test
    void testEditRaProfile_movesTheRaProfileToTheAuthorityInThePath()
            throws ConnectorException, AttributeException, NotFoundException {
        stubRaProfileAttributeValidation();
        AuthorityInstanceReference otherAuthority = anotherAuthority();

        raProfileService
                .editRaProfile(otherAuthority.getSecuredParentUuid(), raProfile.getSecuredUuid(), editRequest());

        RaProfile rebound = reloadedRaProfile();
        assertThat(rebound.getAuthorityInstanceReferenceUuid()).isEqualTo(otherAuthority.getUuid());
        assertThat(rebound.getAuthorityBindingRevision())
                .isNotNull()
                .isNotEqualTo(raProfile.getAuthorityBindingRevision());
    }

    @Test
    void testEditRaProfile_refusesTheMoveWithoutDetailOnTheAuthorityItLeaves() {
        SecuredParentUUID otherAuthorityUuid = anotherAuthority().getSecuredParentUuid();
        SecuredUUID raProfileUuid = raProfile.getSecuredUuid();
        EditRaProfileRequestDto request = editRequest();
        denyResourceAccess(Resource.AUTHORITY, ResourceAction.DETAIL, authorityInstanceReference.getUuid());

        Assertions
                .assertThrows(AccessDeniedException.class,
                        () -> raProfileService.editRaProfile(otherAuthorityUuid, raProfileUuid, request));

        Assertions
                .assertEquals(authorityInstanceReference.getUuid(),
                        reloadedRaProfile().getAuthorityInstanceReferenceUuid());
        mockServer.verify(0, WireMock.anyRequestedFor(WireMock.anyUrl()));
    }

    @Test
    void testEditRaProfile_refusesTheEditWhenAnotherRequestMovedTheRaProfileMeanwhile() throws Exception {
        stubRaProfileAttributeValidation();
        SecuredParentUUID targetAuthorityUuid = anotherAuthority().getSecuredParentUuid();
        AuthorityInstanceReference movedTo = authority("3l");
        SecuredUUID raProfileUuid = raProfile.getSecuredUuid();
        EditRaProfileRequestDto request = editRequest();
        CountDownLatch release = responseGate.hold();
        RaProfile committedMove;

        try (ExecutorService editor = new DelegatingSecurityContextExecutorService(
                Executors.newSingleThreadExecutor())) {
            Future<RaProfileDto> edit = editor
                    .submit(() -> raProfileService.editRaProfile(targetAuthorityUuid, raProfileUuid, request));
            await()
                    .atMost(5, TimeUnit.SECONDS)
                    .until(() -> mockServer
                            .countRequestsMatching(WireMock
                                    .postRequestedFor(WireMock
                                            .urlPathMatching(
                                                    "/v1/authorityProvider/authorities/[^/]+/raProfile/attributes/validate"))
                                    .build())
                            .getCount() == 1);
            RaProfile moved = reloadedRaProfile();
            moved.setAuthorityInstanceReference(movedTo);
            raProfileRepository.saveAndFlush(moved);
            committedMove = reloadedRaProfile();
            release.countDown();

            ExecutionException failure = Assertions
                    .assertThrows(ExecutionException.class, () -> edit.get(10, TimeUnit.SECONDS));
            Assertions.assertInstanceOf(ValidationException.class, failure.getCause());
        }

        assertThat(reloadedRaProfile())
                .returns(movedTo.getUuid(), RaProfile::getAuthorityInstanceReferenceUuid)
                .returns(committedMove.getAuthorityBindingRevision(), RaProfile::getAuthorityBindingRevision)
                .returns(committedMove.getAuthorityBoundSince(), RaProfile::getAuthorityBoundSince);
    }

    @Test
    void testEditRaProfile_waitsForTheRowLockAndRefusesTheEditWhenTheHolderMovesTheRaProfile() {
        stubRaProfileAttributeValidation();
        UUID movedTo = authority("3l").getUuid();
        SecuredParentUUID ownAuthorityUuid = authorityInstanceReference.getSecuredParentUuid();
        SecuredUUID raProfileUuid = raProfile.getSecuredUuid();
        EditRaProfileRequestDto unchangedColumns = new EditRaProfileRequestDto();
        unchangedColumns.setAttributes(List.of());

        Future<RaProfileDto> edit = lockContention
                .callBlockedBy(
                        () -> jdbcTemplate
                                .update("UPDATE ra_profile SET authority_instance_ref_uuid = ? WHERE uuid = ?", movedTo,
                                        raProfile.getUuid()),
                        DelegatingSecurityContextCallable
                                .create(() -> raProfileService
                                        .editRaProfile(ownAuthorityUuid, raProfileUuid, unchangedColumns),
                                        SecurityContextHolder.getContext()));

        ExecutionException failure = Assertions
                .assertThrows(ExecutionException.class, () -> edit.get(10, TimeUnit.SECONDS));
        Assertions.assertInstanceOf(ValidationException.class, failure.getCause());
        Assertions.assertEquals(movedTo, reloadedRaProfile().getAuthorityInstanceReferenceUuid());
    }

    @Test
    void testEditRaProfile_placesAnRaProfileWithoutAuthorityUnderTheAuthorityInThePath()
            throws ConnectorException, AttributeException, NotFoundException {
        stubRaProfileAttributeValidation();
        raProfile.setAuthorityInstanceReference(null);
        raProfile = raProfileRepository.save(raProfile);

        raProfileService
                .editRaProfile(authorityInstanceReference.getSecuredParentUuid(), raProfile.getSecuredUuid(),
                        editRequest());

        Assertions
                .assertEquals(authorityInstanceReference.getUuid(),
                        reloadedRaProfile().getAuthorityInstanceReferenceUuid());
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("attributeListings")
    void throwsNotFoundWithoutCallingTheConnector_whenTheAuthorityOfTheRaProfileWasForceDeleted(String endpoint,
            AuthorityScopedCall call) throws Exception {
        // given
        var deletedAuthorityUuid = authorityInstanceReference.getSecuredParentUuid();
        forceDeleteTheAuthorityOfTheRaProfile();
        var raProfileUuid = raProfile.getSecuredUuid();

        // when
        ThrowingCallable listAttributes = () -> call.call(raProfileService, deletedAuthorityUuid, raProfileUuid);

        // then
        assertThatThrownBy(listAttributes).isInstanceOf(NotFoundException.class);
        mockServer.verify(0, WireMock.anyRequestedFor(WireMock.anyUrl()));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("attributeListings")
    void throwsNotFoundWithoutCallingTheConnector_whenAnRaProfileWithoutAuthorityIsRequestedUnderAnotherAuthority(
            String endpoint, AuthorityScopedCall call) throws Exception {
        // given
        forceDeleteTheAuthorityOfTheRaProfile();
        var existingAuthorityUuid = anotherAuthority().getSecuredParentUuid();
        var raProfileUuid = raProfile.getSecuredUuid();

        // when
        ThrowingCallable listAttributes = () -> call.call(raProfileService, existingAuthorityUuid, raProfileUuid);

        // then
        assertThatThrownBy(listAttributes).isInstanceOf(NotFoundException.class);
        mockServer.verify(0, WireMock.anyRequestedFor(WireMock.anyUrl()));
    }

    @FunctionalInterface
    private interface AuthorityScopedCall {
        void call(RaProfileExternalService service, SecuredParentUUID authorityUuid, SecuredUUID raProfileUuid)
                throws Exception;
    }

    private static Stream<Arguments> authorityScopedCalls() {
        SecuredUUID otherProfileUuid = SecuredUUID.fromUUID(UUID.randomUUID());
        return Stream
                .of(call("get", RaProfileExternalService::getRaProfile),
                        call("update validation",
                                (service, authority, profile) -> service
                                        .updateRaProfileValidationConfiguration(authority, profile,
                                                new RaProfileCertificateValidationSettingsUpdateDto())),
                        call("update request attributes",
                                (service, authority, profile) -> service
                                        .updateRaProfileRequestAttributesConfiguration(authority, profile,
                                                new RaProfileCertificateRequestAttributesUpdateDto())),
                        call("delete", RaProfileExternalService::deleteRaProfile),
                        call("enable", RaProfileExternalService::enableRaProfile),
                        call("disable", RaProfileExternalService::disableRaProfile),
                        call("get ACME", RaProfileExternalService::getAcmeForRaProfile),
                        call("activate ACME",
                                (service, authority, profile) -> service
                                        .activateAcmeForRaProfile(authority, profile, otherProfileUuid,
                                                new ActivateAcmeForRaProfileRequestDto())),
                        call("deactivate ACME", RaProfileExternalService::deactivateAcmeForRaProfile),
                        call("get SCEP", RaProfileExternalService::getScepForRaProfile),
                        call("activate SCEP",
                                (service, authority, profile) -> service
                                        .activateScepForRaProfile(authority, profile, otherProfileUuid,
                                                new ActivateScepForRaProfileRequestDto())),
                        call("deactivate SCEP", RaProfileExternalService::deactivateScepForRaProfile),
                        call("get CMP", RaProfileExternalService::getCmpForRaProfile),
                        call("activate CMP",
                                (service, authority, profile) -> service
                                        .activateCmpForRaProfile(authority, profile, otherProfileUuid,
                                                new ActivateCmpForRaProfileRequestDto())),
                        call("deactivate CMP", RaProfileExternalService::deactivateCmpForRaProfile),
                        call("list revoke attributes", RaProfileExternalService::listRevokeCertificateAttributes),
                        call("list issue attributes", RaProfileExternalService::listIssueCertificateAttributes),
                        call("list certificate types", RaProfileExternalService::listSupportedCertificateTypes),
                        call("list renew attributes", RaProfileExternalService::listRenewCertificateAttributes),
                        call("list identify attributes", RaProfileExternalService::listIdentifyCertificateAttributes),
                        call("get CA certificates", RaProfileExternalService::getAuthorityCertificateChain),
                        call("list compliance profiles",
                                (service, authority, profile) -> service
                                        .getComplianceProfiles(authority.toString(), profile.toString(),
                                                SecurityFilter.create())),
                        call("list approval profiles",
                                (service, authority, profile) -> service
                                        .getAssociatedApprovalProfiles(authority.toString(), profile.toString(),
                                                SecurityFilter.create())),
                        call("associate approval profile", (service, authority, profile) -> service
                                .associateApprovalProfile(authority.toString(), profile.toString(), otherProfileUuid)),
                        call("disassociate approval profile",
                                (service, authority, profile) -> service
                                        .disassociateApprovalProfile(authority.toString(), profile.toString(),
                                                otherProfileUuid)));
    }

    private static Stream<Arguments> callsWithoutConnector() {
        return Stream
                .of(call("get", RaProfileExternalService::getRaProfile),
                        call("get ACME", RaProfileExternalService::getAcmeForRaProfile),
                        call("get SCEP", RaProfileExternalService::getScepForRaProfile),
                        call("get CMP", RaProfileExternalService::getCmpForRaProfile),
                        call("delete", RaProfileExternalService::deleteRaProfile));
    }

    private static Arguments call(String endpoint, AuthorityScopedCall call) {
        return Arguments.of(endpoint, call);
    }

    private static Stream<Arguments> attributeListings() {
        return Stream
                .of(call("list issue attributes", RaProfileExternalService::listIssueCertificateAttributes),
                        call("list revoke attributes", RaProfileExternalService::listRevokeCertificateAttributes));
    }

    /**
     * Clears the deletion's own connector requests, so that only requests made by the attribute lookup count against
     * the tests' no-connector-call assertion.
     */
    private void forceDeleteTheAuthorityOfTheRaProfile() throws ValidationException, NotFoundException {
        mockServer.stubFor(WireMock.delete(WireMock.anyUrl()).willReturn(WireMock.noContent()));

        List<BulkActionMessageDto> failures = authorityInstanceService
                .forceDeleteAuthorityInstance(List.of(authorityInstanceReference.getSecuredUuid()));

        assertThat(failures).isEmpty();
        assertThat(reloadedRaProfile())
                .returns(true, RaProfile::getEnabled)
                .returns(null, RaProfile::getAuthorityInstanceReferenceUuid)
                .returns(null, RaProfile::getAuthorityBoundSince);
        assertThat(reloadedRaProfile().getAuthorityBindingRevision())
                .isNotNull()
                .isNotEqualTo(raProfile.getAuthorityBindingRevision());
        mockServer.resetRequests();
    }

    private AuthorityInstanceReference anotherAuthority() {
        return authority("2l");
    }

    private AuthorityInstanceReference authority(String authorityInstanceUuid) {
        AuthorityInstanceReference authority = new AuthorityInstanceReference();
        authority.setAuthorityInstanceUuid(authorityInstanceUuid);
        authority.setConnector(connector);
        return authorityInstanceReferenceRepository.save(authority);
    }

    private void stubAcmeActivationAttributes() {
        mockServer
                .stubFor(WireMock
                        .post(WireMock
                                .urlPathMatching(
                                        "/v2/authorityProvider/authorities/[^/]+/certificates/(issue|revoke)/attributes/validate"))
                        .willReturn(WireMock.okJson("true")));
        mockServer
                .stubFor(WireMock
                        .get(WireMock
                                .urlPathMatching(
                                        "/v2/authorityProvider/authorities/[^/]+/certificates/(issue|revoke)/attributes"))
                        .willReturn(WireMock.okJson("[]")));
    }

    /** As the caller, with the request the response links are built from. */
    private static <T> Callable<T> propagateCurrentRequest(Callable<T> call) {
        RequestAttributes request = RequestContextHolder.currentRequestAttributes();
        return DelegatingSecurityContextCallable.create(() -> {
            RequestContextHolder.setRequestAttributes(request);
            try {
                return call.call();
            } finally {
                RequestContextHolder.resetRequestAttributes();
            }
        }, SecurityContextHolder.getContext());
    }

    private RaProfile reloadedRaProfile() {
        return raProfileRepository.findByUuid(raProfile.getUuid()).orElseThrow();
    }

    private static EditRaProfileRequestDto editRequest() {
        EditRaProfileRequestDto request = new EditRaProfileRequestDto();
        request.setDescription("some description");
        request.setAttributes(List.of());
        return request;
    }

    private void stubRaProfileAttributeValidation() {
        mockServer
                .stubFor(WireMock
                        .get(WireMock.urlPathMatching("/v1/authorityProvider/authorities/[^/]+/raProfile/attributes"))
                        .willReturn(WireMock.okJson("[]")));
        mockServer
                .stubFor(WireMock
                        .post(WireMock
                                .urlPathMatching(
                                        "/v1/authorityProvider/authorities/[^/]+/raProfile/attributes/validate"))
                        .willReturn(WireMock.okJson("true")));
        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v1/authorityProvider/authorities/[^/]+/caCertificates"))
                        .willReturn(WireMock.okJson("{\"certificates\": []}")));
    }

    private static String encode(X509Certificate certificate) throws CertificateEncodingException {
        return Base64.getEncoder().encodeToString(certificate.getEncoded());
    }

    private ObjectAttributeContentInfo buildCurrentRaProfileAttributes() {
        return buildRaProfileAttributes(raProfile.getUuid());
    }

    private ObjectAttributeContentInfo buildRaProfileAttributes(UUID raProfileUuid) {
        return ObjectAttributeContentInfo
                .builder(Resource.RA_PROFILE, raProfileUuid)
                .connector(connector.getUuid())
                .build();
    }

    /** Runs the call while the authority's CA chain answer is held, and meanwhile reads the RA Profile as stored. */
    private SeenFromAnotherConnection readWhileTheCaChainIsFetched(String raProfileName, Callable<RaProfileDto> call)
            throws Exception {
        CountDownLatch release = responseGate.hold(AuthorityV2ConnectorStubs.CA_CERTIFICATES_PATH);
        try (ExecutorService caller = new DelegatingSecurityContextExecutorService(
                Executors.newSingleThreadExecutor())) {
            Future<RaProfileDto> result = caller.submit(call);
            SeenFromAnotherConnection seen;
            try {
                responseGate.awaitHeld();
                seen = readFromAnotherConnection(raProfileName);
            } finally {
                release.countDown();
            }
            result.get(10, TimeUnit.SECONDS);
            assertThat(responseGate.timedOut()).as("the CA chain answer stays held until the reads finish").isFalse();
            return seen;
        }
    }

    private SeenFromAnotherConnection readFromAnotherConnection(String raProfileName) {
        UUID raProfileUuid = raProfileRepository
                .findByName(raProfileName)
                .orElseThrow(() -> new AssertionError("The RA profile is not committed"))
                .getUuid();
        Long openTransactions = jdbcTemplate.queryForObject(OPEN_TRANSACTIONS, Long.class);
        boolean rowLockFree = isRowLockFree(raProfileUuid);
        List<RequestAttribute> selection = attributeEngine
                .getRequestObjectDataAttributesContent(buildRaProfileAttributes(raProfileUuid));
        return new SeenFromAnotherConnection(openTransactions, rowLockFree, selection);
    }

    private boolean isRowLockFree(UUID raProfileUuid) {
        try {
            jdbcTemplate.queryForList("SELECT uuid FROM ra_profile WHERE uuid = ? FOR UPDATE NOWAIT", raProfileUuid);
            return true;
        } catch (DataAccessException lockNotAvailable) {
            return false;
        }
    }

    /** Request attributes inherit identity equality, so they are compared as JSON. */
    private void assertSelects(List<RequestAttribute> storedAttributes, String ca) {
        assertThat(objectMapper.<JsonNode>valueToTree(storedAttributes))
                .isEqualTo(objectMapper.valueToTree(List.of(buildCaSelection(ca))));
    }

    private static boolean isCaChainRequestSelecting(Request request, String ca) {
        boolean caChainRequest = request.getUrl().matches(AuthorityV2ConnectorStubs.CA_CERTIFICATES_PATH);
        return caChainRequest && AuthorityV2ConnectorStubs
                .selectingCa(CA_ATTRIBUTE_NAME, ca)
                .match(request.getBodyAsString())
                .isExactMatch();
    }

    /** The selection is committed, and the connector is called with no transaction open and no row lock held. */
    private void assertCommittedSelection(SeenFromAnotherConnection seen, String ca) {
        assertThat(seen.openTransactions()).isZero();
        assertThat(seen.rowLockFree()).isTrue();
        assertSelects(seen.selection(), ca);
    }

    private record SeenFromAnotherConnection(Long openTransactions, boolean rowLockFree,
            List<RequestAttribute> selection) {
    }

    private static RequestAttributeV3 buildCaSelection(String ca) {
        return aDataAttributeValue()
                .withUuid(CA_ATTRIBUTE_UUID)
                .withName(CA_ATTRIBUTE_NAME)
                .withStringContent(ca)
                .build();
    }

    private static EditRaProfileRequestDto buildCaEditRequest(String ca) {
        EditRaProfileRequestDto request = new EditRaProfileRequestDto();
        request.setAttributes(List.of(buildCaSelection(ca)));
        return request;
    }

    private void assertLinkedTo(UUID raProfileUuid, X509Certificate caCertificate) throws Exception {
        String fingerprint = CertificateUtil.getThumbprint(caCertificate);
        UUID linkedCertificateUuid = raProfileRepository
                .findByUuid(raProfileUuid)
                .orElseThrow()
                .getAuthorityCertificateUuid();
        assertThat(certificateRepository.findByFingerprint(fingerprint))
                .hasValueSatisfying(stored -> assertThat(linkedCertificateUuid).isEqualTo(stored.getUuid()));
    }
}
