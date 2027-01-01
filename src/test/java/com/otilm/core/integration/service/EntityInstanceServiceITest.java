package com.otilm.core.integration.service;

import com.github.tomakehurst.wiremock.WireMockServer;
import com.github.tomakehurst.wiremock.client.WireMock;
import com.otilm.api.exception.AlreadyExistException;
import com.otilm.api.exception.AttributeException;
import com.otilm.api.exception.ConnectorException;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.client.attribute.RequestAttribute;
import com.otilm.api.model.client.certificate.EntityInstanceResponseDto;
import com.otilm.api.model.client.certificate.SearchRequestDto;
import com.otilm.api.model.client.connector.v2.ConnectorVersion;
import com.otilm.api.model.client.entity.EntityInstanceRequestDto;
import com.otilm.api.model.client.entity.EntityInstanceUpdateRequestDto;
import com.otilm.api.model.common.NameAndUuidDto;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.connector.ConnectorStatus;
import com.otilm.api.model.core.connector.FunctionGroupCode;
import com.otilm.api.model.core.entity.EntityInstanceDto;
import com.otilm.core.dao.entity.Connector;
import com.otilm.core.dao.entity.Connector2FunctionGroup;
import com.otilm.core.dao.entity.EntityInstanceReference;
import com.otilm.core.dao.entity.FunctionGroup;
import com.otilm.core.dao.repository.Connector2FunctionGroupRepository;
import com.otilm.core.dao.repository.ConnectorRepository;
import com.otilm.core.dao.repository.EntityInstanceReferenceRepository;
import com.otilm.core.dao.repository.FunctionGroupRepository;
import com.otilm.core.model.auth.ResourceAction;
import com.otilm.core.security.authz.SecuredUUID;
import com.otilm.core.security.authz.SecurityFilter;
import com.otilm.core.service.EntityInstanceExternalService;
import com.otilm.core.service.EntityInstanceInternalService;
import com.otilm.core.util.BaseSpringBootTest;
import com.otilm.core.util.LoopbackWireMock;
import com.otilm.core.util.MetaDefinitions;
import com.otilm.core.util.seeders.CustomAttributeSeeder;
import java.util.List;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class EntityInstanceServiceITest extends BaseSpringBootTest {

    private static final String ENTITY_INSTANCE_NAME = "testEntityInstance1";

    @Autowired
    private EntityInstanceExternalService entityInstanceService;
    @Autowired
    private EntityInstanceInternalService entityInstanceInternalService;
    @Autowired
    private EntityInstanceReferenceRepository entityInstanceReferenceRepository;
    @Autowired
    private ConnectorRepository connectorRepository;
    @Autowired
    private FunctionGroupRepository functionGroupRepository;
    @Autowired
    private Connector2FunctionGroupRepository connector2FunctionGroupRepository;
    @Autowired
    private CustomAttributeSeeder customAttributeSeeder;

    private EntityInstanceReference entityInstance;
    private Connector connector;

    private WireMockServer mockServer;

    @BeforeEach
    public void setUp() {
        mockServer = new WireMockServer(LoopbackWireMock.options());
        mockServer.start();

        WireMock.configureFor(LoopbackWireMock.HOST, mockServer.port());

        connector = new Connector();
        connector.setName("entityInstanceConnector");
        connector.setUrl(LoopbackWireMock.url(mockServer));
        connector.setVersion(ConnectorVersion.V1);
        connector.setStatus(ConnectorStatus.CONNECTED);
        connector = connectorRepository.save(connector);

        FunctionGroup functionGroup = new FunctionGroup();
        functionGroup.setCode(FunctionGroupCode.ENTITY_PROVIDER);
        functionGroup.setName(FunctionGroupCode.ENTITY_PROVIDER.getCode());
        functionGroupRepository.save(functionGroup);

        Connector2FunctionGroup c2fg = new Connector2FunctionGroup();
        c2fg.setConnector(connector);
        c2fg.setFunctionGroup(functionGroup);
        c2fg.setKinds(MetaDefinitions.serializeArrayString(List.of("TestKind")));
        connector2FunctionGroupRepository.save(c2fg);

        connector.getFunctionGroups().add(c2fg);
        connectorRepository.save(connector);

        entityInstance = new EntityInstanceReference();
        entityInstance.setName(ENTITY_INSTANCE_NAME);
        entityInstance.setConnector(connector);
        entityInstance.setKind("TestKind");
        entityInstance.setEntityInstanceUuid("1l");
        entityInstance = entityInstanceReferenceRepository.save(entityInstance);
    }

    @AfterEach
    public void tearDown() {
        mockServer.stop();
    }

    @Test
    void testListEntityInstances() {
        final EntityInstanceResponseDto entityInstanceResponseDto = entityInstanceService
                .listEntityInstances(SecurityFilter.create(), new SearchRequestDto());
        final List<EntityInstanceDto> entityInstances = entityInstanceResponseDto.getEntities();
        Assertions.assertNotNull(entityInstances);
        Assertions.assertFalse(entityInstances.isEmpty());
        Assertions.assertEquals(1, entityInstances.size());
        Assertions.assertEquals(entityInstance.getUuid().toString(), entityInstances.get(0).getUuid());
    }

    @Test
    void testGetEntityInstance() throws ConnectorException, NotFoundException {
        mockServer
                .stubFor(WireMock
                        .get(WireMock.urlPathMatching("/v1/entityProvider/entities/[^/]+"))
                        .willReturn(WireMock.okJson("{}")));

        EntityInstanceDto dto = entityInstanceService.getEntityInstance(entityInstance.getSecuredUuid());
        Assertions.assertNotNull(dto);
        Assertions.assertEquals(entityInstance.getUuid().toString(), dto.getUuid());
        Assertions.assertNotNull(dto.getConnectorUuid());
        Assertions.assertEquals(entityInstance.getConnectorUuid().toString(), dto.getConnectorUuid());
    }

    @Test
    void testGetEntityInstance_notFound() {
        Assertions
                .assertThrows(NotFoundException.class, () -> entityInstanceService
                        .getEntityInstance(SecuredUUID.fromString("abfbc322-29e1-11ed-a261-0242ac120002")));
    }

    @Test
    void testAddEntityInstance()
            throws ConnectorException, AlreadyExistException, AttributeException, NotFoundException {
        mockServer
                .stubFor(WireMock
                        .get(WireMock.urlPathMatching("/v1/entityProvider/[^/]+/attributes"))
                        .willReturn(WireMock.okJson("[]")));
        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v1/entityProvider/[^/]+/attributes/validate"))
                        .willReturn(WireMock.okJson("true")));

        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v1/entityProvider/entities"))
                        .willReturn(WireMock.okJson("{ \"id\": 2 }")));

        EntityInstanceRequestDto request = new EntityInstanceRequestDto();
        request.setName("testEntityInstance2");
        request.setConnectorUuid(connector.getUuid().toString());
        request.setAttributes(List.of());
        request.setKind("TestKind");

        EntityInstanceDto dto = entityInstanceService.createEntityInstance(request);
        Assertions.assertNotNull(dto);
        Assertions.assertEquals(request.getName(), dto.getName());
        Assertions.assertNotNull(dto.getConnectorUuid());
        Assertions.assertEquals(entityInstance.getConnectorUuid().toString(), dto.getConnectorUuid());
    }

    @Test
    void testAddEntityInstance_notFound() {
        EntityInstanceRequestDto request = new EntityInstanceRequestDto();
        request.setName("Demo");
        // connector uuid not set
        Assertions.assertThrows(ValidationException.class, () -> entityInstanceService.createEntityInstance(request));
    }

    @Test
    void testAddEntityInstance_alreadyExist() {
        EntityInstanceRequestDto request = new EntityInstanceRequestDto();
        request.setName(ENTITY_INSTANCE_NAME); // entityInstance with same name already exist

        Assertions.assertThrows(AlreadyExistException.class, () -> entityInstanceService.createEntityInstance(request));
    }

    @Test
    void testEditEntityInstance_notFound() {
        Assertions
                .assertThrows(NotFoundException.class, () -> entityInstanceService
                        .editEntityInstance(SecuredUUID.fromString("abfbc322-29e1-11ed-a261-0242ac120002"), null));
    }

    @Test
    void testRemoveEntityInstance() throws ConnectorException, NotFoundException {
        mockServer
                .stubFor(WireMock
                        .delete(WireMock.urlPathMatching("/v1/entityProvider/entities/[^/]+"))
                        .willReturn(WireMock.ok()));

        entityInstanceService.deleteEntityInstance(entityInstance.getSecuredUuid());
        Assertions
                .assertThrows(NotFoundException.class,
                        () -> entityInstanceService.getEntityInstance(entityInstance.getSecuredUuid()));
    }

    @Test
    void testGetLocationAttributes() throws ConnectorException, NotFoundException {
        mockServer
                .stubFor(WireMock
                        .get(WireMock.urlPathMatching("/v1/entityProvider/entities/[^/]+/location/attributes"))
                        .willReturn(WireMock.ok()));

        var attributes = entityInstanceService.listLocationAttributes(entityInstance.getSecuredUuid());
        Assertions.assertTrue(attributes.isEmpty());
    }

    @Test
    void testGetLocationAttributes_notFound() {
        Assertions
                .assertThrows(NotFoundException.class, () -> entityInstanceService
                        .listLocationAttributes(SecuredUUID.fromString("abfbc322-29e1-11ed-a261-0242ac120002")));
    }

    @Test
    void testValidateLocationAttributes() throws ConnectorException, NotFoundException {
        mockServer
                .stubFor(WireMock
                        .post(WireMock
                                .urlPathMatching("/v1/entityProvider/entities/[^/]+/location/attributes/validate"))
                        .willReturn(WireMock.okJson("true")));

        entityInstanceService.validateLocationAttributes(entityInstance.getSecuredUuid(), List.of());
    }

    @Test
    void testValidateLocationAttributes_notFound() {
        Assertions
                .assertThrows(NotFoundException.class,
                        () -> entityInstanceService
                                .validateLocationAttributes(
                                        SecuredUUID.fromString("abfbc322-29e1-11ed-a261-0242ac120002"), null));
    }

    @Test
    void testRemoveEntityInstance_notFound() {
        Assertions
                .assertThrows(NotFoundException.class, () -> entityInstanceService
                        .deleteEntityInstance(SecuredUUID.fromString("abfbc322-29e1-11ed-a261-0242ac120002")));
    }

    @Test
    void testGetObjectsForResource() {
        List<NameAndUuidDto> dtos = entityInstanceInternalService
                .listResourceObjects(SecurityFilter.create(), null, null);
        Assertions.assertEquals(1, dtos.size());
    }

    @Test
    void testGetResourceObject() throws NotFoundException {
        NameAndUuidDto nameAndUuidDto = entityInstanceInternalService
                .getResourceObjectInternal(entityInstance.getUuid());
        Assertions.assertEquals(entityInstance.getUuid().toString(), nameAndUuidDto.getUuid());
        Assertions.assertEquals(entityInstance.getName(), nameAndUuidDto.getName());

        nameAndUuidDto = entityInstanceInternalService.getResourceObjectExternal(entityInstance.getSecuredUuid());
        Assertions.assertEquals(entityInstance.getUuid().toString(), nameAndUuidDto.getUuid());
        Assertions.assertEquals(entityInstance.getName(), nameAndUuidDto.getName());
    }

    @Test
    void refusesBeforeTheConnectorCreatesTheEntity_whenTheRequestCarriesAForbiddenAttribute() throws Exception {
        // given
        var forbiddenName = "forbiddenOnCreate";
        stubConnectorSavingTheEntity();
        EntityInstanceRequestDto request = new EntityInstanceRequestDto();
        request.setName("refusedEntity");
        request.setConnectorUuid(connector.getUuid().toString());
        request.setKind("TestKind");
        request.setAttributes(List.of());
        request.setCustomAttributes(List.of(seedForbiddenAttribute(forbiddenName)));

        // when
        ThrowingCallable create = () -> entityInstanceService.createEntityInstance(request);

        // then
        assertThatThrownBy(create)
                .isInstanceOf(ValidationException.class)
                .hasMessageContaining("Not allowed to set custom attributes: " + forbiddenName);
        mockServer.verify(0, WireMock.postRequestedFor(WireMock.urlPathEqualTo("/v1/entityProvider/entities")));
        assertThat(entityInstanceReferenceRepository.findByName(request.getName())).isEmpty();
    }

    @Test
    void refusesBeforeTheConnectorUpdatesTheEntity_whenTheRequestCarriesAForbiddenAttribute() throws Exception {
        // given
        var forbiddenName = "forbiddenOnUpdate";
        stubConnectorSavingTheEntity();
        EntityInstanceUpdateRequestDto request = new EntityInstanceUpdateRequestDto();
        request.setAttributes(List.of());
        request.setCustomAttributes(List.of(seedForbiddenAttribute(forbiddenName)));
        SecuredUUID uuid = entityInstance.getSecuredUuid();

        // when
        ThrowingCallable update = () -> entityInstanceService.editEntityInstance(uuid, request);

        // then
        assertThatThrownBy(update)
                .isInstanceOf(ValidationException.class)
                .hasMessageContaining("Not allowed to set custom attributes: " + forbiddenName);
        mockServer.verify(0, WireMock.putRequestedFor(WireMock.urlPathMatching("/v1/entityProvider/entities/[^/]+")));
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private void stubConnectorSavingTheEntity() {
        mockServer
                .stubFor(WireMock
                        .get(WireMock.urlPathMatching("/v1/entityProvider/entities/[^/]+"))
                        .willReturn(WireMock.okJson("{}")));
        mockServer
                .stubFor(WireMock
                        .get(WireMock.urlPathMatching("/v1/entityProvider/[^/]+/attributes"))
                        .willReturn(WireMock.okJson("[]")));
        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v1/entityProvider/[^/]+/attributes/validate"))
                        .willReturn(WireMock.okJson("true")));
        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathEqualTo("/v1/entityProvider/entities"))
                        .willReturn(WireMock.okJson("{}")));
        mockServer
                .stubFor(WireMock
                        .put(WireMock.urlPathMatching("/v1/entityProvider/entities/[^/]+"))
                        .willReturn(WireMock.okJson("{}")));
    }

    private RequestAttribute seedForbiddenAttribute(String name) throws Exception {
        RequestAttribute attribute = customAttributeSeeder.seedTextAttribute(Resource.ENTITY, name);
        forbidObjectAccess(Resource.ATTRIBUTE, ResourceAction.MEMBERS, List.of(attribute.getUuid()));
        return attribute;
    }
}
