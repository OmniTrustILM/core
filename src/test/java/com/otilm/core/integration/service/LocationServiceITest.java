package com.otilm.core.integration.service;

import com.github.tomakehurst.wiremock.WireMockServer;
import com.github.tomakehurst.wiremock.client.WireMock;
import com.otilm.api.exception.AlreadyExistException;
import com.otilm.api.exception.AttributeException;
import com.otilm.api.exception.CertificateOperationException;
import com.otilm.api.exception.CertificateRequestException;
import com.otilm.api.exception.ConnectorException;
import com.otilm.api.exception.LocationException;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.interfaces.client.v1.LocationSyncApiClient;
import com.otilm.api.model.client.attribute.RequestAttribute;
import com.otilm.api.model.client.attribute.RequestAttributeV2;
import com.otilm.api.model.client.certificate.LocationsResponseDto;
import com.otilm.api.model.client.certificate.SearchRequestDto;
import com.otilm.api.model.client.connector.v2.ConnectorVersion;
import com.otilm.api.model.client.location.AddLocationRequestDto;
import com.otilm.api.model.client.location.EditLocationRequestDto;
import com.otilm.api.model.client.location.IssueToLocationRequestDto;
import com.otilm.api.model.client.location.PushToLocationRequestDto;
import com.otilm.api.model.common.NameAndUuidDto;
import com.otilm.api.model.common.attribute.common.AttributeType;
import com.otilm.api.model.common.attribute.common.BaseAttribute;
import com.otilm.api.model.common.attribute.common.content.AttributeContentType;
import com.otilm.api.model.common.attribute.common.properties.DataAttributeProperties;
import com.otilm.api.model.common.attribute.v2.DataAttributeV2;
import com.otilm.api.model.common.attribute.v2.content.StringAttributeContentV2;
import com.otilm.api.model.common.attribute.v3.DataAttributeV3;
import com.otilm.api.model.common.attribute.v3.content.StringAttributeContentV3;
import com.otilm.api.model.connector.entity.GenerateCsrResponseDto;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.certificate.CertificateEvent;
import com.otilm.api.model.core.certificate.CertificateEventStatus;
import com.otilm.api.model.core.certificate.CertificateOperation;
import com.otilm.api.model.core.certificate.CertificateState;
import com.otilm.api.model.core.certificate.CertificateType;
import com.otilm.api.model.core.certificate.CertificateValidationStatus;
import com.otilm.api.model.core.connector.ConnectorStatus;
import com.otilm.api.model.core.location.LocationDto;
import com.otilm.api.model.core.v2.ClientCertificateDataResponseDto;
import com.otilm.core.attribute.engine.AttributeEngine;
import com.otilm.core.attribute.engine.records.ObjectAttributeContentInfo;
import com.otilm.core.certificate.type.CertificateTypeHandlerRegistry;
import com.otilm.core.certificate.type.UnsupportedCertificateTypeException;
import com.otilm.core.certificate.type.X509CertificateTypeHandler;
import com.otilm.core.client.ConnectorApiFactory;
import com.otilm.core.dao.entity.AuthorityInstanceReference;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.entity.CertificateContent;
import com.otilm.core.dao.entity.CertificateLocation;
import com.otilm.core.dao.entity.CertificateLocationId;
import com.otilm.core.dao.entity.CertificateRegistrationAuthorization;
import com.otilm.core.dao.entity.Connector;
import com.otilm.core.dao.entity.EntityInstanceReference;
import com.otilm.core.dao.entity.Location;
import com.otilm.core.dao.entity.RaProfile;
import com.otilm.core.dao.entity.RegistrationState;
import com.otilm.core.dao.entity.X509CertificateEntity;
import com.otilm.core.dao.repository.AuthorityInstanceReferenceRepository;
import com.otilm.core.dao.repository.CertificateContentRepository;
import com.otilm.core.dao.repository.CertificateEventHistoryRepository;
import com.otilm.core.dao.repository.CertificateLocationRepository;
import com.otilm.core.dao.repository.CertificateRegistrationAuthorizationRepository;
import com.otilm.core.dao.repository.CertificateRepository;
import com.otilm.core.dao.repository.ConnectorRepository;
import com.otilm.core.dao.repository.EntityInstanceReferenceRepository;
import com.otilm.core.dao.repository.LocationRepository;
import com.otilm.core.dao.repository.RaProfileRepository;
import com.otilm.core.events.transaction.TransactionHandler;
import com.otilm.core.helpers.CertificateGeneratorHelper;
import com.otilm.core.model.auth.ResourceAction;
import com.otilm.core.security.authz.SecuredParentUUID;
import com.otilm.core.security.authz.SecuredUUID;
import com.otilm.core.security.authz.SecurityFilter;
import com.otilm.core.service.LocationExternalService;
import com.otilm.core.service.LocationInternalService;
import com.otilm.core.service.impl.LocationServiceImpl;
import com.otilm.core.service.registration.RegistrationChallengeStore;
import com.otilm.core.service.v2.impl.ClientOperationServiceImpl;
import com.otilm.core.util.BaseSpringBootTest;
import com.otilm.core.util.CertificateUtil;
import com.otilm.core.util.LoopbackWireMock;
import com.otilm.core.util.SecretLeakProbe;
import com.zaxxer.hikari.HikariDataSource;
import com.zaxxer.hikari.HikariPoolMXBean;
import java.io.IOException;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.function.Consumer;
import java.util.stream.Stream;
import javax.sql.DataSource;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.mockito.stubbing.Answer;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;
import org.springframework.transaction.support.TransactionSynchronizationManager;

import static com.otilm.core.util.RestrictedTypeHandlerFixtures.registryWithX509Lacking;
import static com.otilm.core.util.builders.CertificateBuilder.aCertificate;
import static com.otilm.core.util.builders.CertificateContentBuilder.aCertificateContent;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowable;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class LocationServiceITest extends BaseSpringBootTest {

    private static final String LOCATION_NAME = "testLocation1";
    private static final String LOCATION_NAME_NOMULTIENTRIES = "testLocation-noMultiEntries";
    private static final String LOCATION_NAME_NOKEYMANAGEMENT = "testLocation-noKeyManagement";
    private static final String LOCATION_REMOVE_PATH = "/v1/entityProvider/entities/[^/]+/locations/remove";
    private static final String LOCATION_PUSH_PATH = "/v1/entityProvider/entities/[^/]+/locations/push";
    private static final String LOCATIONS_PATH = "/v1/entityProvider/entities/[^/]+/locations";
    private static final String PUSH_ATTRIBUTES_PATH = "/v1/entityProvider/entities/[^/]+/locations/push/attributes";
    private static final String CSR_ATTRIBUTES_PATH = "/v1/entityProvider/entities/[^/]+/locations/csr/attributes";
    private static final String CSR_PATH = "/v1/entityProvider/entities/[^/]+/locations/csr";
    private static final String UNREADABLE_CERTIFICATE_DATA = "bm90LWEtY2VydGlmaWNhdGU=";

    @Autowired
    private LocationExternalService locationService;
    @Autowired
    private LocationInternalService locationInternalService;
    @Autowired
    private LocationServiceImpl locationServiceImpl;
    @Autowired
    private X509CertificateTypeHandler x509Handler;
    @Autowired
    private CertificateTypeHandlerRegistry typeHandlerRegistry;
    @Autowired
    private LocationRepository locationRepository;
    @Autowired
    private DataSource dataSource;
    @Autowired
    private CertificateRepository certificateRepository;
    @Autowired
    private CertificateContentRepository certificateContentRepository;
    @Autowired
    private EntityInstanceReferenceRepository entityInstanceReferenceRepository;
    @Autowired
    private ConnectorRepository connectorRepository;
    @Autowired
    private RaProfileRepository raProfileRepository;
    @Autowired
    private AuthorityInstanceReferenceRepository authorityInstanceReferenceRepository;
    @Autowired
    private CertificateLocationRepository certificateLocationRepository;
    @Autowired
    private CertificateRegistrationAuthorizationRepository authorizationRepository;
    @Autowired
    private CertificateEventHistoryRepository eventHistoryRepository;
    @Autowired
    private RegistrationChallengeStore registrationChallengeStore;
    @MockitoBean
    private ClientOperationServiceImpl clientOperationService;
    @MockitoSpyBean
    private ConnectorApiFactory connectorApiFactory;
    @MockitoSpyBean
    private TransactionHandler transactionHandler;

    private DataAttributeV2 testAttribute;
    private DataAttributeV2 testAttribute2;
    private Location location;
    private Location locationNoMultiEntries;
    private Location locationNoKeyManagement;
    private EntityInstanceReference entityInstanceReference;
    private Certificate certificate;
    private Certificate certificateWithoutLocation;
    private WireMockServer mockServer;
    private AttributeEngine attributeEngine;

    @Autowired
    void setAttributeEngine(AttributeEngine attributeEngine) {
        this.attributeEngine = attributeEngine;
    }

    @BeforeEach
    void setUp() throws NotFoundException, AttributeException {
        mockServer = new WireMockServer(LoopbackWireMock.options());
        mockServer.start();

        WireMock.configureFor(LoopbackWireMock.HOST, mockServer.port());

        CertificateContent certificateContent = new CertificateContent();
        certificateContent = certificateContentRepository.save(certificateContent);

        certificate = aCertificate().build();
        certificate.setCertificateContent(certificateContent);
        certificate.setSerialNumber("cc4ab59d436a88dae957");
        certificate = certificateRepository.save(certificate);

        // Its own content: the schema allows only one certificate per content.
        CertificateContent contentWithoutLocation = certificateContentRepository.save(new CertificateContent());

        certificateWithoutLocation = aCertificate().build();
        certificateWithoutLocation.setState(CertificateState.ISSUED);
        certificateWithoutLocation.setValidationStatus(CertificateValidationStatus.VALID);
        certificateWithoutLocation.setCertificateContentId(contentWithoutLocation.getId());
        certificateWithoutLocation.setSerialNumber("aa4ab59d436a88dae957");
        certificateWithoutLocation = certificateRepository.save(certificateWithoutLocation);

        Connector connector = new Connector();
        connector.setUrl(LoopbackWireMock.url(mockServer));
        connector.setVersion(ConnectorVersion.V1);
        connector.setStatus(ConnectorStatus.CONNECTED);
        connector = connectorRepository.save(connector);

        entityInstanceReference = new EntityInstanceReference();
        entityInstanceReference.setEntityInstanceUuid("ad8d8995-f12e-407e-a8d2-9a2fb91772bb");
        entityInstanceReference.setConnector(connector);
        entityInstanceReference = entityInstanceReferenceRepository.save(entityInstanceReference);

        prepareDataAttributesDefinitions();

        location = createLocation();
        locationNoMultiEntries = createLocationNoMultiEntries();
        locationNoKeyManagement = createLocationNoKeyManagement();

        // Use distinct instances of CertificateLocation
        CertificateLocation certificateLocation1 = new CertificateLocation();
        certificateLocation1.setWithKey(true);
        certificateLocation1.setCertificate(certificate);
        certificateLocation1.setLocation(location);

        CertificateLocation certificateLocation2 = new CertificateLocation();
        certificateLocation2.setWithKey(true);
        certificateLocation2.setCertificate(certificate);
        certificateLocation2.setLocation(locationNoMultiEntries);

        CertificateLocation certificateLocation3 = new CertificateLocation();
        certificateLocation3.setWithKey(true);
        certificateLocation3.setCertificate(certificate);
        certificateLocation3.setLocation(locationNoKeyManagement);

        location.getCertificates().add(certificateLocation1);
        locationNoMultiEntries.getCertificates().add(certificateLocation2);
        locationNoKeyManagement.getCertificates().add(certificateLocation3);

        location = locationRepository.save(location);
        locationNoMultiEntries = locationRepository.save(locationNoMultiEntries);
        locationNoKeyManagement = locationRepository.save(locationNoKeyManagement);
    }

    private void prepareDataAttributesDefinitions() throws AttributeException {
        testAttribute = new DataAttributeV2();
        testAttribute.setUuid("5e9146a6-da8a-403f-99cb-d5d64d93ce1c");
        testAttribute.setName("attribute");

        DataAttributeProperties properties = new DataAttributeProperties();
        properties.setLabel("Attribute");
        testAttribute.setDescription("description");
        testAttribute.setContentType(AttributeContentType.STRING);
        testAttribute.setType(AttributeType.DATA);
        properties.setRequired(true);
        properties.setReadOnly(false);
        properties.setVisible(true);
        testAttribute.setProperties(properties);

        testAttribute2 = new DataAttributeV2();
        testAttribute2.setUuid("c9819613-725e-4f01-89fb-cb896a26e555");
        testAttribute2.setName("sample");

        DataAttributeProperties sampleProps = new DataAttributeProperties();
        sampleProps.setLabel("Sample Attribute");
        testAttribute2.setDescription("Desc");
        testAttribute2.setContentType(AttributeContentType.STRING);
        testAttribute2.setType(AttributeType.DATA);
        sampleProps.setRequired(true);
        sampleProps.setReadOnly(false);
        sampleProps.setVisible(true);
        testAttribute2.setProperties(sampleProps);

        attributeEngine
                .updateDataAttributeDefinitions(entityInstanceReference.getConnectorUuid(), null,
                        List.of(testAttribute, testAttribute2));
    }

    private Location createLocation() throws AttributeException, NotFoundException {
        Location newLocation = new Location();
        newLocation.setUuid(UUID.randomUUID());
        newLocation.setName(LOCATION_NAME);
        newLocation.setEntityInstanceReference(entityInstanceReference);
        newLocation.setEnabled(true);
        newLocation.setSupportKeyManagement(true);
        newLocation.setSupportMultipleEntries(true);

        List<RequestAttribute> requestAttributes = new ArrayList<>();
        requestAttributes
                .add(new RequestAttributeV2(UUID.fromString(testAttribute.getUuid()), testAttribute.getName(),
                        AttributeContentType.STRING, List.of(new StringAttributeContentV2("newLocation"))));
        attributeEngine
                .updateObjectDataAttributesContent(ObjectAttributeContentInfo
                        .builder(Resource.LOCATION, newLocation.getUuid())
                        .connector(entityInstanceReference.getConnectorUuid())
                        .build(), requestAttributes);
        return newLocation;
    }

    private Location createLocationNoMultiEntries() throws AttributeException, NotFoundException {
        Location newLocation = new Location();
        newLocation.setUuid(UUID.randomUUID());
        newLocation.setName(LOCATION_NAME_NOMULTIENTRIES);
        newLocation.setEntityInstanceReferenceUuid(entityInstanceReference.getUuid());
        newLocation.setEnabled(true);
        newLocation.setSupportKeyManagement(true);
        newLocation.setSupportMultipleEntries(false);

        List<RequestAttribute> requestAttributes = new ArrayList<>();
        requestAttributes
                .add(new RequestAttributeV2(UUID.fromString(testAttribute.getUuid()), testAttribute.getName(),
                        AttributeContentType.STRING, List.of(new StringAttributeContentV2("location_multi"))));
        attributeEngine
                .updateObjectDataAttributesContent(ObjectAttributeContentInfo
                        .builder(Resource.LOCATION, newLocation.getUuid())
                        .connector(entityInstanceReference.getConnectorUuid())
                        .build(), requestAttributes);

        return newLocation;
    }

    private Location createLocationNoKeyManagement() throws AttributeException, NotFoundException {
        Location newLocation = new Location();
        newLocation.setUuid(UUID.randomUUID());
        newLocation.setName(LOCATION_NAME_NOKEYMANAGEMENT);
        newLocation.setEntityInstanceReference(entityInstanceReference);
        newLocation.setEnabled(true);
        newLocation.setSupportKeyManagement(false);
        newLocation.setSupportMultipleEntries(true);

        List<RequestAttribute> requestAttributes = new ArrayList<>();
        requestAttributes
                .add(new RequestAttributeV2(UUID.fromString(testAttribute.getUuid()), testAttribute.getName(),
                        AttributeContentType.STRING, List.of(new StringAttributeContentV2("location_no_key"))));
        attributeEngine
                .updateObjectDataAttributesContent(ObjectAttributeContentInfo
                        .builder(Resource.LOCATION, newLocation.getUuid())
                        .connector(entityInstanceReference.getConnectorUuid())
                        .build(), requestAttributes);

        return newLocation;
    }

    @AfterEach
    void tearDown() {
        mockServer.stop();
    }

    @Test
    void testListLocations() {
        LocationsResponseDto locationsResponseDto = locationService
                .listLocations(SecurityFilter.create(), new SearchRequestDto());
        List<LocationDto> locations = locationsResponseDto.getLocations();
        Assertions.assertNotNull(locations);
        Assertions.assertFalse(locations.isEmpty());
        Assertions.assertEquals(3, locations.size());
    }

    @Test
    void testGetLocationByUuid() throws NotFoundException {
        LocationDto dto = locationService
                .getLocation(SecuredParentUUID.fromUUID(location.getEntityInstanceReferenceUuid()),
                        location.getSecuredUuid());
        Assertions.assertNotNull(dto);
        Assertions.assertEquals(location.getUuid().toString(), dto.getUuid());
    }

    @Test
    void testGetLocationByUuid_notFound() {
        Assertions
                .assertThrows(NotFoundException.class,
                        () -> locationService
                                .getLocation(SecuredParentUUID.fromUUID(location.getEntityInstanceReferenceUuid()),
                                        SecuredUUID.fromString("abfbc322-29e1-11ed-a261-0242ac120002")));
    }

    @Test
    void testAddLocation()
            throws ConnectorException, AlreadyExistException, LocationException, AttributeException, NotFoundException {
        mockServer
                .stubFor(WireMock
                        .get(WireMock.urlPathMatching("/v1/entityProvider/entities/[^/]+/location/attributes"))
                        .willReturn(WireMock.okJson("[]")));
        mockServer
                .stubFor(WireMock
                        .post(WireMock
                                .urlPathMatching("/v1/entityProvider/entities/[^/]+/location/attributes/validate"))
                        .willReturn(WireMock.okJson("true")));
        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v1/entityProvider/entities/[^/]+/locations"))
                        .willReturn(WireMock.okJson("""
                                {
                                  "certificates": [],
                                  "multipleEntries": true,
                                  "supportKeyManagement": true
                                }""")));

        AddLocationRequestDto request = new AddLocationRequestDto();
        request.setName("testLocation2");
        RequestAttributeV2 requestAttribute = new RequestAttributeV2();
        requestAttribute.setUuid(UUID.fromString(testAttribute2.getUuid()));
        requestAttribute.setName(testAttribute2.getName());
        requestAttribute.setContent(List.of(new StringAttributeContentV2("test")));
        request.setAttributes(List.of(requestAttribute));

        LocationDto dto = locationService
                .addLocation(SecuredParentUUID.fromUUID(entityInstanceReference.getUuid()), request);
        Assertions.assertNotNull(dto);
        Assertions.assertEquals(request.getName(), dto.getName());
    }

    @Test
    void testAddLocation_DuplicateEntity() {
        AddLocationRequestDto request = new AddLocationRequestDto();
        request.setName(LOCATION_NAME);
        RequestAttributeV2 attribute = new RequestAttributeV2();
        attribute.setName("attribute");
        attribute.setContent(List.of(new StringAttributeContentV2("location")));
        request.setAttributes(List.of(attribute));

        Assertions
                .assertThrows(AlreadyExistException.class, () -> locationService
                        .addLocation(SecuredParentUUID.fromUUID(entityInstanceReference.getUuid()), request));
    }

    @Test
    void testAddLocation_validationFail() {
        AddLocationRequestDto request = new AddLocationRequestDto();
        var securedParentUuid = entityInstanceReference.getSecuredParentUuid();
        Assertions
                .assertThrows(ValidationException.class, () -> locationService.addLocation(securedParentUuid, request));
    }

    @Test
    void testAddLocation_alreadyExist() {
        AddLocationRequestDto request = new AddLocationRequestDto();
        request.setName(LOCATION_NAME); // location with the name that already exists

        Assertions
                .assertThrows(AlreadyExistException.class,
                        () -> locationService.addLocation(entityInstanceReference.getSecuredParentUuid(), request));
    }

    @Test
    void testEditLocation() throws ConnectorException, LocationException, AttributeException, NotFoundException {
        mockServer
                .stubFor(WireMock
                        .get(WireMock.urlPathMatching("/v1/entityProvider/entities/[^/]+/location/attributes"))
                        .willReturn(WireMock.okJson("[]")));
        mockServer
                .stubFor(WireMock
                        .post(WireMock
                                .urlPathMatching("/v1/entityProvider/entities/[^/]+/location/attributes/validate"))
                        .willReturn(WireMock.okJson("true")));
        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v1/entityProvider/entities/[^/]+/locations"))
                        .willReturn(WireMock.okJson("""
                                {
                                  "certificates": [],
                                  "multipleEntries": true,
                                  "supportKeyManagement": true
                                }""")));

        EditLocationRequestDto request = new EditLocationRequestDto();
        request.setDescription("some description");
        request.setAttributes(List.of());

        LocationDto dto = locationService
                .editLocation(entityInstanceReference.getSecuredParentUuid(), location.getSecuredUuid(), request);
        Assertions.assertNotNull(dto);
        Assertions.assertEquals(request.getDescription(), dto.getDescription());
    }

    @Test
    void testEditLocation_notFound() {
        EditLocationRequestDto request = new EditLocationRequestDto();

        Assertions
                .assertThrows(NotFoundException.class,
                        () -> locationService
                                .editLocation(entityInstanceReference.getSecuredParentUuid(),
                                        SecuredUUID.fromString("abfbc322-29e1-11ed-a261-0242ac120002"), request));
    }

    @Test
    void testEditLocation_movesTheLocationToTheEntityInThePath()
            throws ConnectorException, LocationException, AttributeException, NotFoundException {
        stubLocationDetail();
        EntityInstanceReference otherEntity = anotherEntity();

        locationService.editLocation(otherEntity.getSecuredParentUuid(), location.getSecuredUuid(), editRequest());

        Assertions.assertEquals(otherEntity.getUuid(), reloadedLocation().getEntityInstanceReferenceUuid());
    }

    @Test
    void testEditLocation_refusesTheMoveWithoutDetailOnTheEntityItLeaves() {
        stubLocationDetail();
        SecuredParentUUID otherEntityUuid = anotherEntity().getSecuredParentUuid();
        SecuredUUID locationUuid = location.getSecuredUuid();
        EditLocationRequestDto request = editRequest();
        denyResourceAccess(Resource.ENTITY, ResourceAction.DETAIL, entityInstanceReference.getUuid());

        Assertions
                .assertThrows(AccessDeniedException.class,
                        () -> locationService.editLocation(otherEntityUuid, locationUuid, request));

        Assertions.assertEquals(entityInstanceReference.getUuid(), reloadedLocation().getEntityInstanceReferenceUuid());
        mockServer.verify(0, WireMock.anyRequestedFor(WireMock.anyUrl()));
    }

    @Test
    void testUpdateLocationContent_syncsALocationUnderItsOwnEntity() throws NotFoundException, LocationException {
        stubLocationDetail();

        LocationDto dto = locationService
                .updateLocationContent(entityInstanceReference.getSecuredParentUuid(), location.getSecuredUuid());

        Assertions.assertEquals(location.getUuid().toString(), dto.getUuid());
    }

    @Test
    void testEditLocation_placesALocationWithoutEntityUnderTheEntityInThePath()
            throws ConnectorException, LocationException, AttributeException, NotFoundException {
        stubLocationDetail();
        location.setEntityInstanceReference(null);
        location = locationRepository.save(location);

        locationService
                .editLocation(entityInstanceReference.getSecuredParentUuid(), location.getSecuredUuid(), editRequest());

        Assertions.assertEquals(entityInstanceReference.getUuid(), reloadedLocation().getEntityInstanceReferenceUuid());
    }

    @Test
    void testRemoveLocation_notFound() {
        Assertions
                .assertThrows(NotFoundException.class,
                        () -> locationService
                                .deleteLocation(entityInstanceReference.getSecuredParentUuid(),
                                        SecuredUUID.fromString("abfbc322-29e1-11ed-a261-0242ac120002")));
    }

    @Test
    void testEnableLocation() throws NotFoundException {
        locationService
                .enableLocation(SecuredParentUUID.fromUUID(location.getEntityInstanceReferenceUuid()),
                        location.getSecuredUuid());
        Assertions.assertEquals(true, location.getEnabled());
    }

    @Test
    void testEnableLocation_notFound() {
        Assertions
                .assertThrows(NotFoundException.class,
                        () -> locationService
                                .enableLocation(entityInstanceReference.getSecuredParentUuid(),
                                        SecuredUUID.fromString("abfbc322-29e1-11ed-a261-0242ac120002")));
    }

    @Test
    void testDisableLocation() throws NotFoundException {
        locationService
                .disableLocation(SecuredParentUUID.fromUUID(location.getEntityInstanceReferenceUuid()),
                        location.getSecuredUuid());
        Assertions
                .assertFalse(locationService
                        .getLocation(SecuredParentUUID.fromUUID(location.getEntityInstanceReferenceUuid()),
                                location.getSecuredUuid())
                        .isEnabled());
    }

    @Test
    void testDisableLocation_notFound() {
        Assertions
                .assertThrows(NotFoundException.class,
                        () -> locationService
                                .disableLocation(entityInstanceReference.getSecuredParentUuid(),
                                        SecuredUUID.fromString("abfbc322-29e1-11ed-a261-0242ac120002")));
    }

    @Test
    void testPushCertificateToLocation_MultiNotSupported() {
        PushToLocationRequestDto request = new PushToLocationRequestDto();
        request.setAttributes(List.of());

        Assertions
                .assertThrows(LocationException.class,
                        () -> locationService
                                .pushCertificateToLocation(entityInstanceReference.getSecuredParentUuid(),
                                        locationNoMultiEntries.getSecuredUuid(),
                                        certificateWithoutLocation.getUuid().toString(), request));
    }

    @Test
    void testIssueCertificateToLocation_KeyManagementNotSupported() {
        IssueToLocationRequestDto request = new IssueToLocationRequestDto();
        request.setCsrAttributes(List.of());
        request.setIssueAttributes(List.of());
        request.setRaProfileUuid("test");

        Assertions
                .assertThrows(LocationException.class,
                        () -> locationService
                                .issueCertificateToLocation(
                                        SecuredParentUUID
                                                .fromUUID(locationNoKeyManagement.getEntityInstanceReferenceUuid()),
                                        locationNoKeyManagement.getSecuredUuid(), request.getRaProfileUuid(), request));
    }

    @Test
    void testIssueCertificateToLocation_MultiNotSupported() {
        IssueToLocationRequestDto request = new IssueToLocationRequestDto();
        request.setCsrAttributes(List.of());
        request.setIssueAttributes(List.of());
        request.setRaProfileUuid("test");

        Assertions
                .assertThrows(LocationException.class,
                        () -> locationService
                                .issueCertificateToLocation(
                                        SecuredParentUUID
                                                .fromUUID(locationNoMultiEntries.getEntityInstanceReferenceUuid()),
                                        locationNoMultiEntries.getSecuredUuid(), request.getRaProfileUuid(), request));
    }

    @Test
    void testSyncLocationWithDuplicateCertificates()
            throws ConnectorException, LocationException, AttributeException, NotFoundException {
        // Provider returns the same certificate twice under different aliases
        String certBase64 = "MIIGIzCCBAugAwIBAgIUXqFSYLp0ubziDvE6soPiV8juAyswDQYJKoZIhvcNAQELBQAwOzEbMBkGA1UEAwwSRGVtb1Jvb3RDQV8yMzA3UlNBMRwwGgYDVQQKDBMzS2V5IENvbXBhbnkgcy5yLm8uMB4XDTIzMDcxOTExMTQwMloXDTM4MDcxNTExMTQwMVowQDEgMB4GA1UEAwwXRGVtb0NsaWVudFN1YkNBXzIzMDdSU0ExHDAaBgNVBAoMEzNLZXkgQ29tcGFueSBzLnIuby4wggIiMA0GCSqGSIb3DQEBAQUAA4ICDwAwggIKAoICAQDX4VT1wD0iNVPaojteRUZD5r2Dhtr9lmWggvFUcE9Pd8XAk7fQK0dI5Y1igPnyUazNqFTCHnI0UdGsHzBIY06urrUIW5VNUcRjXjX+kh86Y16LP8M0hvDl4oDK7EBW5a9gzJtsnFS71WxTurDrsJYgN3jJLBlmSi/yA8MaiY76fktI6++nB4O+uQfK7StpA9Dst+HLM6FLk7r39D/wIWfn2q/MCTF+h4OY+pEcJvNHk+1HHsuKOQOlYDeYGzN/CopK7Zmymu9DfgwpPcVXJ9dZBwx+G4dE3Ri0pnL/hfVaBEbNUkYDIgs5zRpb3ZN68JJy0XTmCcTAgiUZBYmiDhMSMBPl5mts40OpL5bewM+ekrAbFwNL4idUPS2V9XWOGy51UYtcjHUTQB9m9E+aP5ZfvDCZhu+yzenDcYT6UhENpgGfDpJ+im0jjNNgC+z58Y9uYRqN/w+HWrXermZxGQS6mkQ+iJLeEWWHDjFi4v0TjbHyhxPkQSAacJ4IWFT37eivVirQZFGuXpBEI51xvs25K24f0fxuLcAumS5APTPD90D2Xa5J1vMowsdtKgs5nZP3dKmmSr2reAsiodNtBroUpWcjznurHf43zhAlQuQvCCn12zyaXGtaF/Cl0Aj0nmuVf6fEhoCM4xiECqlmtoXKTTA7vaMRTGgXlR1iyHKaXwIDAQABo4IBGDCCARQwDwYDVR0TAQH/BAUwAwEB/zAfBgNVHSMEGDAWgBQkykIO76rGkT7RqvoTWHgqFlBGiTBTBggrBgEFBQcBAQRHMEUwQwYIKwYBBQUHMAKGN2h0dHA6Ly9wa2kuM2tleS5jb21wYW55L2Nhcy9kZW1vL2RlbW9yb290Y2FfMjMwN3JzYS5jcnQwEQYDVR0gBAowCDAGBgRVHSAAMEkGA1UdHwRCMEAwPqA8oDqGOGh0dHA6Ly9wa2kuM2tleS5jb21wYW55L2NybHMvZGVtby9kZW1vcm9vdGNhXzIzMDdyc2EuY3JsMB0GA1UdDgQWBBSVb1aJP6lv/cDXMMG3l1/mLEqvHTAOBgNVHQ8BAf8EBAMCAYYwDQYJKoZIhvcNAQELBQADggIBAGDcHP44ZO26c5p6XyMOzuc7TMkMeDdnqcPD8y+Cnj4V/r8Qq8gdpzjdozw3NMtVfnHP72P1XOcG5U3NUaRtEnP0C4SHnciPttV1WWkaQhzLNU6nnR1M7OiqHVkAmHHZ0U1R8ih8h4LvHO/UzcXFA5avn23udOfZL9tSN9/ljyLIdPAievFGGv94JB+YlykkUHzlrrlFADct4CVKiwoMjhdBMoLnFetNr6ZmTXbImnLMjVhhZHQ0cQfFdTnS7KeN2O4orSqiptkPAZ7ySsP4jEzTVxGzOZbsVna4XeGr5m2P6+ONVIj801Zp5QZh1F7IYV6M2jnIzXcE4+xrn1Nwj0SkOY4NUK5Gh16y78f/R+igjIC+L3VCs9Pr4ePepx1wJSb+180Gy0FED/4DQyAX0bAyGRv6POVsaIpRLAGWkkh6Qn4g9lAVLZydmXAJuQ05m0X4Ljq9EshPwad9tcVGIFcGvw7Wat+75ib40CarKP8OGp//cDVSqlv4JRPNwgo/0lhTXQP2tNNODOMGn3qtPy9MYHHyUjsnhbiDtUGQHL7QrZIAB00aTJFwD4YcMqjTd0b0Sdi34kPrhYLvY5ouBREsF50DhrUrz45YKbZiB5kWA8NsGgbLGiJQurxuNFwezwDYziAyWn+Xr01o8dLTEo5FZOEhWhKbEp4GGoq9BD8v";

        mockServer
                .stubFor(WireMock
                        .get(WireMock.urlPathMatching("/v1/entityProvider/entities/[^/]+/location/attributes"))
                        .willReturn(WireMock.okJson("[]")));
        mockServer
                .stubFor(WireMock
                        .post(WireMock
                                .urlPathMatching("/v1/entityProvider/entities/[^/]+/location/attributes/validate"))
                        .willReturn(WireMock.okJson("true")));
        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v1/entityProvider/entities/[^/]+/locations"))
                        .willReturn(WireMock.okJson("""
                                {
                                  "certificates": [
                                    {"certificateData": "%s", "withKey": true, "certificateType": "X.509"},
                                    {"certificateData": "%s", "withKey": false, "certificateType": "X.509"}
                                  ],
                                  "multipleEntries": true,
                                  "supportKeyManagement": true
                                }""".formatted(certBase64, certBase64))));

        EditLocationRequestDto request = new EditLocationRequestDto();
        request.setDescription("sync with duplicates");
        request.setAttributes(List.of());

        LocationDto dto = locationService
                .editLocation(entityInstanceReference.getSecuredParentUuid(), location.getSecuredUuid(), request);

        // Only one CertificateLocation per unique certificate should exist
        Assertions.assertEquals(1, dto.getCertificates().size());

        // Verify no duplicate rows in DB
        List<CertificateLocation> dbRows = certificateLocationRepository
                .findByCertificateUuidIn(
                        dto.getCertificates().stream().map(c -> UUID.fromString(c.getCertificateUuid())).toList());
        long rowsForThisLocation = dbRows
                .stream()
                .filter(cl -> cl.getLocation().getUuid().equals(location.getUuid()))
                .count();
        Assertions.assertEquals(1, rowsForThisLocation);
    }

    @Test
    void testPushCertificateAlreadyInLocation() throws NotFoundException, LocationException, AttributeException {
        // certificate is already in location from setUp
        Assertions.assertFalse(location.getCertificates().isEmpty());
        UUID existingCertUuid = certificate.getUuid();

        // Count rows before push
        long rowsBefore = certificateLocationRepository
                .findByCertificateUuidIn(List.of(existingCertUuid))
                .stream()
                .filter(cl -> cl.getLocation().getUuid().equals(location.getUuid()))
                .count();

        CertificateContent pushContent = new CertificateContent();
        certificateContentRepository.save(pushContent);
        certificate.setCertificateContent(pushContent);
        certificate.setState(CertificateState.ISSUED);
        certificateRepository.save(certificate);

        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v1/entityProvider/entities/[^/]+/locations/push"))
                        .willReturn(WireMock.okJson("{\"withKey\": true}")));
        mockServer
                .stubFor(WireMock
                        .get(WireMock.urlPathMatching("/v1/entityProvider/entities/[^/]+/locations/push/attributes"))
                        .willReturn(WireMock.okJson("[]")));
        mockServer
                .stubFor(WireMock
                        .get(WireMock.urlPathMatching("/v1/entityProvider/entities/[^/]+/locations/csr/attributes"))
                        .willReturn(WireMock.okJson("[]")));

        PushToLocationRequestDto pushRequest = new PushToLocationRequestDto();
        pushRequest.setAttributes(new ArrayList<>());

        LocationDto dto = locationService
                .pushCertificateToLocation(entityInstanceReference.getSecuredParentUuid(), location.getSecuredUuid(),
                        existingCertUuid.toString(), pushRequest);

        // Certificate should still appear exactly once
        long certCount = dto
                .getCertificates()
                .stream()
                .filter(c -> c.getCertificateUuid().equals(existingCertUuid.toString()))
                .count();
        Assertions.assertEquals(1, certCount);

        // Verify no duplicate rows created in DB
        long rowsAfter = certificateLocationRepository
                .findByCertificateUuidIn(List.of(existingCertUuid))
                .stream()
                .filter(cl -> cl.getLocation().getUuid().equals(location.getUuid()))
                .count();
        Assertions.assertEquals(rowsBefore, rowsAfter);
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("connectorRefusals")
    void doesNotLogConnectorText_whenTheConnectorRefuses(String operation, String refusedPath, String loggedFailure,
            LocationCall call) {
        // given
        var connectorEcho = "connector-echo-7f3a";
        stubConnectorAccepting();
        stubLocationRefusing(refusedPath, connectorEcho);

        // when
        List<String> logged = logsDuring(() -> call.call(this));

        // then
        assertThat(logged).anyMatch(line -> line.contains(loggedFailure));
        SecretLeakProbe.assertNoneReveals(logged, connectorEcho);
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("unreadableCertificateCalls")
    void refusesNamingTheType_whenTheLocationHoldsAnUnreadableCertificate(String operation, LocationCall call) {
        // given
        stubConnectorAccepting();
        stubLocationDetailHolding(UNREADABLE_CERTIFICATE_DATA);

        // when
        ThrowingCallable callTheLocation = () -> call.call(this);

        // then
        assertThatThrownBy(callTheLocation)
                .isInstanceOf(ValidationException.class)
                .hasMessageContaining(CertificateType.X509.getLabel())
                .hasMessageNotContaining(UNREADABLE_CERTIFICATE_DATA);
    }

    @Test
    void rollsBackTheSync_whenTheLocationHoldsAnUnreadableCertificateAfterAReadableOne() throws Exception {
        // given
        X509Certificate storedBeforeTheRefusal = CertificateGeneratorHelper
                .generateCACertificate(null, "CN=stored-before-the-unreadable");
        stubConnectorAccepting();
        stubLocationDetailHolding(Base64.getEncoder().encodeToString(storedBeforeTheRefusal.getEncoded()),
                UNREADABLE_CERTIFICATE_DATA, CertificateType.X509);

        // when
        ThrowingCallable sync = () -> locationService.updateLocationContent(getEntityUuid(), location.getSecuredUuid());

        // then
        assertThatThrownBy(sync).isInstanceOf(ValidationException.class);
        assertThat(certificateLocationRepository.findByCertificateUuidIn(List.of(certificate.getUuid())))
                .as("links of the certificate the location held before the sync")
                .extracting(link -> link.getLocation().getUuid())
                .contains(location.getUuid());
        assertThat(certificateRepository.findByFingerprint(CertificateUtil.getThumbprint(storedBeforeTheRefusal)))
                .as("certificate the sync stored before the refusal")
                .isEmpty();
    }

    @Test
    void refusesToPush_whenTheTypeOfTheCertificateDoesNotSupportLocations() {
        // given
        var unsupported = CertificateOperation.PUSH_TO_LOCATION;
        locationServiceImpl.setTypeHandlerRegistry(registryWithX509Lacking(x509Handler, unsupported));
        PushToLocationRequestDto pushRequest = new PushToLocationRequestDto();
        pushRequest.setAttributes(new ArrayList<>());

        // when
        ThrowingCallable push = () -> locationService
                .pushCertificateToLocation(getEntityUuid(), location.getSecuredUuid(),
                        certificateWithoutLocation.getUuid().toString(), pushRequest);

        // then
        try {
            assertThatThrownBy(push)
                    .isInstanceOf(UnsupportedCertificateTypeException.class)
                    .hasMessageContaining(unsupported.getLabel());
        } finally {
            locationServiceImpl.setTypeHandlerRegistry(typeHandlerRegistry);
        }
        mockServer.verify(0, WireMock.anyRequestedFor(WireMock.anyUrl()));
    }

    @ParameterizedTest
    @EnumSource(value = CertificateOperation.class, names = {"RENEW", "PUSH_TO_LOCATION"})
    void refusesToRenewInTheLocationBeforeAskingForACsr_whenTheTypeOfTheCertificateDoesNotSupportIt(
            CertificateOperation unsupported) {
        // given
        prepareCertificateForRenewalInLocation();
        locationServiceImpl.setTypeHandlerRegistry(registryWithX509Lacking(x509Handler, unsupported));

        // when
        ThrowingCallable renew = () -> locationService
                .renewCertificateInLocation(getEntityUuid(), location.getSecuredUuid(),
                        certificate.getUuid().toString());

        // then
        try {
            assertThatThrownBy(renew)
                    .isInstanceOf(UnsupportedCertificateTypeException.class)
                    .hasMessageContaining(unsupported.getLabel());
        } finally {
            locationServiceImpl.setTypeHandlerRegistry(typeHandlerRegistry);
        }
        mockServer.verify(0, WireMock.anyRequestedFor(WireMock.anyUrl()));
    }

    @Test
    void rollsBackTheSync_whenTheLocationHoldsACertificateOfATypeWithoutAHandler() throws Exception {
        // given
        var typeWithoutAHandler = CertificateType.SSH;
        X509Certificate storedBeforeTheRefusal = CertificateGeneratorHelper
                .generateCACertificate(null, "CN=stored-before-the-refusal");
        stubConnectorAccepting();
        var certificateData = Base64.getEncoder().encodeToString(storedBeforeTheRefusal.getEncoded());
        stubLocationDetailHolding(certificateData, certificateData, typeWithoutAHandler);

        // when
        ThrowingCallable sync = () -> locationService.updateLocationContent(getEntityUuid(), location.getSecuredUuid());

        // then
        assertThatThrownBy(sync)
                .isInstanceOf(UnsupportedCertificateTypeException.class)
                .hasMessageContaining(typeWithoutAHandler.getCode());
        assertThat(certificateLocationRepository.findByCertificateUuidIn(List.of(certificate.getUuid())))
                .as("links of the certificate the location held before the sync")
                .extracting(link -> link.getLocation().getUuid())
                .contains(location.getUuid());
        assertThat(certificateRepository.findByFingerprint(CertificateUtil.getThumbprint(storedBeforeTheRefusal)))
                .as("certificate the sync stored before the refusal")
                .isEmpty();
    }

    @Test
    void logsTheFailure_whenTheAuthorityRefusesTheIssue() throws Exception {
        // given
        var authorityRefusal = new CertificateOperationException("refused by the authority");
        stubConnectorAccepting();
        when(clientOperationService.issueCertificate(any(), any(), any(), any(), any())).thenThrow(authorityRefusal);
        String raProfileUuid = getRaProfile().getUuid().toString();

        // when
        List<String> logged = logsDuring(() -> locationService
                .issueCertificateToLocation(entityInstanceReference.getSecuredParentUuid(), location.getSecuredUuid(),
                        raProfileUuid, new IssueToLocationRequestDto()));

        // then
        assertThat(logged)
                .anyMatch(line -> line.contains("Failed to issue Certificate for Location " + LOCATION_NAME))
                .anyMatch(line -> line.contains(authorityRefusal.getMessage()));
    }

    @Test
    void throwsNotFoundNamingRaProfile_whenIssuingToLocationWithUnknownRaProfile() {
        // given
        var unknownRaProfileUuid = UUID.randomUUID().toString();

        // when
        ThrowingCallable issueToLocation = () -> locationService
                .issueCertificateToLocation(entityInstanceReference.getSecuredParentUuid(), location.getSecuredUuid(),
                        unknownRaProfileUuid, new IssueToLocationRequestDto());

        // then
        assertThatThrownBy(issueToLocation)
                .isInstanceOf(NotFoundException.class)
                .hasMessage("Object of type 'RaProfile' identified by " + unknownRaProfileUuid + " is not found.");
    }

    @Test
    void logsTheFailure_whenTheAuthorityRefusesTheRenewal() throws Exception {
        // given
        var authorityRefusal = new CertificateOperationException("refused by the authority");
        stubConnectorAccepting();
        prepareCertificateForRenewalInLocation();
        when(clientOperationService.renewCertificate(any(), any(), any(), any(), any(), any()))
                .thenThrow(authorityRefusal);

        // when
        List<String> logged = logsDuring(() -> locationService
                .renewCertificateInLocation(entityInstanceReference.getSecuredParentUuid(), location.getSecuredUuid(),
                        certificate.getUuid().toString()));

        // then
        assertThat(logged)
                .anyMatch(line -> line.contains("Failed to renew Certificate for Location " + LOCATION_NAME))
                .anyMatch(line -> line.contains(authorityRefusal.getMessage()));
    }

    @Test
    void testSyncAfterPushReplacesContent()
            throws ConnectorException, LocationException, AttributeException, NotFoundException {
        // Push a new certificate to the location
        String certBase64 = "MIIGIzCCBAugAwIBAgIUXqFSYLp0ubziDvE6soPiV8juAyswDQYJKoZIhvcNAQELBQAwOzEbMBkGA1UEAwwSRGVtb1Jvb3RDQV8yMzA3UlNBMRwwGgYDVQQKDBMzS2V5IENvbXBhbnkgcy5yLm8uMB4XDTIzMDcxOTExMTQwMloXDTM4MDcxNTExMTQwMVowQDEgMB4GA1UEAwwXRGVtb0NsaWVudFN1YkNBXzIzMDdSU0ExHDAaBgNVBAoMEzNLZXkgQ29tcGFueSBzLnIuby4wggIiMA0GCSqGSIb3DQEBAQUAA4ICDwAwggIKAoICAQDX4VT1wD0iNVPaojteRUZD5r2Dhtr9lmWggvFUcE9Pd8XAk7fQK0dI5Y1igPnyUazNqFTCHnI0UdGsHzBIY06urrUIW5VNUcRjXjX+kh86Y16LP8M0hvDl4oDK7EBW5a9gzJtsnFS71WxTurDrsJYgN3jJLBlmSi/yA8MaiY76fktI6++nB4O+uQfK7StpA9Dst+HLM6FLk7r39D/wIWfn2q/MCTF+h4OY+pEcJvNHk+1HHsuKOQOlYDeYGzN/CopK7Zmymu9DfgwpPcVXJ9dZBwx+G4dE3Ri0pnL/hfVaBEbNUkYDIgs5zRpb3ZN68JJy0XTmCcTAgiUZBYmiDhMSMBPl5mts40OpL5bewM+ekrAbFwNL4idUPS2V9XWOGy51UYtcjHUTQB9m9E+aP5ZfvDCZhu+yzenDcYT6UhENpgGfDpJ+im0jjNNgC+z58Y9uYRqN/w+HWrXermZxGQS6mkQ+iJLeEWWHDjFi4v0TjbHyhxPkQSAacJ4IWFT37eivVirQZFGuXpBEI51xvs25K24f0fxuLcAumS5APTPD90D2Xa5J1vMowsdtKgs5nZP3dKmmSr2reAsiodNtBroUpWcjznurHf43zhAlQuQvCCn12zyaXGtaF/Cl0Aj0nmuVf6fEhoCM4xiECqlmtoXKTTA7vaMRTGgXlR1iyHKaXwIDAQABo4IBGDCCARQwDwYDVR0TAQH/BAUwAwEB/zAfBgNVHSMEGDAWgBQkykIO76rGkT7RqvoTWHgqFlBGiTBTBggrBgEFBQcBAQRHMEUwQwYIKwYBBQUHMAKGN2h0dHA6Ly9wa2kuM2tleS5jb21wYW55L2Nhcy9kZW1vL2RlbW9yb290Y2FfMjMwN3JzYS5jcnQwEQYDVR0gBAowCDAGBgRVHSAAMEkGA1UdHwRCMEAwPqA8oDqGOGh0dHA6Ly9wa2kuM2tleS5jb21wYW55L2NybHMvZGVtby9kZW1vcm9vdGNhXzIzMDdyc2EuY3JsMB0GA1UdDgQWBBSVb1aJP6lv/cDXMMG3l1/mLEqvHTAOBgNVHQ8BAf8EBAMCAYYwDQYJKoZIhvcNAQELBQADggIBAGDcHP44ZO26c5p6XyMOzuc7TMkMeDdnqcPD8y+Cnj4V/r8Qq8gdpzjdozw3NMtVfnHP72P1XOcG5U3NUaRtEnP0C4SHnciPttV1WWkaQhzLNU6nnR1M7OiqHVkAmHHZ0U1R8ih8h4LvHO/UzcXFA5avn23udOfZL9tSN9/ljyLIdPAievFGGv94JB+YlykkUHzlrrlFADct4CVKiwoMjhdBMoLnFetNr6ZmTXbImnLMjVhhZHQ0cQfFdTnS7KeN2O4orSqiptkPAZ7ySsP4jEzTVxGzOZbsVna4XeGr5m2P6+ONVIj801Zp5QZh1F7IYV6M2jnIzXcE4+xrn1Nwj0SkOY4NUK5Gh16y78f/R+igjIC+L3VCs9Pr4ePepx1wJSb+180Gy0FED/4DQyAX0bAyGRv6POVsaIpRLAGWkkh6Qn4g9lAVLZydmXAJuQ05m0X4Ljq9EshPwad9tcVGIFcGvw7Wat+75ib40CarKP8OGp//cDVSqlv4JRPNwgo/0lhTXQP2tNNODOMGn3qtPy9MYHHyUjsnhbiDtUGQHL7QrZIAB00aTJFwD4YcMqjTd0b0Sdi34kPrhYLvY5ouBREsF50DhrUrz45YKbZiB5kWA8NsGgbLGiJQurxuNFwezwDYziAyWn+Xr01o8dLTEo5FZOEhWhKbEp4GGoq9BD8v";

        X509CertificateEntity pushedCert = aCertificate().build();
        CertificateContent pushedContent = new CertificateContent();
        certificateContentRepository.save(pushedContent);
        pushedCert.setCertificateContent(pushedContent);
        pushedCert.setState(CertificateState.ISSUED);
        certificateRepository.save(pushedCert);

        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v1/entityProvider/entities/[^/]+/locations/push"))
                        .willReturn(WireMock.okJson("{\"withKey\": false}")));
        mockServer
                .stubFor(WireMock
                        .get(WireMock.urlPathMatching("/v1/entityProvider/entities/[^/]+/locations/push/attributes"))
                        .willReturn(WireMock.okJson("[]")));
        mockServer
                .stubFor(WireMock
                        .get(WireMock.urlPathMatching("/v1/entityProvider/entities/[^/]+/locations/csr/attributes"))
                        .willReturn(WireMock.okJson("[]")));

        PushToLocationRequestDto pushRequest = new PushToLocationRequestDto();
        pushRequest.setAttributes(new ArrayList<>());
        locationService
                .pushCertificateToLocation(entityInstanceReference.getSecuredParentUuid(), location.getSecuredUuid(),
                        pushedCert.getUuid().toString(), pushRequest);

        // Location now has 2 certificates: the original from setUp + the pushed one
        long rowsBefore = certificateLocationRepository
                .findByCertificateUuidIn(List.of(certificate.getUuid(), pushedCert.getUuid()))
                .stream()
                .filter(cl -> cl.getLocation().getUuid().equals(location.getUuid()))
                .count();
        Assertions.assertEquals(2, rowsBefore);

        // Sync — provider returns only the new certificate (the original is gone from keystore)
        mockServer
                .stubFor(WireMock
                        .get(WireMock.urlPathMatching("/v1/entityProvider/entities/[^/]+/location/attributes"))
                        .willReturn(WireMock.okJson("[]")));
        mockServer
                .stubFor(WireMock
                        .post(WireMock
                                .urlPathMatching("/v1/entityProvider/entities/[^/]+/location/attributes/validate"))
                        .willReturn(WireMock.okJson("true")));
        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v1/entityProvider/entities/[^/]+/locations"))
                        .willReturn(WireMock.okJson("""
                                {
                                  "certificates": [
                                    {"certificateData": "%s", "withKey": true, "certificateType": "X.509"}
                                  ],
                                  "multipleEntries": true,
                                  "supportKeyManagement": true
                                }""".formatted(certBase64))));

        EditLocationRequestDto request = new EditLocationRequestDto();
        request.setDescription("sync after push");
        request.setAttributes(List.of());

        LocationDto dto = locationService
                .editLocation(entityInstanceReference.getSecuredParentUuid(), location.getSecuredUuid(), request);

        // Sync replaces all content — only the provider's certificate remains
        Assertions.assertEquals(1, dto.getCertificates().size());

        // The original and pushed certificates are no longer in this location
        long originalCertRows = certificateLocationRepository
                .findByCertificateUuidIn(List.of(certificate.getUuid()))
                .stream()
                .filter(cl -> cl.getLocation().getUuid().equals(location.getUuid()))
                .count();
        Assertions.assertEquals(0, originalCertRows, "Original certificate should be removed after sync");

        long pushedCertRows = certificateLocationRepository
                .findByCertificateUuidIn(List.of(pushedCert.getUuid()))
                .stream()
                .filter(cl -> cl.getLocation().getUuid().equals(location.getUuid()))
                .count();
        Assertions.assertEquals(0, pushedCertRows, "Pushed certificate should be removed after sync");
    }

    @Test
    void testGetObjectsForResource() {
        List<NameAndUuidDto> dtos = locationInternalService.listResourceObjects(SecurityFilter.create(), null, null);
        Assertions.assertEquals(3, dtos.size());
    }

    @Test
    void testIssueToLocation() throws ConnectorException, java.security.cert.CertificateException,
            NoSuchAlgorithmException, CertificateOperationException, IOException, InvalidKeyException,
            CertificateRequestException, LocationException, NotFoundException {
        RaProfile raProfile = getRaProfile();

        ClientCertificateDataResponseDto responseDto = new ClientCertificateDataResponseDto();

        responseDto.setUuid(certificate.getUuid().toString());
        when(clientOperationService.issueCertificate(any(), any(), any(), any(), any())).thenAnswer(inv -> {
            UUID issuedUuid = UUID.fromString(responseDto.getUuid());
            Consumer<UUID> beforeDispatch = inv.getArgument(4);
            beforeDispatch.accept(issuedUuid);
            // the issue action must find the link committed once it is queued
            Assertions
                    .assertTrue(certificateLocationRepository
                            .findById(new CertificateLocationId(location.getUuid(), issuedUuid))
                            .isPresent());
            return responseDto;
        });
        mockServer
                .stubFor(WireMock
                        .get(WireMock.urlPathMatching("/v1/entityProvider/entities/[^/]+/locations/push/attributes"))
                        .willReturn(WireMock.okJson("[]")));
        mockServer
                .stubFor(WireMock
                        .get(WireMock.urlPathMatching("/v1/entityProvider/entities/[^/]+/locations/csr/attributes"))
                        .willReturn(WireMock.okJson("[]")));
        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v1/entityProvider/entities/[^/]+/locations/csr"))
                        .willReturn(WireMock.okJson("{}")));
        LocationDto locationDto = locationService
                .issueCertificateToLocation(entityInstanceReference.getSecuredParentUuid(), location.getSecuredUuid(),
                        String.valueOf(raProfile.getUuid()), new IssueToLocationRequestDto());

        Assertions
                .assertNotNull(locationDto
                        .getCertificates()
                        .stream()
                        .filter(cl -> cl.getCertificateUuid().equals(certificate.getUuid().toString()))
                        .findFirst()
                        .orElse(null));

        X509CertificateEntity newlyIssuedCertificate = aCertificate().build();
        certificateRepository.save(newlyIssuedCertificate);
        responseDto.setUuid(newlyIssuedCertificate.getUuid().toString());
        LocationDto locationDto1 = locationService
                .issueCertificateToLocation(entityInstanceReference.getSecuredParentUuid(), location.getSecuredUuid(),
                        String.valueOf(raProfile.getUuid()), new IssueToLocationRequestDto());
        Assertions
                .assertNotNull(locationDto1
                        .getCertificates()
                        .stream()
                        .filter(cl -> cl.getCertificateUuid().equals(newlyIssuedCertificate.getUuid().toString()))
                        .findFirst()
                        .orElse(null));
    }

    @Test
    void testIssueToLocationRemovesTheLinkWhenTheIssueCannotBeQueued() throws Exception {
        RaProfile raProfile = getRaProfile();
        when(clientOperationService.issueCertificate(any(), any(), any(), any(), any())).thenAnswer(inv -> {
            Consumer<UUID> beforeDispatch = inv.getArgument(4);
            beforeDispatch.accept(certificateWithoutLocation.getUuid());
            throw new IllegalStateException("broker down");
        });
        mockServer
                .stubFor(WireMock
                        .get(WireMock.urlPathMatching("/v1/entityProvider/entities/[^/]+/locations/push/attributes"))
                        .willReturn(WireMock.okJson("[]")));
        mockServer
                .stubFor(WireMock
                        .get(WireMock.urlPathMatching("/v1/entityProvider/entities/[^/]+/locations/csr/attributes"))
                        .willReturn(WireMock.okJson("[]")));
        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v1/entityProvider/entities/[^/]+/locations/csr"))
                        .willReturn(WireMock.okJson("{}")));

        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v1/entityProvider/entities/[^/]+/locations/remove"))
                        .willReturn(WireMock.okJson("{}")));

        Assertions
                .assertThrows(LocationException.class,
                        () -> locationService
                                .issueCertificateToLocation(entityInstanceReference.getSecuredParentUuid(),
                                        location.getSecuredUuid(), String.valueOf(raProfile.getUuid()),
                                        new IssueToLocationRequestDto()));

        Assertions
                .assertFalse(certificateLocationRepository
                        .existsById(
                                new CertificateLocationId(location.getUuid(), certificateWithoutLocation.getUuid())));
    }

    @Test
    void testIssueToLocationKeepsTheLinkWhenTheStashCannotBeRemovedAfterAQueueFailure() throws Exception {
        RaProfile raProfile = getRaProfile();
        when(clientOperationService.issueCertificate(any(), any(), any(), any(), any())).thenAnswer(inv -> {
            Consumer<UUID> beforeDispatch = inv.getArgument(4);
            beforeDispatch.accept(certificateWithoutLocation.getUuid());
            throw new IllegalStateException("broker down");
        });
        mockServer
                .stubFor(WireMock
                        .get(WireMock.urlPathMatching("/v1/entityProvider/entities/[^/]+/locations/push/attributes"))
                        .willReturn(WireMock.okJson("[]")));
        mockServer
                .stubFor(WireMock
                        .get(WireMock.urlPathMatching("/v1/entityProvider/entities/[^/]+/locations/csr/attributes"))
                        .willReturn(WireMock.okJson("[]")));
        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v1/entityProvider/entities/[^/]+/locations/csr"))
                        .willReturn(WireMock.okJson("{}")));
        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v1/entityProvider/entities/[^/]+/locations/remove"))
                        .willReturn(WireMock.serverError()));

        Assertions
                .assertThrows(Exception.class,
                        () -> locationService
                                .issueCertificateToLocation(entityInstanceReference.getSecuredParentUuid(),
                                        location.getSecuredUuid(), String.valueOf(raProfile.getUuid()),
                                        new IssueToLocationRequestDto()));

        // the connector still holds the stash, so the local association it is retried from must stay
        Assertions
                .assertTrue(certificateLocationRepository
                        .existsById(
                                new CertificateLocationId(location.getUuid(), certificateWithoutLocation.getUuid())));
    }

    @Test
    void testIssueToLocationDoesNotCleanUpAgain_whenTheQueueFailureAlreadyRemovedTheLink() throws Exception {
        RaProfile raProfile = getRaProfile();
        when(clientOperationService.issueCertificate(any(), any(), any(), any(), any())).thenAnswer(inv -> {
            Consumer<UUID> beforeDispatch = inv.getArgument(4);
            beforeDispatch.accept(certificateWithoutLocation.getUuid());
            // failing the certificate already removed it from its locations
            certificateLocationRepository
                    .deleteById(new CertificateLocationId(location.getUuid(), certificateWithoutLocation.getUuid()));
            throw new IllegalStateException("broker down");
        });
        mockServer
                .stubFor(WireMock
                        .get(WireMock.urlPathMatching("/v1/entityProvider/entities/[^/]+/locations/push/attributes"))
                        .willReturn(WireMock.okJson("[]")));
        mockServer
                .stubFor(WireMock
                        .get(WireMock.urlPathMatching("/v1/entityProvider/entities/[^/]+/locations/csr/attributes"))
                        .willReturn(WireMock.okJson("[]")));
        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v1/entityProvider/entities/[^/]+/locations/csr"))
                        .willReturn(WireMock.okJson("{}")));

        Assertions
                .assertThrows(LocationException.class,
                        () -> locationService
                                .issueCertificateToLocation(entityInstanceReference.getSecuredParentUuid(),
                                        location.getSecuredUuid(), String.valueOf(raProfile.getUuid()),
                                        new IssueToLocationRequestDto()));

        mockServer
                .verify(0, WireMock
                        .postRequestedFor(
                                WireMock.urlPathMatching("/v1/entityProvider/entities/[^/]+/locations/remove")));
    }

    @Test
    void testIssueToLocationKeepsTheLinkWhenTheQueuedCertificateCannotBeLoaded() throws Exception {
        RaProfile raProfile = getRaProfile();
        ClientCertificateDataResponseDto responseDto = new ClientCertificateDataResponseDto();
        responseDto.setUuid(UUID.randomUUID().toString());
        when(clientOperationService.issueCertificate(any(), any(), any(), any(), any())).thenAnswer(inv -> {
            Consumer<UUID> beforeDispatch = inv.getArgument(4);
            beforeDispatch.accept(certificateWithoutLocation.getUuid());
            return responseDto;
        });
        mockServer
                .stubFor(WireMock
                        .get(WireMock.urlPathMatching("/v1/entityProvider/entities/[^/]+/locations/push/attributes"))
                        .willReturn(WireMock.okJson("[]")));
        mockServer
                .stubFor(WireMock
                        .get(WireMock.urlPathMatching("/v1/entityProvider/entities/[^/]+/locations/csr/attributes"))
                        .willReturn(WireMock.okJson("[]")));
        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v1/entityProvider/entities/[^/]+/locations/csr"))
                        .willReturn(WireMock.okJson("{}")));

        Assertions
                .assertThrows(LocationException.class,
                        () -> locationService
                                .issueCertificateToLocation(entityInstanceReference.getSecuredParentUuid(),
                                        location.getSecuredUuid(), String.valueOf(raProfile.getUuid()),
                                        new IssueToLocationRequestDto()));

        // the issue is already queued, so its worker still needs the link, and the stash must not be removed
        Assertions
                .assertTrue(certificateLocationRepository
                        .existsById(
                                new CertificateLocationId(location.getUuid(), certificateWithoutLocation.getUuid())));
        mockServer
                .verify(0, WireMock
                        .postRequestedFor(
                                WireMock.urlPathMatching("/v1/entityProvider/entities/[^/]+/locations/remove")));
    }

    @Test
    void testPushCertificateToLocation() throws NotFoundException, LocationException, AttributeException {
        X509CertificateEntity certificateToPush = aCertificate().build();
        CertificateContent certificateContent = new CertificateContent();
        certificateContentRepository.save(certificateContent);
        certificateToPush.setCertificateContent(certificateContent);
        certificateToPush.setState(CertificateState.ISSUED);
        certificateToPush.setArchived(true);
        certificateRepository.save(certificateToPush);
        PushToLocationRequestDto pushRequest = new PushToLocationRequestDto();
        pushRequest.setAttributes(new ArrayList<>());
        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v1/entityProvider/entities/[^/]+/locations/push"))
                        .willReturn(WireMock.okJson("{\"withKey\": false}")));
        mockServer
                .stubFor(WireMock
                        .get(WireMock.urlPathMatching("/v1/entityProvider/entities/[^/]+/locations/push/attributes"))
                        .willReturn(WireMock.okJson("[]")));
        mockServer
                .stubFor(WireMock
                        .get(WireMock.urlPathMatching("/v1/entityProvider/entities/[^/]+/locations/csr/attributes"))
                        .willReturn(WireMock.okJson("[]")));
        SecuredParentUUID entityUuid = entityInstanceReference.getSecuredParentUuid();
        SecuredUUID locationUuid = location.getSecuredUuid();
        String certificateUuid = certificateToPush.getUuid().toString();
        Assertions
                .assertThrows(ValidationException.class, () -> locationService
                        .pushCertificateToLocation(entityUuid, locationUuid, certificateUuid, pushRequest));

        certificateToPush.setArchived(false);
        certificateRepository.save(certificateToPush);
        LocationDto locationDto = locationService
                .pushCertificateToLocation(entityUuid, locationUuid, certificateUuid, pushRequest);
        Assertions
                .assertNotNull(locationDto
                        .getCertificates()
                        .stream()
                        .filter(cl -> cl.getCertificateUuid().equals(certificateUuid))
                        .findFirst()
                        .orElse(null));
    }

    @Test
    void renewCertificateInLocation() throws ConnectorException, LocationException, CertificateOperationException,
            java.security.cert.CertificateException, IOException, NoSuchAlgorithmException, InvalidKeyException,
            CertificateRequestException, NotFoundException, AttributeException {
        CertificateLocation certificateLocation = location.getCertificates().stream().findFirst().get();
        DataAttributeV2 pushAttribute = new DataAttributeV2();
        pushAttribute.setUuid(UUID.randomUUID().toString());
        pushAttribute.setContent(List.of(new StringAttributeContentV2("data", "ref")));
        DataAttributeV3 csrAttribute = new DataAttributeV3();
        csrAttribute.setUuid(UUID.randomUUID().toString());
        csrAttribute.setContent(List.of(new StringAttributeContentV3("data", "ref")));
        certificateLocation.setPushAttributes(List.of(pushAttribute));
        certificateLocation.setCsrAttributes(List.of(csrAttribute));
        locationRepository.save(location);

        certificate.setRaProfile(getRaProfile());
        X509CertificateEntity renewedCertificate = aCertificate().build();
        certificateRepository.save(renewedCertificate);
        certificateRepository.save(certificate);

        ClientCertificateDataResponseDto responseDto = new ClientCertificateDataResponseDto();
        responseDto.setUuid(renewedCertificate.getUuid().toString());
        when(clientOperationService.renewCertificate(any(), any(), any(), any(), any(), any())).thenReturn(responseDto);

        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v1/entityProvider/entities/[^/]+/locations/csr"))
                        .willReturn(WireMock.okJson("{}")));
        mockServer
                .stubFor(WireMock
                        .get(WireMock.urlPathMatching("/v1/entityProvider/entities/[^/]+/locations/push/attributes"))
                        .willReturn(WireMock.okJson("[]")));
        mockServer
                .stubFor(WireMock
                        .get(WireMock.urlPathMatching("/v1/entityProvider/entities/[^/]+/locations/csr/attributes"))
                        .willReturn(WireMock.okJson("[]")));

        certificate.setArchived(true);
        certificateRepository.save(certificate);
        Assertions
                .assertThrows(LocationException.class,
                        () -> locationService
                                .renewCertificateInLocation(entityInstanceReference.getSecuredParentUuid(),
                                        location.getSecuredUuid(), certificate.getUuid().toString()));
        certificate.setArchived(false);
        certificateRepository.save(certificate);
        LocationDto locationDto = locationService
                .renewCertificateInLocation(entityInstanceReference.getSecuredParentUuid(), location.getSecuredUuid(),
                        certificate.getUuid().toString());
        Assertions
                .assertNotNull(locationDto
                        .getCertificates()
                        .stream()
                        .filter(cl -> cl.getCertificateUuid().equals(renewedCertificate.getUuid().toString()))
                        .findFirst()
                        .orElse(null));
    }

    @Test
    void returnsTheNewCertificate_whenRenewingInTheLocationForASuccessor() throws Exception {
        // given
        CertificateLocation certificateLocation = location.getCertificates().stream().findFirst().get();
        DataAttributeV2 pushAttribute = new DataAttributeV2();
        pushAttribute.setUuid(UUID.randomUUID().toString());
        pushAttribute.setContent(List.of(new StringAttributeContentV2("data", "ref")));
        DataAttributeV3 csrAttribute = new DataAttributeV3();
        csrAttribute.setUuid(UUID.randomUUID().toString());
        csrAttribute.setContent(List.of(new StringAttributeContentV3("data", "ref")));
        certificateLocation.setPushAttributes(List.of(pushAttribute));
        certificateLocation.setCsrAttributes(List.of(csrAttribute));
        locationRepository.save(location);
        certificate.setRaProfile(getRaProfile());
        certificateRepository.save(certificate);
        X509CertificateEntity renewedCertificate = aCertificate().build();
        certificateRepository.save(renewedCertificate);
        ClientCertificateDataResponseDto responseDto = new ClientCertificateDataResponseDto();
        responseDto.setUuid(renewedCertificate.getUuid().toString());
        when(clientOperationService.renewCertificate(any(), any(), any(), any(), any(), any()))
                .thenAnswer(runStepBeforeDispatchAndReturn(renewedCertificate.getUuid(), responseDto));
        mockServer.stubFor(WireMock.post(WireMock.urlPathMatching(CSR_PATH)).willReturn(WireMock.okJson("{}")));
        mockServer
                .stubFor(
                        WireMock.get(WireMock.urlPathMatching(PUSH_ATTRIBUTES_PATH)).willReturn(WireMock.okJson("[]")));
        mockServer
                .stubFor(WireMock.get(WireMock.urlPathMatching(CSR_ATTRIBUTES_PATH)).willReturn(WireMock.okJson("[]")));

        // when
        UUID successorUuid = locationService
                .renewCertificateInLocationForSuccessor(entityInstanceReference.getSecuredParentUuid(),
                        location.getSecuredUuid(), certificate.getUuid(), null);

        // then
        assertThat(successorUuid).isEqualTo(renewedCertificate.getUuid());
        assertThat(certificateLocationRepository
                .findById(new CertificateLocationId(location.getUuid(), renewedCertificate.getUuid()))).isPresent();
    }

    @Test
    void rekeysTheCertificate_whenTheLocationGeneratesARequestWithANewKey() throws Exception {
        // given
        stubConnectorAccepting();
        prepareCertificateForRenewalInLocation();
        X509CertificateEntity rekeyedCertificate = aCertificate().build();
        certificateRepository.save(rekeyedCertificate);
        ClientCertificateDataResponseDto responseDto = new ClientCertificateDataResponseDto();
        responseDto.setUuid(rekeyedCertificate.getUuid().toString());
        when(clientOperationService.renewalFor(any(), any(), eq(certificate.getUuid()), any(), any()))
                .thenReturn(Optional.of(ResourceAction.REKEY));
        when(clientOperationService.rekeyCertificate(any(), any(), any(), any(), any(), any()))
                .thenAnswer(runStepBeforeDispatchAndReturn(rekeyedCertificate.getUuid(), responseDto));
        List<UUID> trackedBeforeDispatch = new ArrayList<>();

        // when
        UUID successorUuid = locationService
                .renewCertificateInLocationForSuccessor(entityInstanceReference.getSecuredParentUuid(),
                        location.getSecuredUuid(), certificate.getUuid(), trackedBeforeDispatch::add);

        // then
        assertThat(successorUuid).isEqualTo(rekeyedCertificate.getUuid());
        assertThat(trackedBeforeDispatch).containsExactly(rekeyedCertificate.getUuid());
        verify(clientOperationService)
                .rekeyCertificate(any(), any(), eq(certificate.getUuid().toString()), any(), isNull(), any());
        verify(clientOperationService, never()).renewCertificate(any(), any(), any(), any(), any(), any());
    }

    @Test
    void commitsTheLinkAfterTheCallersStepBeforeTheRenewalIsQueued_whenRenewingForASuccessor() throws Exception {
        // given
        stubConnectorAccepting();
        prepareCertificateForRenewalInLocation();
        X509CertificateEntity renewedCertificate = aCertificate().build();
        certificateRepository.save(renewedCertificate);
        ClientCertificateDataResponseDto responseDto = new ClientCertificateDataResponseDto();
        responseDto.setUuid(renewedCertificate.getUuid().toString());
        CertificateLocationId renewedEntry = new CertificateLocationId(location.getUuid(),
                renewedCertificate.getUuid());
        Map<String, Boolean> linkedAt = new LinkedHashMap<>();
        when(clientOperationService.renewCertificate(any(), any(), any(), any(), any(), any()))
                .thenAnswer(invocation -> {
                    invocation.<Consumer<UUID>>getArgument(5).accept(renewedCertificate.getUuid());
                    linkedAt.put("dispatch", certificateLocationRepository.existsById(renewedEntry));
                    return responseDto;
                });
        Consumer<UUID> callersStep = successorUuid -> linkedAt
                .put("callersStep", certificateLocationRepository.existsById(renewedEntry));

        // when
        locationService
                .renewCertificateInLocationForSuccessor(entityInstanceReference.getSecuredParentUuid(),
                        location.getSecuredUuid(), certificate.getUuid(), callersStep);

        // then
        assertThat(linkedAt).containsExactly(Map.entry("callersStep", false), Map.entry("dispatch", true));
    }

    @Test
    void callsTheLocationAndTheAuthorityWithoutATransaction_whenRenewingForASuccessor() throws Exception {
        // given
        prepareCertificateForRenewalInLocation();
        X509CertificateEntity renewedCertificate = aCertificate().build();
        certificateRepository.save(renewedCertificate);
        Map<String, Boolean> transactionActiveInCall = new LinkedHashMap<>();
        recordTransactionInLocationAndAuthorityCalls(transactionActiveInCall, renewedCertificate.getUuid());

        // when
        UUID successorUuid = locationService
                .renewCertificateInLocationForSuccessor(entityInstanceReference.getSecuredParentUuid(),
                        location.getSecuredUuid(), certificate.getUuid(), null);

        // then
        assertThat(successorUuid).isEqualTo(renewedCertificate.getUuid());
        assertThat(transactionActiveInCall)
                .containsOnlyKeys("generateCsr", "renewalFor", "renewCertificate", "listPushAttributes",
                        "listCsrAttributes")
                .doesNotContainValue(true);
        assertThat(certificateLocationRepository
                .findById(new CertificateLocationId(location.getUuid(), renewedCertificate.getUuid()))).isPresent();
    }

    @Test
    void callsTheLocationAndTheAuthorityWithoutATransaction_whenRenewingInTheLocation() throws Exception {
        // given
        prepareCertificateForRenewalInLocation();
        X509CertificateEntity renewedCertificate = aCertificate().build();
        certificateRepository.save(renewedCertificate);
        Map<String, Boolean> transactionActiveInCall = new LinkedHashMap<>();
        recordTransactionInLocationAndAuthorityCalls(transactionActiveInCall, renewedCertificate.getUuid());

        // when
        LocationDto locationDto = locationService
                .renewCertificateInLocation(entityInstanceReference.getSecuredParentUuid(), location.getSecuredUuid(),
                        certificate.getUuid().toString());

        // then
        assertThat(transactionActiveInCall)
                .containsOnlyKeys("generateCsr", "renewalFor", "renewCertificate", "listPushAttributes",
                        "listCsrAttributes")
                .doesNotContainValue(true);
        assertThat(locationDto.getCertificates())
                .anyMatch(entry -> entry.getCertificateUuid().equals(renewedCertificate.getUuid().toString()));
    }

    @Test
    void holdsNoPooledConnection_whenListingTheLocationsAttributesToLinkTheRenewedCertificate() throws Exception {
        // given
        prepareCertificateForRenewalInLocation();
        X509CertificateEntity renewedCertificate = certificateRepository.save(aCertificate().build());
        LocationSyncApiClient locationClient = recordTransactionInLocationAndAuthorityCalls(new LinkedHashMap<>(),
                renewedCertificate.getUuid());
        HikariPoolMXBean pool = dataSource.unwrap(HikariDataSource.class).getHikariPoolMXBean();
        List<Integer> activeInAttributeCalls = new ArrayList<>();
        Answer<List<BaseAttribute>> recordingActiveConnections = invocation -> {
            activeInAttributeCalls.add(pool.getActiveConnections());
            return List.of();
        };
        when(locationClient.listPushCertificateAttributes(any(), any())).thenAnswer(recordingActiveConnections);
        when(locationClient.listGenerateCsrAttributes(any(), any())).thenAnswer(recordingActiveConnections);
        int activeBefore = pool.getActiveConnections();

        // when
        locationService
                .renewCertificateInLocation(entityInstanceReference.getSecuredParentUuid(), location.getSecuredUuid(),
                        certificate.getUuid().toString());

        // then
        assertThat(activeInAttributeCalls).isNotEmpty().containsOnly(activeBefore);
    }

    @Test
    void refusesTheRenewal_whenTheRenewedCertificateCannotBeAddedToTheLocation() throws Exception {
        // given
        prepareCertificateForRenewalInLocation();
        UUID missingRenewedCertificateUuid = UUID.randomUUID();
        recordTransactionInLocationAndAuthorityCalls(new LinkedHashMap<>(), missingRenewedCertificateUuid);

        // when
        ThrowingCallable renewInTheLocation = () -> locationService
                .renewCertificateInLocation(entityInstanceReference.getSecuredParentUuid(), location.getSecuredUuid(),
                        certificate.getUuid().toString());

        // then
        assertThatThrownBy(renewInTheLocation)
                .isInstanceOf(LocationException.class)
                .hasMessageContaining("Failed to add the new certificate to the location.")
                .hasMessageContaining(missingRenewedCertificateUuid.toString())
                .hasMessageNotContaining("Exception");
    }

    @Test
    void linksNothing_whenTheLocationMovesToAnotherEntityDuringTheRenewal() throws Exception {
        // given
        prepareCertificateForRenewalInLocation();
        X509CertificateEntity renewedCertificate = certificateRepository.save(aCertificate().build());
        recordTransactionInLocationAndAuthorityCalls(new LinkedHashMap<>(), renewedCertificate.getUuid());
        EntityInstanceReference otherEntity = anotherEntity();
        ClientCertificateDataResponseDto responseDto = new ClientCertificateDataResponseDto();
        responseDto.setUuid(renewedCertificate.getUuid().toString());
        when(clientOperationService.renewCertificate(any(), any(), any(), any(), any(), any()))
                .thenAnswer(invocation -> {
                    Location moved = reloadedLocation();
                    moved.setEntityInstanceReference(otherEntity);
                    locationRepository.save(moved);
                    return responseDto;
                });

        // when
        ThrowingCallable renewInTheLocation = () -> locationService
                .renewCertificateInLocation(entityInstanceReference.getSecuredParentUuid(), location.getSecuredUuid(),
                        certificate.getUuid().toString());

        // then
        assertThatThrownBy(renewInTheLocation)
                .isInstanceOf(LocationException.class)
                .hasMessageContaining("Failed to add the new certificate to the location.");
        assertThat(certificateLocationRepository
                .findById(new CertificateLocationId(location.getUuid(), renewedCertificate.getUuid()))).isEmpty();
    }

    @Test
    void reportsTheLocationNotFound_whenItMovesToAnotherEntityAfterTheRenewedCertificateIsLinked() throws Exception {
        // given
        prepareCertificateForRenewalInLocation();
        X509CertificateEntity renewedCertificate = certificateRepository.save(aCertificate().build());
        recordTransactionInLocationAndAuthorityCalls(new LinkedHashMap<>(), renewedCertificate.getUuid());
        EntityInstanceReference otherEntity = anotherEntity();
        doAnswer(invocation -> {
            Location moved = reloadedLocation();
            moved.setEntityInstanceReference(otherEntity);
            locationRepository.save(moved);
            return invocation.callRealMethod();
        }).when(transactionHandler).runInTransaction(any());

        // when
        ThrowingCallable renewInTheLocation = () -> locationService
                .renewCertificateInLocation(entityInstanceReference.getSecuredParentUuid(), location.getSecuredUuid(),
                        certificate.getUuid().toString());

        // then
        assertThatThrownBy(renewInTheLocation).isInstanceOf(NotFoundException.class);
        assertThat(certificateLocationRepository
                .findById(new CertificateLocationId(location.getUuid(), renewedCertificate.getUuid()))).isPresent();
    }

    @Test
    void givesNoInternalDetail_whenAddingTheRenewedCertificateToTheLocationFailsUnexpectedly() throws Exception {
        // given
        prepareCertificateForRenewalInLocation();
        X509CertificateEntity renewedCertificate = certificateRepository.save(aCertificate().build());
        LocationSyncApiClient locationClient = recordTransactionInLocationAndAuthorityCalls(new LinkedHashMap<>(),
                renewedCertificate.getUuid());
        String databaseDetail = "duplicate key value violates unique constraint \"certificate_location_pkey\"";
        when(locationClient.listPushCertificateAttributes(any(), any()))
                .thenThrow(new IllegalStateException(databaseDetail));

        // when
        ThrowingCallable renewInTheLocation = () -> locationService
                .renewCertificateInLocation(entityInstanceReference.getSecuredParentUuid(), location.getSecuredUuid(),
                        certificate.getUuid().toString());

        // then
        assertThatThrownBy(renewInTheLocation)
                .isInstanceOf(LocationException.class)
                .hasMessageContaining("Failed to add the new certificate to the location.")
                .hasMessageNotContaining(databaseDetail);
    }

    @Test
    void renewCertificateInLocationRefusesARegistrationProtectedCertificateBeforeGeneratingACsr() throws Exception {
        // Location renew can never present a registration challenge, so the challenge gate would refuse it
        // anyway; refusing up front keeps the location from generating a key and CSR nobody will use.
        CertificateLocation certificateLocation = location.getCertificates().stream().findFirst().get();
        DataAttributeV2 pushAttribute = new DataAttributeV2();
        pushAttribute.setUuid(UUID.randomUUID().toString());
        pushAttribute.setContent(List.of(new StringAttributeContentV2("data", "ref")));
        DataAttributeV3 csrAttribute = new DataAttributeV3();
        csrAttribute.setUuid(UUID.randomUUID().toString());
        csrAttribute.setContent(List.of(new StringAttributeContentV3("data", "ref")));
        certificateLocation.setPushAttributes(List.of(pushAttribute));
        certificateLocation.setCsrAttributes(List.of(csrAttribute));
        locationRepository.save(location);
        certificate.setRaProfile(getRaProfile());
        certificateRepository.save(certificate);

        CertificateRegistrationAuthorization authorization = new CertificateRegistrationAuthorization();
        authorization.setCertificateUuid(certificate.getUuid());
        authorization.setState(RegistrationState.ACTIVE);
        authorization.setFailedAttempts(0);
        registrationChallengeStore.store(authorization, "s3cret-value-1234");
        authorizationRepository.save(authorization);

        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v1/entityProvider/entities/[^/]+/locations/csr"))
                        .willReturn(WireMock.okJson("{}")));
        mockServer
                .stubFor(WireMock
                        .get(WireMock.urlPathMatching("/v1/entityProvider/entities/[^/]+/locations/csr/attributes"))
                        .willReturn(WireMock.okJson("[]")));

        LocationException ex = Assertions
                .assertThrows(LocationException.class,
                        () -> locationService
                                .renewCertificateInLocation(entityInstanceReference.getSecuredParentUuid(),
                                        location.getSecuredUuid(), certificate.getUuid().toString()));
        Assertions
                .assertTrue(ex.getMessage().contains("The certificate registration challenge is required."),
                        "the refusal must carry the gate's reason");
        Assertions
                .assertFalse(ex.getMessage().contains("through the API"),
                        "a Locked or Expired registration shares this path, so no retry advice may be given");
        mockServer
                .verify(0, WireMock
                        .postRequestedFor(WireMock.urlPathMatching("/v1/entityProvider/entities/[^/]+/locations/csr")));
        verify(clientOperationService, never()).renewCertificate(any(), any(), any(), any(), any(), any());
        Assertions
                .assertTrue(
                        eventHistoryRepository
                                .findByCertificateOrderByCreatedDesc(certificate)
                                .stream()
                                .anyMatch(h -> h.getEvent() == CertificateEvent.RENEW
                                        && h.getStatus() == CertificateEventStatus.FAILED),
                        "the refused renew must be recorded in the certificate history, as the gate records it");
    }

    @Test
    void renewCertificateInLocationProceedsWhenTheRegistrationIsClosed() throws Exception {
        CertificateLocation certificateLocation = location.getCertificates().stream().findFirst().get();
        DataAttributeV2 pushAttribute = new DataAttributeV2();
        pushAttribute.setUuid(UUID.randomUUID().toString());
        pushAttribute.setContent(List.of(new StringAttributeContentV2("data", "ref")));
        DataAttributeV3 csrAttribute = new DataAttributeV3();
        csrAttribute.setUuid(UUID.randomUUID().toString());
        csrAttribute.setContent(List.of(new StringAttributeContentV3("data", "ref")));
        certificateLocation.setPushAttributes(List.of(pushAttribute));
        certificateLocation.setCsrAttributes(List.of(csrAttribute));
        locationRepository.save(location);
        certificate.setRaProfile(getRaProfile());
        certificateRepository.save(certificate);

        CertificateRegistrationAuthorization authorization = new CertificateRegistrationAuthorization();
        authorization.setCertificateUuid(certificate.getUuid());
        authorization.setState(RegistrationState.CLOSED);
        authorization.setFailedAttempts(0);
        registrationChallengeStore.store(authorization, "s3cret-value-1234");
        authorizationRepository.save(authorization);

        Certificate renewedCertificate = certificateRepository.save(aCertificate().build());
        ClientCertificateDataResponseDto responseDto = new ClientCertificateDataResponseDto();
        responseDto.setUuid(renewedCertificate.getUuid().toString());
        when(clientOperationService.renewCertificate(any(), any(), any(), any(), any(), any())).thenReturn(responseDto);
        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v1/entityProvider/entities/[^/]+/locations/csr"))
                        .willReturn(WireMock.okJson("{}")));
        mockServer
                .stubFor(WireMock
                        .get(WireMock.urlPathMatching("/v1/entityProvider/entities/[^/]+/locations/push/attributes"))
                        .willReturn(WireMock.okJson("[]")));
        mockServer
                .stubFor(WireMock
                        .get(WireMock.urlPathMatching("/v1/entityProvider/entities/[^/]+/locations/csr/attributes"))
                        .willReturn(WireMock.okJson("[]")));

        locationService
                .renewCertificateInLocation(entityInstanceReference.getSecuredParentUuid(), location.getSecuredUuid(),
                        certificate.getUuid().toString());

        verify(clientOperationService).renewCertificate(any(), any(), any(), any(), any(), any());
    }

    @Test
    void testRemoveCertificatesFromLocationsOnDelete() {
        SecuredUUID certificateUuid = certificate.getSecuredUuid();

        List<CertificateLocation> associations = certificateLocationRepository
                .findByCertificateUuidIn(List.of(certificate.getUuid()));
        Assertions.assertEquals(3, associations.size());

        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v1/entityProvider/entities/[^/]+/locations/remove"))
                        .willReturn(WireMock.okJson("{}")));

        locationInternalService.removeCertificatesFromLocationsOnDelete(List.of(certificateUuid));

        mockServer
                .verify(WireMock.moreThanOrExactly(1), WireMock
                        .postRequestedFor(
                                WireMock.urlPathMatching("/v1/entityProvider/entities/[^/]+/locations/remove")));

        associations = certificateLocationRepository.findByCertificateUuidIn(List.of(certificate.getUuid()));
        Assertions.assertEquals(0, associations.size());
    }

    @Test
    void testGetResourceObject() throws NotFoundException {
        NameAndUuidDto nameAndUuidDto = locationInternalService.getResourceObjectInternal(location.getUuid());
        Assertions.assertEquals(location.getUuid().toString(), nameAndUuidDto.getUuid());
        Assertions.assertEquals(location.getName(), nameAndUuidDto.getName());

        nameAndUuidDto = locationInternalService.getResourceObjectExternal(location.getSecuredUuid());
        Assertions.assertEquals(location.getUuid().toString(), nameAndUuidDto.getUuid());
        Assertions.assertEquals(location.getName(), nameAndUuidDto.getName());
    }

    @Test
    void refusesResourceObject_whenTheCallerMayNotSeeTheOwningEntity() {
        // given
        denyResourceAccess(Resource.ENTITY, ResourceAction.DETAIL);
        var locationUuid = location.getSecuredUuid();

        // when / then
        assertThatThrownBy(() -> locationInternalService.getResourceObjectExternal(locationUuid))
                .isInstanceOf(AccessDeniedException.class);
    }

    @Test
    void refusesThePermissionChain_whenEntityDetailIsDenied() {
        // given
        denyResourceAccess(Resource.ENTITY, ResourceAction.DETAIL, entityInstanceReference.getUuid());
        SecuredUUID locationUuid = location.getSecuredUuid();

        // when
        ThrowingCallable evaluatePermissionChain = () -> locationInternalService.evaluatePermissionChain(locationUuid);

        // then
        assertThatThrownBy(evaluatePermissionChain).isInstanceOf(AccessDeniedException.class);
    }

    @Test
    void allowsThePermissionChain_whenOnlyAuthorityDetailIsDenied() {
        // given
        denyResourceAccess(Resource.AUTHORITY, ResourceAction.DETAIL, entityInstanceReference.getUuid());
        SecuredUUID locationUuid = location.getSecuredUuid();

        // when
        ThrowingCallable evaluatePermissionChain = () -> locationInternalService.evaluatePermissionChain(locationUuid);

        // then
        assertThatCode(evaluatePermissionChain).doesNotThrowAnyException();
    }

    private RaProfile getRaProfile() {
        RaProfile raProfile = new RaProfile();
        raProfile.setEnabled(true);
        AuthorityInstanceReference authorityInstanceReference = new AuthorityInstanceReference();
        authorityInstanceReference.setStatus("connected");
        Connector connector = new Connector();
        connector.setVersion(ConnectorVersion.V1);
        connector.setStatus(ConnectorStatus.CONNECTED);
        connectorRepository.save(connector);
        authorityInstanceReference.setConnector(connector);
        authorityInstanceReferenceRepository.save(authorityInstanceReference);
        raProfile.setAuthorityInstanceReference(authorityInstanceReference);
        raProfileRepository.save(raProfile);
        return raProfile;
    }

    @Test
    void pushCertificateToLocation_blocked_when_certInPendingRevoke() {
        certificateWithoutLocation.setState(CertificateState.PENDING_REVOKE);
        certificateRepository.save(certificateWithoutLocation);

        PushToLocationRequestDto request = new PushToLocationRequestDto();
        request.setAttributes(List.of());

        SecuredParentUUID entityParent = entityInstanceReference.getSecuredParentUuid();
        SecuredUUID locationSecured = location.getSecuredUuid();
        String certUuid = certificateWithoutLocation.getUuid().toString();
        ValidationException ex = Assertions
                .assertThrows(ValidationException.class, () -> locationService
                        .pushCertificateToLocation(entityParent, locationSecured, certUuid, request));
        Assertions
                .assertTrue(ex.getMessage().toLowerCase().contains("cannot push"),
                        "expected error mentioning push rejection, got: " + ex.getMessage());
    }

    @Test
    void pushCertificateToLocation_blocked_when_certInFailed() {
        certificateWithoutLocation.setState(CertificateState.FAILED);
        certificateRepository.save(certificateWithoutLocation);

        PushToLocationRequestDto request = new PushToLocationRequestDto();
        request.setAttributes(List.of());

        SecuredParentUUID entityParent = entityInstanceReference.getSecuredParentUuid();
        SecuredUUID locationSecured = location.getSecuredUuid();
        String certUuid = certificateWithoutLocation.getUuid().toString();
        ValidationException ex = Assertions
                .assertThrows(ValidationException.class, () -> locationService
                        .pushCertificateToLocation(entityParent, locationSecured, certUuid, request));
        Assertions
                .assertTrue(ex.getMessage().toLowerCase().contains("cannot push"),
                        "expected error mentioning push rejection, got: " + ex.getMessage());
    }

    @Test
    void pushCertificateToLocation_preAssociates_when_certInPendingIssue() throws Exception {
        // PENDING_ISSUE certs have no certificate content yet; push should fall through to
        // the pre-association path (cert content is pushed later when issuance finalizes).
        certificateWithoutLocation.setState(CertificateState.PENDING_ISSUE);
        certificateWithoutLocation.setCertificateContent(null);
        certificateWithoutLocation.setCertificateContentId(null);
        certificateRepository.save(certificateWithoutLocation);

        // The pre-association path still consults the connector to learn the push/csr attribute
        // schema (so it can persist the right shape); stub minimal empty schemas.
        mockServer
                .stubFor(WireMock
                        .get(WireMock.urlPathMatching("/v1/entityProvider/entities/[^/]+/locations/push/attributes"))
                        .willReturn(WireMock.okJson("[]")));
        mockServer
                .stubFor(WireMock
                        .get(WireMock.urlPathMatching("/v1/entityProvider/entities/[^/]+/locations/csr/attributes"))
                        .willReturn(WireMock.okJson("[]")));

        PushToLocationRequestDto request = new PushToLocationRequestDto();
        request.setAttributes(List.of());

        // Should not throw — cert is pre-associated to the location
        Assertions
                .assertDoesNotThrow(() -> locationService
                        .pushCertificateToLocation(entityInstanceReference.getSecuredParentUuid(),
                                location.getSecuredUuid(), certificateWithoutLocation.getUuid().toString(), request));

        // Verify pre-association: the cert is now linked to the location in the DB.
        // Query via certificateLocationRepository to avoid lazy-collection access outside a session.
        long associations = certificateLocationRepository
                .findByCertificateUuidIn(List.of(certificateWithoutLocation.getUuid()))
                .stream()
                .filter(cl -> cl.getLocation().getUuid().equals(location.getUuid()))
                .count();
        Assertions
                .assertEquals(1, associations,
                        "expected the PENDING_ISSUE certificate to be pre-associated with the location");
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("entityScopedCalls")
    void testEntityScopedCall_refusesALocationUnderAnotherEntity(String endpoint, EntityScopedCall call) {
        SecuredParentUUID otherEntityUuid = anotherEntity().getSecuredParentUuid();
        SecuredUUID locationUuid = location.getSecuredUuid();

        NotFoundException refusal = Assertions
                .assertThrows(NotFoundException.class, () -> call.call(locationService, otherEntityUuid, locationUuid));

        Assertions
                .assertTrue(refusal.getMessage().contains(location.getUuid().toString()),
                        endpoint + ": " + refusal.getMessage());
        Location unchanged = reloadedLocation();
        Assertions.assertTrue(unchanged.getEnabled());
        Assertions.assertEquals(entityInstanceReference.getUuid(), unchanged.getEntityInstanceReferenceUuid());
        mockServer.verify(0, WireMock.anyRequestedFor(WireMock.anyUrl()));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("callsWithoutConnector")
    void testEntityScopedCall_acceptsALocationUnderItsOwnEntity(String endpoint, EntityScopedCall call) {
        SecuredParentUUID entityUuid = entityInstanceReference.getSecuredParentUuid();
        SecuredUUID locationUuid = location.getSecuredUuid();

        Assertions.assertDoesNotThrow(() -> call.call(locationService, entityUuid, locationUuid), endpoint);
    }

    @FunctionalInterface
    private interface EntityScopedCall {
        void call(LocationExternalService service, SecuredParentUUID entityUuid, SecuredUUID locationUuid)
                throws Exception;
    }

    private static Stream<Arguments> entityScopedCalls() {
        String certificateUuid = UUID.randomUUID().toString();
        String raProfileUuid = UUID.randomUUID().toString();
        return Stream
                .concat(callsWithoutConnector(), Stream
                        .of(call("list push attributes", LocationExternalService::listPushAttributes),
                                call("list CSR attributes", LocationExternalService::listCsrAttributes),
                                call("push certificate",
                                        (service, entity, locationUuid) -> service
                                                .pushCertificateToLocation(entity, locationUuid, certificateUuid,
                                                        new PushToLocationRequestDto())),
                                call("remove certificate",
                                        (service, entity, locationUuid) -> service
                                                .removeCertificateFromLocation(entity, locationUuid, certificateUuid)),
                                call("issue certificate",
                                        (service, entity, locationUuid) -> service
                                                .issueCertificateToLocation(entity, locationUuid, raProfileUuid,
                                                        new IssueToLocationRequestDto())),
                                call("sync", LocationExternalService::updateLocationContent),
                                call("renew certificate", (service, entity, locationUuid) -> service
                                        .renewCertificateInLocation(entity, locationUuid, certificateUuid))));
    }

    private static Stream<Arguments> callsWithoutConnector() {
        return Stream
                .of(call("get", LocationExternalService::getLocation),
                        call("enable", LocationExternalService::enableLocation),
                        call("disable", LocationExternalService::disableLocation),
                        call("delete", LocationExternalService::deleteLocation));
    }

    private static Arguments call(String endpoint, EntityScopedCall call) {
        return Arguments.of(endpoint, call);
    }

    private EntityInstanceReference anotherEntity() {
        EntityInstanceReference otherEntity = new EntityInstanceReference();
        otherEntity.setEntityInstanceUuid("5b0f3d2c-8a51-4c8e-9a43-0c4f6b1e2d77");
        otherEntity.setConnector(entityInstanceReference.getConnector());
        return entityInstanceReferenceRepository.save(otherEntity);
    }

    private Location reloadedLocation() {
        return locationRepository.findByUuid(location.getUuid()).orElseThrow();
    }

    private static EditLocationRequestDto editRequest() {
        EditLocationRequestDto request = new EditLocationRequestDto();
        request.setDescription("edited");
        request.setAttributes(List.of());
        return request;
    }

    @FunctionalInterface
    private interface LocationCall {
        void call(LocationServiceITest test) throws Exception;
    }

    private static Stream<Arguments> connectorRefusals() {
        return Stream
                .of(Arguments
                        .of("list push attributes", PUSH_ATTRIBUTES_PATH, "Failed to list push Attributes",
                                (LocationCall) test -> test.locationService
                                        .listPushAttributes(test.getEntityUuid(), test.location.getSecuredUuid())),
                        Arguments
                                .of("list CSR attributes", CSR_ATTRIBUTES_PATH, "Failed to list CSR Attributes",
                                        (LocationCall) test -> test.locationService
                                                .listCsrAttributes(test.getEntityUuid(),
                                                        test.location.getSecuredUuid())),
                        Arguments
                                .of("edit", LOCATIONS_PATH, "Failed to get Location " + LOCATION_NAME + " details",
                                        (LocationCall) test -> test.locationService
                                                .editLocation(test.getEntityUuid(), test.location.getSecuredUuid(),
                                                        editRequest())),
                        Arguments
                                .of("sync", LOCATIONS_PATH, "Failed to get Location details",
                                        (LocationCall) test -> test.locationService
                                                .updateLocationContent(test.getEntityUuid(),
                                                        test.location.getSecuredUuid())),
                        Arguments
                                .of("issue", CSR_PATH, "Failed to generate CSR for the Location",
                                        (LocationCall) test -> test.locationService
                                                .issueCertificateToLocation(test.getEntityUuid(),
                                                        test.location.getSecuredUuid(),
                                                        test.getRaProfile().getUuid().toString(),
                                                        new IssueToLocationRequestDto())),
                        Arguments
                                .of("push", LOCATION_PUSH_PATH, "Failed to push Certificate",
                                        (LocationCall) LocationServiceITest::pushIssuedCertificate),
                        Arguments
                                .of("remove", LOCATION_REMOVE_PATH, "Failed to remove Certificate",
                                        (LocationCall) test -> test.locationService
                                                .removeCertificateFromLocation(test.getEntityUuid(),
                                                        test.location.getSecuredUuid(),
                                                        test.certificate.getUuid().toString())),
                        Arguments
                                .of("remove on certificate deletion", LOCATION_REMOVE_PATH,
                                        "Failed to remove Certificate",
                                        (LocationCall) test -> test.locationInternalService
                                                .removeCertificatesFromLocationsOnDelete(
                                                        List.of(test.certificate.getSecuredUuid()))));
    }

    private static Stream<Arguments> unreadableCertificateCalls() {
        return Stream
                .of(Arguments
                        .of("add",
                                (LocationCall) test -> test.locationService
                                        .addLocation(test.getEntityUuid(), test.addRequest("unreadable-location"))),
                        Arguments
                                .of("edit",
                                        (LocationCall) test -> test.locationService
                                                .editLocation(test.getEntityUuid(), test.location.getSecuredUuid(),
                                                        editRequest())),
                        Arguments
                                .of("sync", (LocationCall) test -> test.locationService
                                        .updateLocationContent(test.getEntityUuid(), test.location.getSecuredUuid())));
    }

    private SecuredParentUUID getEntityUuid() {
        return entityInstanceReference.getSecuredParentUuid();
    }

    private void pushIssuedCertificate() throws Exception {
        certificate.setCertificateContent(certificateContentRepository.save(aCertificateContent().build()));
        certificate.setState(CertificateState.ISSUED);
        certificateRepository.save(certificate);
        PushToLocationRequestDto pushRequest = new PushToLocationRequestDto();
        pushRequest.setAttributes(new ArrayList<>());
        locationService
                .pushCertificateToLocation(getEntityUuid(), location.getSecuredUuid(), certificate.getUuid().toString(),
                        pushRequest);
    }

    /** Answers as Core does: runs the caller's step before dispatch with the new certificate, then returns. */
    private static Answer<Object> runStepBeforeDispatchAndReturn(UUID successorUuid,
            ClientCertificateDataResponseDto response) {
        return invocation -> {
            invocation.<Consumer<UUID>>getArgument(5).accept(successorUuid);
            return response;
        };
    }

    private static Answer<Object> recordingTransaction(Map<String, Boolean> transactionActiveInCall, String call,
            Object result) {
        return invocation -> {
            transactionActiveInCall.put(call, TransactionSynchronizationManager.isActualTransactionActive());
            return result;
        };
    }

    /**
     * Stubs the location and the authority to record whether a transaction is active in each call, and to renew the
     * certificate into the given one.
     */
    private LocationSyncApiClient recordTransactionInLocationAndAuthorityCalls(
            Map<String, Boolean> transactionActiveInCall, UUID renewedUuid) throws Exception {
        ClientCertificateDataResponseDto responseDto = new ClientCertificateDataResponseDto();
        responseDto.setUuid(renewedUuid.toString());
        LocationSyncApiClient locationClient = mock(LocationSyncApiClient.class);
        doReturn(locationClient).when(connectorApiFactory).getLocationApiClient(any());
        when(locationClient.generateCsrLocation(any(), any(), any()))
                .thenAnswer(recordingTransaction(transactionActiveInCall, "generateCsr", new GenerateCsrResponseDto()));
        when(locationClient.listPushCertificateAttributes(any(), any()))
                .thenAnswer(recordingTransaction(transactionActiveInCall, "listPushAttributes", List.of()));
        when(locationClient.listGenerateCsrAttributes(any(), any()))
                .thenAnswer(recordingTransaction(transactionActiveInCall, "listCsrAttributes", List.of()));
        when(clientOperationService.renewalFor(any(), any(), any(), any(), any()))
                .thenAnswer(recordingTransaction(transactionActiveInCall, "renewalFor", Optional.empty()));
        Answer<Object> recordingRenewal = recordingTransaction(transactionActiveInCall, "renewCertificate",
                responseDto);
        when(clientOperationService.renewCertificate(any(), any(), any(), any(), any(), any()))
                .thenAnswer(invocation -> {
                    Object answer = recordingRenewal.answer(invocation);
                    Consumer<UUID> beforeDispatch = invocation.getArgument(5);
                    if (beforeDispatch != null) {
                        beforeDispatch.accept(renewedUuid);
                    }
                    return answer;
                });
        return locationClient;
    }

    private void prepareCertificateForRenewalInLocation() {
        CertificateLocation certificateLocation = location.getCertificates().stream().findFirst().orElseThrow();
        DataAttributeV2 pushAttribute = new DataAttributeV2();
        pushAttribute.setUuid(UUID.randomUUID().toString());
        pushAttribute.setContent(List.of(new StringAttributeContentV2("data", "ref")));
        DataAttributeV3 csrAttribute = new DataAttributeV3();
        csrAttribute.setUuid(UUID.randomUUID().toString());
        csrAttribute.setContent(List.of(new StringAttributeContentV3("data", "ref")));
        certificateLocation.setPushAttributes(List.of(pushAttribute));
        certificateLocation.setCsrAttributes(List.of(csrAttribute));
        locationRepository.save(location);
        certificate.setRaProfile(getRaProfile());
        certificateRepository.save(certificate);
    }

    private AddLocationRequestDto addRequest(String name) {
        RequestAttributeV2 requestAttribute = new RequestAttributeV2();
        requestAttribute.setUuid(UUID.fromString(testAttribute2.getUuid()));
        requestAttribute.setName(testAttribute2.getName());
        requestAttribute.setContent(List.of(new StringAttributeContentV2("test")));
        AddLocationRequestDto request = new AddLocationRequestDto();
        request.setName(name);
        request.setAttributes(List.of(requestAttribute));
        return request;
    }

    private void stubConnectorAccepting() {
        stubLocationDetail();
        mockServer
                .stubFor(
                        WireMock.get(WireMock.urlPathMatching(PUSH_ATTRIBUTES_PATH)).willReturn(WireMock.okJson("[]")));
        mockServer
                .stubFor(WireMock.get(WireMock.urlPathMatching(CSR_ATTRIBUTES_PATH)).willReturn(WireMock.okJson("[]")));
        mockServer.stubFor(WireMock.post(WireMock.urlPathMatching(CSR_PATH)).willReturn(WireMock.okJson("{}")));
    }

    private void stubLocationDetailHolding(String certificateData) {
        mockServer.stubFor(WireMock.post(WireMock.urlPathMatching(LOCATIONS_PATH)).willReturn(WireMock.okJson("""
                {
                  "certificates": [
                    {"certificateData": "%s", "withKey": true, "certificateType": "X.509"}
                  ],
                  "multipleEntries": true,
                  "supportKeyManagement": true
                }""".formatted(certificateData))));
    }

    private void stubLocationDetailHolding(String x509CertificateData, String dataOfTheSecondEntry,
            CertificateType typeOfTheSecondEntry) {
        mockServer.stubFor(WireMock.post(WireMock.urlPathMatching(LOCATIONS_PATH)).willReturn(WireMock.okJson("""
                {
                  "certificates": [
                    {"certificateData": "%s", "withKey": true, "certificateType": "X.509"},
                    {"certificateData": "%s", "withKey": true, "certificateType": "%s"}
                  ],
                  "multipleEntries": true,
                  "supportKeyManagement": true
                }""".formatted(x509CertificateData, dataOfTheSecondEntry, typeOfTheSecondEntry.getCode()))));
    }

    private void stubLocationRefusing(String path, String connectorText) {
        mockServer
                .stubFor(WireMock
                        .any(WireMock.urlPathMatching(path))
                        .willReturn(WireMock.jsonResponse("{\"message\": \"refused: " + connectorText + "\"}", 400)));
    }

    private static List<String> logsDuring(ThrowingCallable call) {
        try (SecretLeakProbe probe = SecretLeakProbe.capture()) {
            catchThrowable(call);
            return probe.logged();
        }
    }

    private void stubLocationDetail() {
        mockServer
                .stubFor(WireMock
                        .get(WireMock.urlPathMatching("/v1/entityProvider/entities/[^/]+/location/attributes"))
                        .willReturn(WireMock.okJson("[]")));
        mockServer
                .stubFor(WireMock
                        .post(WireMock
                                .urlPathMatching("/v1/entityProvider/entities/[^/]+/location/attributes/validate"))
                        .willReturn(WireMock.okJson("true")));
        mockServer
                .stubFor(WireMock
                        .post(WireMock.urlPathMatching("/v1/entityProvider/entities/[^/]+/locations"))
                        .willReturn(WireMock.okJson("""
                                {
                                  "certificates": [],
                                  "multipleEntries": true,
                                  "supportKeyManagement": true
                                }""")));
    }

}
