package com.otilm.core.integration.service;

import com.github.tomakehurst.wiremock.WireMockServer;
import com.github.tomakehurst.wiremock.client.WireMock;
import com.otilm.api.exception.AttributeException;
import com.otilm.api.exception.ConnectorException;
import com.otilm.api.exception.NotFoundException;
import com.otilm.api.exception.NotSupportedException;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.client.attribute.ResponseAttribute;
import com.otilm.api.model.client.attribute.ResponseAttributeV3;
import com.otilm.api.model.common.NameAndUuidDto;
import com.otilm.api.model.common.attribute.common.AttributeType;
import com.otilm.api.model.common.attribute.common.callback.AttributeCallback;
import com.otilm.api.model.common.attribute.common.callback.AttributeCallbackMapping;
import com.otilm.api.model.common.attribute.common.callback.AttributeValueTarget;
import com.otilm.api.model.common.attribute.common.callback.RequestAttributeCallback;
import com.otilm.api.model.common.attribute.common.content.AttributeContentType;
import com.otilm.api.model.common.attribute.common.properties.CustomAttributeProperties;
import com.otilm.api.model.common.attribute.common.properties.DataAttributeProperties;
import com.otilm.api.model.common.attribute.v2.content.BaseAttributeContentV2;
import com.otilm.api.model.common.attribute.v2.content.StringAttributeContentV2;
import com.otilm.api.model.common.attribute.v3.CustomAttributeV3;
import com.otilm.api.model.common.attribute.v3.DataAttributeV3;
import com.otilm.api.model.common.attribute.v3.content.BaseAttributeContentV3;
import com.otilm.api.model.common.attribute.v3.content.ResourceObjectContent;
import com.otilm.api.model.common.attribute.v3.content.StringAttributeContentV3;
import com.otilm.api.model.common.attribute.v3.content.data.ResourceCertificateContentData;
import com.otilm.api.model.common.attribute.v3.content.data.ResourceSimpleContentData;
import com.otilm.api.model.core.auth.AttributeResource;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.certificate.CertificateState;
import com.otilm.api.model.core.certificate.CertificateValidationStatus;
import com.otilm.api.model.core.other.ResourceDto;
import com.otilm.api.model.core.other.ResourceEvent;
import com.otilm.api.model.core.other.ResourceEventDto;
import com.otilm.api.model.core.search.SearchFieldDataByGroupDto;
import com.otilm.api.model.core.search.SearchFieldDataDto;
import com.otilm.core.dao.entity.AttributeContent2Object;
import com.otilm.core.dao.entity.AttributeContentItem;
import com.otilm.core.dao.entity.AttributeDefinition;
import com.otilm.core.dao.entity.AttributeRelation;
import com.otilm.core.dao.entity.AuthorityInstanceReference;
import com.otilm.core.dao.entity.Certificate;
import com.otilm.core.dao.entity.CertificateContent;
import com.otilm.core.dao.entity.RaProfile;
import com.otilm.core.dao.entity.X509CertificateEntity;
import com.otilm.core.dao.repository.AttributeContent2ObjectRepository;
import com.otilm.core.dao.repository.AttributeContentItemRepository;
import com.otilm.core.dao.repository.AttributeDefinitionRepository;
import com.otilm.core.dao.repository.AttributeRelationRepository;
import com.otilm.core.dao.repository.AuthorityInstanceReferenceRepository;
import com.otilm.core.dao.repository.CertificateContentRepository;
import com.otilm.core.dao.repository.CertificateRepository;
import com.otilm.core.dao.repository.RaProfileRepository;
import com.otilm.core.enums.FilterField;
import com.otilm.core.model.auth.ResourceAction;
import com.otilm.core.security.authz.SecuredResource;
import com.otilm.core.security.authz.SecuredUUID;
import com.otilm.core.security.authz.SecurityFilter;
import com.otilm.core.security.authz.opa.dto.OpaObjectAccessResult;
import com.otilm.core.security.authz.opa.dto.OpaRequestedResource;
import com.otilm.core.security.authz.opa.dto.OpaResourceAccessResult;
import com.otilm.core.service.CertificateInternalService;
import com.otilm.core.service.ResourceExternalService;
import com.otilm.core.service.ResourceInternalService;
import com.otilm.core.util.BaseSpringBootTest;
import com.otilm.core.util.WireMockPorts;
import jakarta.transaction.Transactional;
import java.io.Serializable;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.authorization.AuthorizationDeniedException;

import static com.otilm.core.util.builders.CertificateBuilder.aCertificate;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.Mockito.when;

class ResourceServiceITest extends BaseSpringBootTest {

    private static final String CERTIFICATE_UUID = "c1cfe60f-2556-461f-9a64-9dd8e92158cf";
    private static final String ATTRIBUTE_UUID = "f1982dfe-2523-45cf-9bfe-034ff1659369";

    @Autowired
    private ResourceExternalService resourceService;
    @Autowired
    private ResourceInternalService resourceInternalService;

    @Autowired
    private CertificateContentRepository certificateContentRepository;

    @Autowired
    private CertificateRepository certificateRepository;

    @Autowired
    private AttributeDefinitionRepository attributeDefinitionRepository;
    @Autowired
    private AuthorityInstanceReferenceRepository authorityInstanceReferenceRepository;
    @Autowired
    private RaProfileRepository raProfileRepository;
    @Autowired
    private AttributeContentItemRepository attributeContentItemRepository;
    @Autowired
    private AttributeContent2ObjectRepository attributeContent2ObjectRepository;

    @Autowired
    private AttributeRelationRepository attributeRelationRepository;

    @Autowired
    private CertificateInternalService certificateService;

    private WireMockServer mockServer;

    private Certificate certificate;

    @AfterEach
    void tearDown() {
        mockServer.stop();
    }

    @BeforeEach
    void setUp() {
        mockServer = new WireMockServer(WireMockPorts.AUTH_SERVICE);
        mockServer.start();
        WireMock.configureFor("localhost", mockServer.port());

        WireMock
                .stubFor(WireMock
                        .get(WireMock.urlPathEqualTo("/auth/users"))
                        .willReturn(WireMock
                                .aResponse()
                                .withHeader("Content-Type", "application/json")
                                .withBody( // UserWithPaginationDto
                                        """
                                                {
                                                    "currentPage": 1,
                                                    "pageSize": 2,
                                                    "totalPages": 1,
                                                    "totalCount": 2,
                                                    "hasPrevious": 0,
                                                    "hasNext": 0,
                                                    "data": [
                                                        {
                                                            "uuid": "mock-user-uuid",
                                                            "username": "mockUser",
                                                            "groups": [],
                                                            "enabled": true,
                                                            "systemUser": false
                                                        },
                                                        {
                                                            "uuid": "mock-user-uuid-2",
                                                            "username": "mockUser2",
                                                            "groups": [],
                                                            "enabled": true,
                                                            "systemUser": false
                                                        }
                                                    ]
                                                }
                                                """)));

        certificate = createCertificate(UUID.fromString(CERTIFICATE_UUID), "123456", "123456789", "testCertificate");

        CustomAttributeV3 attribute = new CustomAttributeV3();
        attribute.setUuid(ATTRIBUTE_UUID);
        attribute.setName("testAttribute");
        attribute.setDescription("description");
        attribute.setContentType(AttributeContentType.STRING);
        CustomAttributeProperties attributeProperties = new CustomAttributeProperties();
        attributeProperties.setReadOnly(true);
        attributeProperties.setRequired(true);
        attribute.setProperties(attributeProperties);

        AttributeDefinition attributeDefinition = new AttributeDefinition();
        attributeDefinition.setUuid(UUID.fromString(ATTRIBUTE_UUID));
        attributeDefinition.setName("testAttribute");
        attributeDefinition.setAttributeUuid(UUID.fromString(ATTRIBUTE_UUID));
        attributeDefinition.setContentType(AttributeContentType.STRING);
        attributeDefinition.setLabel("testAttributeLabel");
        attributeDefinition.setType(AttributeType.CUSTOM);
        attributeDefinition.setDefinition(attribute);
        attributeDefinition.setEnabled(true);
        attributeDefinition.setVersion(3);
        attributeDefinitionRepository.save(attributeDefinition);

        AttributeRelation attributeRelation = new AttributeRelation();
        attributeRelation.setResource(Resource.CERTIFICATE);
        attributeRelation.setAttributeDefinitionUuid(attributeDefinition.getUuid());
        attributeRelationRepository.save(attributeRelation);
    }

    private Certificate createCertificate(UUID uuid, String content, String serialNumber, String subjectDn) {
        CertificateContent certificateContent = new CertificateContent();
        certificateContent.setContent(content);
        certificateContent = certificateContentRepository.save(certificateContent);

        X509CertificateEntity newCertificate = aCertificate()
                .withSubjectDn(subjectDn)
                .withIssuerDn("testCertificate")
                .withSerialNumber(serialNumber)
                .withState(CertificateState.ISSUED)
                .withValidationStatus(CertificateValidationStatus.VALID)
                .withCertificateContent(certificateContent)
                .withCertificateContentId(certificateContent.getId())
                .withUuid(uuid)
                .build();
        return certificateRepository.save(newCertificate);
    }

    @Test
    void testListResources() {
        // Call the method to test
        List<ResourceDto> resources = resourceService.listResources();

        // Assert the expected results
        Assertions.assertNotNull(resources);
        Assertions.assertFalse(resources.isEmpty(), "Resource list should not be empty");
        Assertions
                .assertTrue(resources
                        .stream()
                        .anyMatch(resource -> resource.getResource().getCode().equals(Resource.Codes.CERTIFICATE)),
                        "Resource list should contain CERTIFICATE resource");
    }

    @Test
    void testGetResourceObjects() {
        List<Resource> resources = List
                .of(Resource.ACME_PROFILE, Resource.AUTHORITY, Resource.ATTRIBUTE, Resource.COMPLIANCE_PROFILE,
                        Resource.CONNECTOR, Resource.CERTIFICATE, Resource.CREDENTIAL, Resource.ENTITY, Resource.GROUP,
                        Resource.LOCATION, Resource.RA_PROFILE, Resource.SCEP_PROFILE, Resource.TOKEN_PROFILE,
                        Resource.TOKEN, Resource.USER, Resource.CMP_PROFILE);

        for (Resource resource : resources) {
            // Call the method to test and check that it does not throw an exception
            Assertions
                    .assertDoesNotThrow(() -> resourceInternalService.getResourceObjectsInternal(resource, null, null),
                            "Should not throw exception for resource: " + resource);
        }

        // Throw NotFoundException for unsupported resource
        Resource unsupportedResource = Resource.ROLE;
        Assertions
                .assertThrows(NotSupportedException.class,
                        () -> resourceInternalService.getResourceObjectsInternal(unsupportedResource, null, null),
                        "Should throw NotSupportedException for unsupported resource: " + unsupportedResource);
        Assertions
                .assertThrows(NotSupportedException.class,
                        () -> resourceInternalService.getResourceObjectsInternal(Resource.RULE, null, null),
                        "Should throw NotSupportedException for unsupported resource: " + Resource.RULE);
    }

    @Test
    void getResourceObjectsRespectsCallerScope() throws NotSupportedException, NotFoundException {
        RaProfile inScope = new RaProfile();
        inScope.setName("In scope RA profile");
        inScope = raProfileRepository.save(inScope);

        RaProfile outOfScope = new RaProfile();
        outOfScope.setName("Out of scope RA profile");
        raProfileRepository.save(outOfScope);

        UUID inScopeUuid = inScope.getUuid();

        // OPA OBJECTS policy allows the caller to see only the in-scope RA profile for the LIST action.
        // The ObjectFilterAspect reads this result and narrows the SecurityFilter accordingly.
        OpaObjectAccessResult scopedAccess = new OpaObjectAccessResult();
        scopedAccess.setActionAllowedForGroupOfObjects(false);
        scopedAccess.setAllowedObjects(List.of(inScopeUuid.toString()));
        scopedAccess.setForbiddenObjects(List.of());
        when(opaClient
                .checkObjectAccess(any(),
                        argThat(req -> isObjectAccessRequestForResource(req, Resource.RA_PROFILE, ResourceAction.LIST)),
                        any(), any()))
                .thenReturn(scopedAccess);

        List<NameAndUuidDto> objects = resourceService
                .getResourceObjects(SecuredResource.fromResource(Resource.RA_PROFILE), SecurityFilter.create(), null,
                        null);

        Assertions.assertNotNull(objects);
        Assertions.assertEquals(1, objects.size(), "Listing must be narrowed to the single in-scope RA profile");
        Assertions
                .assertEquals(inScopeUuid.toString(), objects.getFirst().getUuid(),
                        "Only the in-scope RA profile must be returned");
    }

    private static boolean isObjectAccessRequestForResource(OpaRequestedResource requestedResource, Resource resource,
            ResourceAction action) {
        return requestedResource != null && requestedResource.getProperties() != null
                && (requestedResource.getProperties().containsKey("name")
                        && requestedResource.getProperties().get("name").equals(resource.getCode()))
                && (requestedResource.getProperties().containsKey("action")
                        && requestedResource.getProperties().get("action").equals(action.getCode()));
    }

    @Test
    void testUpdateAttributeContentForObject() throws NotFoundException, AttributeException {
        SecuredUUID certificateUuid = SecuredUUID.fromString(CERTIFICATE_UUID);
        UUID attributeUuid = UUID.fromString(ATTRIBUTE_UUID);
        List<BaseAttributeContentV3<?>> request = List.of(new StringAttributeContentV3("test3"));
        List<ResponseAttribute> responseAttributes = resourceService
                .updateAttributeContentForObject(SecuredResource.fromResource(Resource.CERTIFICATE), certificateUuid,
                        attributeUuid, request);

        Assertions
                .assertEquals("test3",
                        ((ResponseAttributeV3) responseAttributes.getFirst()).getContent().getFirst().getData());

        List<BaseAttributeContentV2<?>> requestV2 = List.of(new StringAttributeContentV2("test2"));
        responseAttributes = resourceService
                .updateAttributeContentForObject(SecuredResource.fromResource(Resource.CERTIFICATE), certificateUuid,
                        attributeUuid, requestV2);

        Assertions
                .assertEquals("test2",
                        ((ResponseAttributeV3) responseAttributes.getFirst()).getContent().getFirst().getData());

        // Should throw NotSupported
        SecuredResource attributeResource = SecuredResource.fromResource(Resource.ATTRIBUTE);
        Assertions
                .assertThrows(NotSupportedException.class, () -> resourceService
                        .updateAttributeContentForObject(attributeResource, certificateUuid, attributeUuid, request));

        SecuredResource ruleResource = SecuredResource.fromResource(Resource.RULE);
        Assertions
                .assertThrows(NotSupportedException.class, () -> resourceService
                        .updateAttributeContentForObject(ruleResource, certificateUuid, attributeUuid, request));
    }

    @Test
    void testListResourceRuleFilterFields() throws NotFoundException {
        // Resource without filter fields and attributes should return empty list
        List<SearchFieldDataByGroupDto> filterFields = resourceService
                .listResourceRuleFilterFields(Resource.USER, false);
        Assertions.assertNotNull(filterFields);
        Assertions
                .assertTrue(filterFields.isEmpty(),
                        "Filter fields list should be empty for resource: " + Resource.USER);

        // Resource == CERTIFICATE should return non-empty list
        filterFields = resourceService.listResourceRuleFilterFields(Resource.CERTIFICATE, false);
        Assertions.assertNotNull(filterFields);
        Assertions
                .assertFalse(filterFields.isEmpty(),
                        "Filter fields list should not be empty for resource: " + Resource.CERTIFICATE);
    }

    @Test
    void cbomContributionListingFilterIsNotOfferedAsRuleCondition() throws NotFoundException {
        assertThat(resourceService
                .listResourceRuleFilterFields(Resource.CBOM, false)
                .stream()
                .flatMap(group -> group.getSearchFieldData().stream())
                .map(SearchFieldDataDto::getFieldIdentifier))
                .contains(FilterField.CBOM_ASSET_SYNC_STATE.name())
                .doesNotContain(FilterField.CBOM_HAS_CONTRIBUTED_ASSETS.name());
    }

    @Test
    void omitsObservationFilters_whenListingCryptoAssetRuleConditions() throws Exception {
        // given
        Resource inventory = Resource.CRYPTO_ASSET;

        // when
        List<SearchFieldDataByGroupDto> fields = resourceService.listResourceRuleFilterFields(inventory, false);

        // then
        assertThat(fields
                .stream()
                .flatMap(group -> group.getSearchFieldData().stream())
                .map(SearchFieldDataDto::getFieldIdentifier))
                .contains(FilterField.CBOM_ASSET_NAME.name())
                .doesNotContain(FilterField.CBOM_ASSET_APPLICATION.name(), FilterField.CBOM_ASSET_PRODUCER_HOST.name(),
                        FilterField.CBOM_ASSET_SERVICE.name(), FilterField.CBOM_ASSET_PORT.name());
    }

    @Test
    void commentHostResourceOffersOnlyTheCommentableResources() throws NotFoundException {
        assertThat(offeredValues(Resource.COMMENT, FilterField.COMMENT_HOST_RESOURCE))
                .containsExactlyInAnyOrder(Resource.getCommentableResources().toArray())
                .doesNotContain(Resource.NONE, Resource.ANY, Resource.COMMENT, Resource.CERTIFICATE_REQUEST);
    }

    @Test
    void resourceFieldsOfferNoWildcardsARecordCannotCarry() throws NotFoundException {
        assertThat(offeredValues(Resource.AUDIT_LOG, FilterField.AUDIT_LOG_RESOURCE))
                .contains(Resource.NONE, Resource.CERTIFICATE)
                .doesNotContain(Resource.ANY);
        assertThat(offeredValues(Resource.AUDIT_LOG, FilterField.AUDIT_LOG_AFFILIATED_RESOURCE))
                .contains(Resource.CERTIFICATE)
                .doesNotContain(Resource.NONE, Resource.ANY);
        assertThat(offeredValues(Resource.APPROVAL, FilterField.APPROVAL_RESOURCE))
                .contains(Resource.CERTIFICATE)
                .doesNotContain(Resource.NONE, Resource.ANY);
    }

    @Test
    void offersStoredValues_whenFieldIsDeclaredOnACertificateSubtype() throws Exception {
        // given
        var hybridSignatureAlgorithm = "ML-DSA-65";
        createHybridCertificate(hybridSignatureAlgorithm);

        // when
        Object[] offered = offeredValues(Resource.CERTIFICATE, FilterField.ALT_SIGNATURE_ALGORITHM);

        // then
        assertThat(offered).contains(hybridSignatureAlgorithm);
    }

    private Object[] offeredValues(Resource resource, FilterField field) throws NotFoundException {
        SearchFieldDataDto data = resourceService
                .listResourceRuleFilterFields(resource, false)
                .stream()
                .flatMap(group -> group.getSearchFieldData().stream())
                .filter(candidate -> field.name().equals(candidate.getFieldIdentifier()))
                .findFirst()
                .orElseThrow();
        return data.getValue() instanceof List<?> propertyValues
                ? propertyValues.toArray()
                : (Object[]) data.getValue();
    }

    /**
     * Every resource that declares filter fields must actually be servable by this endpoint, not just by the predicate
     * builder. The two ways a field reaches this endpoint disagree about what counts as a list: the caller routes on
     * {@code SearchFieldTypeEnum}, while the value handling switches on {@code FilterFieldType}, and
     * {@code NATIVE_ARRAY} is a list under the second but not the first. A resource carrying such a field returned HTTP
     * 500 to any authenticated caller -- {@code Resource.OID} and {@code Resource.TIME_QUALITY_CONFIGURATION} both did,
     * and neither was covered.
     *
     * <p>
     * Covering only two hand-picked resources let that ship. Iterating them all turns the whole class of omission --
     * this mismatch, a missing {@code ResourceToClass} constant, or the next one -- into a build failure, which is why
     * this asserts nothing about the cause.
     */
    @Test
    void everyResourceWithFilterFieldsCanBeListed() {
        List<Resource> declared = Arrays
                .stream(Resource.values())
                .filter(resource -> !FilterField.getEnumsForResource(resource).isEmpty())
                .toList();

        Assertions
                .assertFalse(declared.isEmpty(),
                        "FilterField declares fields for at least one resource, or this test proves nothing");

        for (Resource resource : declared) {
            Assertions
                    .assertDoesNotThrow(() -> resourceService.listResourceRuleFilterFields(resource, false),
                            "listResourceRuleFilterFields must not throw for resource " + resource
                                    + "; every declared filter field must be servable by this endpoint");
        }
    }

    @Test
    void testListResourceEvents() {
        // Call the method to test
        List<ResourceEventDto> events = resourceService.listResourceEvents(Resource.CERTIFICATE);

        // Assert the expected results
        Assertions.assertNotNull(events);
        Assertions.assertFalse(events.isEmpty(), "Resource event list should not be empty");
        Assertions
                .assertTrue(
                        events
                                .stream()
                                .anyMatch(event -> event
                                        .getEvent()
                                        .getCode()
                                        .equals(ResourceEvent.CERTIFICATE_DISCOVERED.getCode())),
                        "Resource event list should contain CERTIFICATE_DISCOVERED event");
    }

    @Test
    void testListAllResourceEvents() {
        // Call the method to test
        Map<ResourceEvent, List<ResourceEventDto>> events = resourceService.listAllResourceEvents();

        // Assert the expected results
        Assertions.assertNotNull(events);
        Assertions.assertFalse(events.isEmpty(), "Resource event map should not be empty");
        Assertions
                .assertTrue(events
                        .keySet()
                        .stream()
                        .anyMatch(event -> event.getCode().equals(ResourceEvent.CERTIFICATE_DISCOVERED.getCode())),
                        "Resource event map should contain CERTIFICATE_DISCOVERED event");
    }

    @Test
    @Transactional
    void testLoadResourceObjectContentDataFromDataAttributes()
            throws NotFoundException, AttributeException, ConnectorException {
        DataAttributeV3 nonResourceAttribute = new DataAttributeV3();
        nonResourceAttribute.setName("name");
        nonResourceAttribute.setContentType(AttributeContentType.DATE);

        Certificate certificate1 = createCertificate(UUID.randomUUID(), "1234567", "1234567890", "testCertificate1");

        DataAttributeV3 resourceAttribute = new DataAttributeV3();
        resourceAttribute.setContentType(AttributeContentType.RESOURCE);
        resourceAttribute.setName("resource");
        ResourceCertificateContentData data = new ResourceCertificateContentData();
        data.setUuid(certificate.getUuid().toString());
        ResourceCertificateContentData data2 = new ResourceCertificateContentData();
        data2.setUuid(certificate1.getUuid().toString());
        resourceAttribute
                .setContent(List.of(new ResourceObjectContent("ref", data), new ResourceObjectContent("ref2", data2)));
        DataAttributeProperties properties = new DataAttributeProperties();
        resourceAttribute.setProperties(properties);
        properties.setResource(AttributeResource.CERTIFICATE);

        resourceInternalService.loadResourceObjectContentData(List.of(nonResourceAttribute, resourceAttribute));
        Assertions.assertNull(nonResourceAttribute.getContent());
        Assertions.assertEquals(2, resourceAttribute.getContent().size());
        ResourceCertificateContentData dataWithResource = (ResourceCertificateContentData) resourceAttribute
                .getContent()
                .getFirst()
                .getData();
        Assertions.assertEquals(certificate.getContentData(), dataWithResource.getContent());
        Assertions.assertEquals(AttributeResource.CERTIFICATE, dataWithResource.getResource());
        Assertions.assertEquals(certificate.getCommonName(), dataWithResource.getName());
        Assertions.assertEquals(certificate.getUuid().toString(), dataWithResource.getUuid());

        dataWithResource = (ResourceCertificateContentData) resourceAttribute.getContent().get(1).getData();
        Assertions.assertEquals(certificate1.getContentData(), dataWithResource.getContent());
        Assertions.assertEquals(AttributeResource.CERTIFICATE, dataWithResource.getResource());
        Assertions.assertEquals(certificate1.getCommonName(), dataWithResource.getName());
        Assertions.assertEquals(certificate1.getUuid().toString(), dataWithResource.getUuid());
    }

    @Test
    void testLoadResourceObjectContentDataToBody() throws NotFoundException, AttributeException, ConnectorException {
        AuthorityInstanceReference authorityInstance = new AuthorityInstanceReference();
        authorityInstance.setName("auth");
        authorityInstanceReferenceRepository.save(authorityInstance);

        createAttributes(authorityInstance);

        RequestAttributeCallback requestAttributeCallback = new RequestAttributeCallback();
        Map<String, AttributeResource> authorityMap = Map.of("to", AttributeResource.AUTHORITY);
        resourceInternalService.loadResourceObjectContentData(null, requestAttributeCallback, authorityMap);
        Assertions.assertNull(requestAttributeCallback.getBody());
        AttributeCallback attributeCallback = new AttributeCallback();
        resourceInternalService
                .loadResourceObjectContentData(attributeCallback, requestAttributeCallback, authorityMap);
        Assertions.assertNull(requestAttributeCallback.getBody());
        AttributeCallbackMapping stringMapping = new AttributeCallbackMapping();
        stringMapping.setAttributeContentType(AttributeContentType.STRING);
        AttributeCallbackMapping resourceMapping = new AttributeCallbackMapping();
        resourceMapping.setAttributeContentType(AttributeContentType.RESOURCE);
        resourceMapping.setTo("to");
        resourceMapping.setTargets(Set.of(AttributeValueTarget.PATH_VARIABLE, AttributeValueTarget.BODY));
        attributeCallback.setMappings(Set.of(stringMapping, resourceMapping));

        Map<String, Serializable> body = new HashMap<>();

        body
                .put(resourceMapping.getTo(), (Serializable) Map
                        .of("uuid", authorityInstance.getUuid().toString(), "name", authorityInstance.getName()));
        requestAttributeCallback.setBody(body);
        resourceInternalService
                .loadResourceObjectContentData(attributeCallback, requestAttributeCallback, authorityMap);
        assertCorrectBodyData(requestAttributeCallback, resourceMapping, authorityInstance);
        Assertions
                .assertEquals("name",
                        ((ResourceSimpleContentData) requestAttributeCallback.getBody().get(resourceMapping.getTo()))
                                .getAttributes()
                                .getFirst()
                                .getName());

        body
                .put(resourceMapping.getTo(),
                        (Serializable) List
                                .of(Map
                                        .of("uuid", authorityInstance.getUuid().toString(), "name",
                                                authorityInstance.getName())));
        requestAttributeCallback.setBody(body);
        resourceInternalService
                .loadResourceObjectContentData(attributeCallback, requestAttributeCallback, authorityMap);
        assertCorrectBodyData(requestAttributeCallback, resourceMapping, authorityInstance);
        Assertions
                .assertEquals("name",
                        ((ResourceSimpleContentData) requestAttributeCallback.getBody().get(resourceMapping.getTo()))
                                .getAttributes()
                                .getFirst()
                                .getName());

        body.put(resourceMapping.getTo(), (Serializable) Map.of("name", authorityInstance.getName()));
        requestAttributeCallback.setBody(body);
        Assertions
                .assertThrows(ValidationException.class, () -> resourceInternalService
                        .loadResourceObjectContentData(attributeCallback, requestAttributeCallback, authorityMap));

        body.put(resourceMapping.getTo(), (Serializable) List.of(Map.of("name", authorityInstance.getName())));
        requestAttributeCallback.setBody(body);
        Assertions
                .assertThrows(ValidationException.class, () -> resourceInternalService
                        .loadResourceObjectContentData(attributeCallback, requestAttributeCallback, authorityMap));

        body.put(resourceMapping.getTo(), 1);
        requestAttributeCallback.setBody(body);
        Assertions
                .assertThrows(ValidationException.class, () -> resourceInternalService
                        .loadResourceObjectContentData(attributeCallback, requestAttributeCallback, authorityMap));

        body.put(resourceMapping.getTo(), "notUuid");
        requestAttributeCallback.setBody(body);
        Assertions
                .assertThrows(ValidationException.class, () -> resourceInternalService
                        .loadResourceObjectContentData(attributeCallback, requestAttributeCallback, authorityMap));

        body.put(resourceMapping.getTo(), authorityInstance.getUuid().toString());
        requestAttributeCallback.setBody(body);
        resourceInternalService
                .loadResourceObjectContentData(attributeCallback, requestAttributeCallback, authorityMap);
        assertCorrectBodyData(requestAttributeCallback, resourceMapping, authorityInstance);

    }

    @Test
    void testGetResourceWithAuthorization() throws NotFoundException {
        forbidGetResourceWithAuthorization();
        List<Resource> allowedResources = List
                .of(Resource.ACME_PROFILE, Resource.AUTHORITY, Resource.ATTRIBUTE, Resource.COMPLIANCE_PROFILE,
                        Resource.CONNECTOR, Resource.CERTIFICATE, Resource.CREDENTIAL, Resource.ENTITY, Resource.GROUP,
                        Resource.LOCATION, Resource.SCEP_PROFILE, Resource.TOKEN_PROFILE, Resource.TOKEN,
                        Resource.CMP_PROFILE);

        List<Resource> notAllowedResources = List.of(Resource.RA_PROFILE, Resource.SECRET);

        UUID objectUuid = UUID.randomUUID();
        for (Resource resource : allowedResources) {
            Assertions
                    .assertThrows(NotFoundException.class,
                            () -> resourceInternalService.getResourceObject(resource, objectUuid));
            Assertions
                    .assertThrows(NotFoundException.class,
                            () -> resourceInternalService.getResourceObjectInternal(resource, objectUuid));
        }

        for (Resource resource : notAllowedResources) {
            Assertions
                    .assertThrows(AuthorizationDeniedException.class,
                            () -> resourceInternalService.getResourceObject(resource, objectUuid));
            Assertions
                    .assertThrows(NotFoundException.class,
                            () -> resourceInternalService.getResourceObjectInternal(resource, objectUuid));
        }
    }

    void forbidGetResourceWithAuthorization() {
        OpaResourceAccessResult resourceAccessNotAllowed = new OpaResourceAccessResult(false, List.of());

        when(opaClient
                .checkResourceAccess(any(), argThat(req -> isRequestForResourceAction(req, Resource.RA_PROFILE)), any(),
                        any()))
                .thenReturn(resourceAccessNotAllowed);

        when(opaClient
                .checkResourceAccess(any(), argThat(req -> isRequestForResourceAction(req, Resource.SECRET)), any(),
                        any()))
                .thenReturn(resourceAccessNotAllowed);

    }

    private static boolean isRequestForResourceAction(OpaRequestedResource requestedResource, Resource resource) {
        return requestedResource != null && requestedResource.getProperties() != null
                && (requestedResource.getProperties().containsKey("name")
                        && requestedResource.getProperties().get("name").equals(resource.getCode()))
                && (requestedResource.getProperties().containsKey("action")
                        && requestedResource.getProperties().get("action").equals(ResourceAction.DETAIL.getCode()));
    }

    private static void assertCorrectBodyData(RequestAttributeCallback requestAttributeCallback,
            AttributeCallbackMapping resourceMapping, AuthorityInstanceReference authorityInstance) {
        ResourceSimpleContentData data = (ResourceSimpleContentData) requestAttributeCallback
                .getBody()
                .get(resourceMapping.getTo());
        Assertions.assertEquals(authorityInstance.getUuid().toString(), data.getUuid());
        List<ResponseAttribute> attributes = data.getAttributes();
        Assertions.assertEquals(1, attributes.size());
        List<StringAttributeContentV3> attributeContent = attributes.getFirst().getContent();
        Assertions.assertEquals("data", attributeContent.getFirst().getData());
    }

    private void createAttributes(AuthorityInstanceReference authorityInstance) {
        AttributeDefinition definition = new AttributeDefinition();
        definition.setType(AttributeType.DATA);
        definition.setName("name");
        definition.setLabel("label");
        definition.setVersion(3);
        DataAttributeV3 dataAttributeV3 = new DataAttributeV3();
        dataAttributeV3.setContentType(AttributeContentType.STRING);
        definition.setDefinition(dataAttributeV3);
        definition.setAttributeUuid(UUID.randomUUID());
        definition.setContentType(AttributeContentType.STRING);
        attributeDefinitionRepository.save(definition);
        AttributeContentItem attributeContentItem = new AttributeContentItem();
        attributeContentItem.setAttributeDefinitionUuid(definition.getUuid());
        attributeContentItem.setJson(new StringAttributeContentV3("data"));
        attributeContentItemRepository.save(attributeContentItem);
        AttributeContent2Object attributeContent2Object = new AttributeContent2Object();
        attributeContent2Object.setAttributeContentItemUuid(attributeContentItem.getUuid());
        attributeContent2Object.setObjectUuid(authorityInstance.getUuid());
        attributeContent2Object.setObjectType(Resource.AUTHORITY);
        attributeContent2Object.setOrder(1);
        attributeContent2ObjectRepository.save(attributeContent2Object);
    }

    private void createHybridCertificate(String altSignatureAlgorithm) {
        CertificateContent certificateContent = new CertificateContent();
        certificateContent.setContent("hybrid");
        certificateContent = certificateContentRepository.save(certificateContent);
        X509CertificateEntity hybridCertificate = aCertificate()
                .withSerialNumber("987654321")
                .withState(CertificateState.ISSUED)
                .withCertificateContent(certificateContent)
                .withCertificateContentId(certificateContent.getId())
                .withHybridCertificate(true)
                .withAltSignatureAlgorithm(altSignatureAlgorithm)
                .build();
        certificateRepository.save(hybridCertificate);
    }
}
