package com.otilm.core.integration.api.web;

import com.github.tomakehurst.wiremock.WireMockServer;
import com.github.tomakehurst.wiremock.client.WireMock;
import com.jayway.jsonpath.JsonPath;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.client.attribute.RequestAttribute;
import com.otilm.api.model.client.attribute.ResponseAttribute;
import com.otilm.api.model.client.attribute.custom.CustomAttributeCreateRequestDto;
import com.otilm.api.model.common.attribute.common.content.AttributeContentType;
import com.otilm.api.model.common.attribute.v3.content.StringAttributeContentV3;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.connector.ConnectorStatus;
import com.otilm.core.attribute.engine.AttributeEngine;
import com.otilm.core.dao.entity.Connector;
import com.otilm.core.dao.repository.ConnectorRepository;
import com.otilm.core.service.AttributeExternalService;
import com.otilm.core.util.AuthenticationTokenTestHelper;
import com.otilm.core.util.BaseSpringBootTest;
import com.otilm.core.util.LoopbackWireMock;
import java.util.List;
import java.util.UUID;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.test.web.servlet.MockMvc;

import static com.otilm.core.util.builders.RequestAttributeV3Builder.aCustomAttribute;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

/** The security filter chain runs here, so every registration request reaches the service as the anonymous user. */
@AutoConfigureMockMvc
class ConnectorRegistrationAttributesHttpITest extends BaseSpringBootTest {

    private static final String REGISTER_V1 = "/v1/connector/register";
    private static final String REGISTER_V2 = "/v2/connector/register";
    private static final String CONNECTOR_NAME = "registered-connector";
    private static final String ATTRIBUTE_NAME = "description";

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private AttributeExternalService attributeService;

    @Autowired
    private AttributeEngine attributeEngine;

    @Autowired
    private ConnectorRepository connectorRepository;

    private WireMockServer connectorServer;

    @BeforeEach
    void startConnector() {
        connectorServer = new WireMockServer(LoopbackWireMock.options());
        connectorServer.start();
        connectorServer.stubFor(WireMock.get("/v1").willReturn(WireMock.okJson("[]")));
    }

    @AfterEach
    void stopConnector() {
        connectorServer.stop();
    }

    @ParameterizedTest
    @ValueSource(strings = {REGISTER_V1, REGISTER_V2})
    void storesCustomAttribute_whenItIsValidForConnectors(String url) throws Exception {
        // given
        createCustomAttribute(ATTRIBUTE_NAME, Resource.CONNECTOR, false);

        // when
        MockHttpServletResponse response = register(url, stringAttribute(ATTRIBUTE_NAME, "hello"));

        // then
        assertThat(response.getStatus()).as(response.getContentAsString()).isEqualTo(HttpStatus.OK.value());
        Connector connector = connectorRepository.findByName(CONNECTOR_NAME).orElseThrow();
        assertThat(connector.getStatus()).isEqualTo(ConnectorStatus.WAITING_FOR_APPROVAL);
        List<ResponseAttribute> stored = attributeEngine
                .getObjectCustomAttributesContentForSystemContext(Resource.CONNECTOR, connector.getUuid());
        assertThat(stored).singleElement().satisfies(attribute -> {
            assertThat(attribute.getName()).isEqualTo(ATTRIBUTE_NAME);
            List<StringAttributeContentV3> content = attribute.getContent();
            assertThat(content).extracting(StringAttributeContentV3::getData).containsExactly("hello");
        });
    }

    @ParameterizedTest
    @ValueSource(strings = {REGISTER_V1, REGISTER_V2})
    void refusesCustomAttribute_whenItIsUnknown(String url) throws Exception {
        // given — no custom attribute is defined

        // when
        MockHttpServletResponse response = register(url, stringAttribute("unknown", "hello"));

        // then
        assertRefused(response, "resource Connector is not associated with it");
    }

    @ParameterizedTest
    @ValueSource(strings = {REGISTER_V1, REGISTER_V2})
    void refusesCustomAttribute_whenItIsAssignedToAnotherResource(String url) throws Exception {
        // given
        createCustomAttribute(ATTRIBUTE_NAME, Resource.CERTIFICATE, false);

        // when
        MockHttpServletResponse response = register(url, stringAttribute(ATTRIBUTE_NAME, "hello"));

        // then
        assertRefused(response, "resource Connector is not associated with it");
    }

    @ParameterizedTest
    @ValueSource(strings = {REGISTER_V1, REGISTER_V2})
    void refusesCustomAttribute_whenItIsDisabled(String url) throws Exception {
        // given
        String uuid = createCustomAttribute(ATTRIBUTE_NAME, Resource.CONNECTOR, false);
        attributeService.enableCustomAttribute(UUID.fromString(uuid), false);

        // when
        MockHttpServletResponse response = register(url, stringAttribute(ATTRIBUTE_NAME, "hello"));

        // then
        assertRefused(response, "attribute is disabled");
    }

    @ParameterizedTest
    @ValueSource(strings = {REGISTER_V1, REGISTER_V2})
    void refusesCustomAttribute_whenItsContentHasAnotherType(String url) throws Exception {
        // given
        createCustomAttribute(ATTRIBUTE_NAME, Resource.CONNECTOR, false);

        // when
        MockHttpServletResponse response = register(url, attribute(ATTRIBUTE_NAME, "integer", "5"));

        // then
        assertRefused(response, "is not of type String");
    }

    @ParameterizedTest
    @CsvSource({
            "INTEGER, '\"5\"'",
            "INTEGER, 1.5",
            "INTEGER, 3000000000",
            "STRING, 5",
            "BOOLEAN, '\"true\"'",
            "FLOAT, '\"1.5\"'",
            "DATE, 5",
            "DATE, '\"tomorrow\"'"})
    void refusesVersion2CustomAttribute_whenItsDataIsNotOfTheDeclaredType(AttributeContentType declaredType,
            String mismatchedData) throws Exception {
        // given
        createCustomAttribute(ATTRIBUTE_NAME, Resource.CONNECTOR, false, declaredType);

        // when
        MockHttpServletResponse response = register(REGISTER_V2,
                version2Attribute(ATTRIBUTE_NAME, declaredType.getCode(), mismatchedData));

        // then
        assertRefused(response, "is not of type " + declaredType.getLabel());
    }

    @Test
    void refusesVersion2CustomAttribute_whenItNamesAnotherType() throws Exception {
        // given
        createCustomAttribute(ATTRIBUTE_NAME, Resource.CONNECTOR, false, AttributeContentType.INTEGER);

        // when
        MockHttpServletResponse response = register(REGISTER_V2, version2Attribute(ATTRIBUTE_NAME, "string", "5"));

        // then
        assertRefused(response, "is not of type Integer number");
    }

    @ParameterizedTest
    @CsvSource({
            "INTEGER, 5",
            "STRING, '\"hello\"'",
            "BOOLEAN, true",
            "FLOAT, 1.5",
            "FLOAT, 5",
            "DATE, '\"2026-12-30\"'"})
    void storesVersion2CustomAttribute_whenItsDataIsOfTheDeclaredType(AttributeContentType declaredType,
            String matchingData) throws Exception {
        // given
        createCustomAttribute(ATTRIBUTE_NAME, Resource.CONNECTOR, false, declaredType);

        // when
        MockHttpServletResponse response = register(REGISTER_V2,
                version2Attribute(ATTRIBUTE_NAME, declaredType.getCode(), matchingData));

        // then
        assertThat(response.getStatus()).as(response.getContentAsString()).isEqualTo(HttpStatus.OK.value());
        List<Object> stored = JsonPath.read(response.getContentAsString(), "$.customAttributes[0].content[*].data");
        assertThat(stored).singleElement().asString().startsWith(matchingData.replace("\"", ""));
    }

    @ParameterizedTest
    @ValueSource(strings = {REGISTER_V1, REGISTER_V2})
    void refusesRegistration_whenACustomAttributeIsNull(String url) throws Exception {
        // given — no custom attribute is defined

        // when
        MockHttpServletResponse response = register(url, "null");

        // then
        assertRefused(response, "Custom attribute must not be null");
    }

    @ParameterizedTest
    @ValueSource(strings = {REGISTER_V1, REGISTER_V2})
    void storesSentAttribute_whenARequiredOneIsMissing(String url) throws Exception {
        // given
        createCustomAttribute(ATTRIBUTE_NAME, Resource.CONNECTOR, false);
        createCustomAttribute("owner", Resource.CONNECTOR, true);

        // when
        MockHttpServletResponse response = register(url, stringAttribute(ATTRIBUTE_NAME, "hello"));

        // then
        assertThat(response.getStatus()).as(response.getContentAsString()).isEqualTo(HttpStatus.OK.value());
        UUID connectorUuid = connectorRepository.findByName(CONNECTOR_NAME).orElseThrow().getUuid();
        assertThat(attributeEngine.getObjectCustomAttributesContentForSystemContext(Resource.CONNECTOR, connectorUuid))
                .extracting(ResponseAttribute::getName)
                .containsExactly(ATTRIBUTE_NAME);
    }

    @ParameterizedTest
    @ValueSource(strings = {"""
            {"name": "description", "version": "v3", "contentType": "integer",
             "content": [{"contentType": "string", "data": "hello"}]}""", """
            {"name": "description", "version": "v3", "contentType": "string",
             "content": [{"contentType": "integer", "data": 5}]}""", """
            {"name": "description", "version": "v3", "content": [null]}"""})
    void refusesCustomAttribute_whenItsTypeIsContradictoryOrMissing(String customAttribute) throws Exception {
        // given
        createCustomAttribute(ATTRIBUTE_NAME, Resource.CONNECTOR, false);

        // when
        MockHttpServletResponse response = register(REGISTER_V2, customAttribute);

        // then
        assertRefused(response, "is not of type String");
    }

    @ParameterizedTest
    @ValueSource(strings = {REGISTER_V1, REGISTER_V2})
    void registersConnector_whenARequiredAttributeExistsAndNoneIsSent(String url) throws Exception {
        // given
        createCustomAttribute("owner", Resource.CONNECTOR, true);

        // when
        MockHttpServletResponse response = register(url, "");

        // then
        assertThat(response.getStatus()).as(response.getContentAsString()).isEqualTo(HttpStatus.OK.value());
        assertThat(connectorRepository.findByName(CONNECTOR_NAME))
                .get()
                .extracting(Connector::getStatus)
                .isEqualTo(ConnectorStatus.WAITING_FOR_APPROVAL);
    }

    @Test
    void hidesRegisteredCustomAttributes_whenAnonymousUserReadsThem() throws Exception {
        // given
        createCustomAttribute(ATTRIBUTE_NAME, Resource.CONNECTOR, false);
        UUID connectorUuid = registerConnectorWithAttribute("hello");
        authenticateAsAnonymousUser();

        // when
        List<ResponseAttribute> visible = attributeEngine
                .getObjectCustomAttributesContent(Resource.CONNECTOR, connectorUuid);

        // then
        assertThat(visible).isEmpty();
    }

    @Test
    void refusesCustomAttributeUpdate_whenAnonymousUserSendsIt() throws Exception {
        // given
        String attributeUuid = createCustomAttribute(ATTRIBUTE_NAME, Resource.CONNECTOR, false);
        UUID connectorUuid = registerConnectorWithAttribute("hello");
        List<RequestAttribute> changes = List
                .of(aCustomAttribute()
                        .withUuid(attributeUuid)
                        .withName(ATTRIBUTE_NAME)
                        .withStringContent("changed")
                        .build());
        authenticateAsAnonymousUser();

        // when
        ThrowingCallable updateAttributes = () -> attributeEngine
                .updateObjectCustomAttributesContent(Resource.CONNECTOR, connectorUuid, changes);

        // then
        assertThatThrownBy(updateAttributes)
                .isInstanceOf(ValidationException.class)
                .hasMessageContaining("Not allowed to set custom attributes: " + ATTRIBUTE_NAME);
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private String createCustomAttribute(String name, Resource resource, boolean required) throws Exception {
        return createCustomAttribute(name, resource, required, AttributeContentType.STRING);
    }

    private String createCustomAttribute(String name, Resource resource, boolean required,
            AttributeContentType contentType) throws Exception {
        CustomAttributeCreateRequestDto request = new CustomAttributeCreateRequestDto();
        request.setName(name);
        request.setLabel(name);
        request.setResources(List.of(resource));
        request.setContentType(contentType);
        request.setRequired(required);
        return attributeService.createCustomAttribute(request).getUuid();
    }

    private UUID registerConnectorWithAttribute(String value) throws Exception {
        register(REGISTER_V2, stringAttribute(ATTRIBUTE_NAME, value));
        return connectorRepository.findByName(CONNECTOR_NAME).orElseThrow().getUuid();
    }

    private static void authenticateAsAnonymousUser() {
        SecurityContextHolder
                .getContext()
                .setAuthentication(AuthenticationTokenTestHelper.getAnonymousToken("anonymousUser"));
    }

    private MockHttpServletResponse register(String url, String customAttributes) throws Exception {
        return mockMvc
                .perform(post(url).contentType(MediaType.APPLICATION_JSON).content("""
                        {
                            "name": "%s",
                            "version": "v1",
                            "url": "%s",
                            "authType": "none",
                            "customAttributes": [%s]
                        }""".formatted(CONNECTOR_NAME, LoopbackWireMock.url(connectorServer), customAttributes)))
                .andReturn()
                .getResponse();
    }

    private static String stringAttribute(String name, String value) {
        return attribute(name, "string", "\"" + value + "\"");
    }

    private static String attribute(String name, String contentType, String jsonValue) {
        return """
                {
                    "name": "%s",
                    "version": "v3",
                    "contentType": "%s",
                    "content": [{"contentType": "%s", "data": %s}]
                }""".formatted(name, contentType, contentType, jsonValue);
    }

    private static String version2Attribute(String name, String contentType, String jsonValue) {
        return """
                {"name": "%s", "contentType": "%s", "content": [{"data": %s}]}"""
                .formatted(name, contentType, jsonValue);
    }

    private void assertRefused(MockHttpServletResponse response, String expectedReason) throws Exception {
        assertThat(response.getStatus()).isEqualTo(HttpStatus.UNPROCESSABLE_CONTENT.value());
        assertThat(response.getContentAsString()).contains(expectedReason);
        assertThat(connectorRepository.findByName(CONNECTOR_NAME)).isEmpty();
    }
}
