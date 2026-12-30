package com.otilm.core.integration.api.web;

import com.github.tomakehurst.wiremock.WireMockServer;
import com.github.tomakehurst.wiremock.client.WireMock;
import com.jayway.jsonpath.JsonPath;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.client.attribute.RequestAttribute;
import com.otilm.api.model.client.attribute.RequestAttributeV3;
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
    @CsvSource({"string, 5", "integer, '\"five\"'"})
    void refusesVersion2CustomAttribute_whenItsContentIsNotOfTheDeclaredType(String sentType, String sentValue)
            throws Exception {
        // given
        createCustomAttribute("replicas", Resource.CONNECTOR, false, AttributeContentType.INTEGER);

        // when
        MockHttpServletResponse response = register(REGISTER_V2, version2Attribute("replicas", sentType, sentValue));

        // then
        assertRefused(response, "is not of type Integer number");
    }

    @Test
    void storesVersion2CustomAttribute_whenItsContentIsOfTheDeclaredType() throws Exception {
        // given
        createCustomAttribute("replicas", Resource.CONNECTOR, false, AttributeContentType.INTEGER);

        // when
        MockHttpServletResponse response = register(REGISTER_V2, version2Attribute("replicas", "integer", "5"));

        // then
        assertThat(response.getStatus()).as(response.getContentAsString()).isEqualTo(HttpStatus.OK.value());
        List<Object> stored = JsonPath.read(response.getContentAsString(), "$.customAttributes[0].content[*].data");
        assertThat(stored).containsExactly(5);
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
    void keepsCustomAttributesClosedToAnonymousUserOutsideRegistration() throws Exception {
        // given
        String attributeUuid = createCustomAttribute(ATTRIBUTE_NAME, Resource.CONNECTOR, false);
        register(REGISTER_V2, stringAttribute(ATTRIBUTE_NAME, "hello"));
        UUID connectorUuid = connectorRepository.findByName(CONNECTOR_NAME).orElseThrow().getUuid();
        RequestAttributeV3 change = new RequestAttributeV3();
        change.setUuid(UUID.fromString(attributeUuid));
        change.setName(ATTRIBUTE_NAME);
        change.setContentType(AttributeContentType.STRING);
        change.setContent(List.of(new StringAttributeContentV3("changed")));
        List<RequestAttribute> changes = List.of(change);

        // when
        SecurityContextHolder
                .getContext()
                .setAuthentication(AuthenticationTokenTestHelper.getAnonymousToken("anonymousUser"));

        // then
        assertThat(attributeEngine.getObjectCustomAttributesContent(Resource.CONNECTOR, connectorUuid)).isEmpty();
        assertThatThrownBy(
                () -> attributeEngine.updateObjectCustomAttributesContent(Resource.CONNECTOR, connectorUuid, changes))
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
