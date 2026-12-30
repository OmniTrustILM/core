package com.otilm.core.integration.messaging.proxy;

import com.github.tomakehurst.wiremock.WireMockServer;
import com.github.tomakehurst.wiremock.client.BasicCredentials;
import com.github.tomakehurst.wiremock.client.WireMock;
import com.otilm.api.clients.mq.model.ConnectorRegistrationRequest;
import com.otilm.api.clients.mq.model.ProxyMessage;
import com.otilm.api.model.client.attribute.ResponseAttribute;
import com.otilm.api.model.client.attribute.custom.CustomAttributeCreateRequestDto;
import com.otilm.api.model.common.attribute.common.content.AttributeContentType;
import com.otilm.api.model.common.attribute.v3.content.StringAttributeContentV3;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.core.attribute.engine.AttributeEngine;
import com.otilm.core.dao.entity.Connector;
import com.otilm.core.dao.repository.ConnectorRepository;
import com.otilm.core.messaging.proxy.handler.ConnectorRegistrationHandler;
import com.otilm.core.service.AttributeExternalService;
import com.otilm.core.util.BaseSpringBootTest;
import com.otilm.core.util.LoopbackWireMock;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.core.context.SecurityContextHolder;

import static org.assertj.core.api.Assertions.assertThat;

/** The broker listener authenticates nobody, so the handler runs here without a security context. */
class ConnectorRegistrationHandlerITest extends BaseSpringBootTest {

    private static final String CONNECTOR_NAME = "registered-connector";
    private static final String ATTRIBUTE_NAME = "description";

    @Autowired
    private ConnectorRegistrationHandler handler;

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

    @Test
    void storesCustomAttribute_whenProxyForwardsIt() throws Exception {
        // given
        createCustomAttribute();
        var description = "hello";
        ProxyMessage message = createMessageWithCustomAttribute(description);
        SecurityContextHolder.clearContext();

        // when
        handler.handleResponse(message);

        // then
        Connector connector = connectorRepository.findByName(CONNECTOR_NAME).orElseThrow();
        List<ResponseAttribute> stored = attributeEngine
                .getObjectCustomAttributesContentForSystemContext(Resource.CONNECTOR, connector.getUuid());
        assertThat(stored).singleElement().satisfies(attribute -> {
            assertThat(attribute.getName()).isEqualTo(ATTRIBUTE_NAME);
            List<StringAttributeContentV3> content = attribute.getContent();
            assertThat(content).extracting(StringAttributeContentV3::getData).containsExactly(description);
        });
    }

    @Test
    void sendsForwardedCredentials_whenCallingTheConnector() {
        // given
        var forwardedUsername = "admin";
        var forwardedPassword = "secret";
        connectorServer.resetAll();
        connectorServer
                .stubFor(WireMock
                        .get("/v1")
                        .withBasicAuth(forwardedUsername, forwardedPassword)
                        .willReturn(WireMock.okJson("[]")));
        ProxyMessage message = createMessage(aRegistration()
                .authType("basic")
                .authAttributes(List
                        .of(createVersion2Attribute("username", forwardedUsername),
                                createVersion2Attribute("password", Map.of("secret", forwardedPassword)))));
        SecurityContextHolder.clearContext();

        // when
        handler.handleResponse(message);

        // then — the generated test schema is too narrow to store the credentials, so the request is what shows them
        connectorServer
                .verify(WireMock
                        .getRequestedFor(WireMock.urlEqualTo("/v1"))
                        .withBasicAuth(new BasicCredentials(forwardedUsername, forwardedPassword)));
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private void createCustomAttribute() throws Exception {
        CustomAttributeCreateRequestDto request = new CustomAttributeCreateRequestDto();
        request.setName(ATTRIBUTE_NAME);
        request.setLabel(ATTRIBUTE_NAME);
        request.setResources(List.of(Resource.CONNECTOR));
        request.setContentType(AttributeContentType.STRING);
        attributeService.createCustomAttribute(request);
    }

    private static Map<String, Object> createVersion2Attribute(String name, Object data) {
        return Map.of("name", name, "version", "v2", "content", List.of(Map.of("data", data)));
    }

    private ProxyMessage createMessageWithCustomAttribute(String value) {
        Map<String, Object> attribute = Map
                .of("name", ATTRIBUTE_NAME, "version", "v3", "contentType", "string", "content",
                        List.of(Map.of("contentType", "string", "data", value)));
        return createMessage(aRegistration().authType("none").customAttributes(List.of(attribute)));
    }

    private ConnectorRegistrationRequest.ConnectorRegistrationRequestBuilder aRegistration() {
        return ConnectorRegistrationRequest.builder().name(CONNECTOR_NAME).url(LoopbackWireMock.url(connectorServer));
    }

    private static ProxyMessage createMessage(
            ConnectorRegistrationRequest.ConnectorRegistrationRequestBuilder registration) {
        return ProxyMessage
                .builder()
                .proxyId("proxy-001")
                .messageType("connector.register")
                .connectorRegistrationRequest(registration.build())
                .build();
    }
}
