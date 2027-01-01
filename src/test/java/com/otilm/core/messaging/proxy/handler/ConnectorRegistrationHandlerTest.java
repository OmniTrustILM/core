package com.otilm.core.messaging.proxy.handler;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.otilm.api.clients.mq.model.ConnectorRegistrationRequest;
import com.otilm.api.clients.mq.model.ProxyMessage;
import com.otilm.api.exception.AlreadyExistException;
import com.otilm.api.exception.ConnectorException;
import com.otilm.api.exception.ValidationError;
import com.otilm.api.exception.ValidationException;
import com.otilm.api.model.client.attribute.RequestAttribute;
import com.otilm.api.model.client.connector.ConnectorRequestDto;
import com.otilm.api.model.common.UuidDto;
import com.otilm.api.model.common.attribute.common.AttributeContent;
import com.otilm.api.model.common.attribute.common.content.AttributeContentType;
import com.otilm.api.model.common.attribute.common.content.data.FileAttributeContentData;
import com.otilm.api.model.common.error.ProblemCauseDto;
import com.otilm.core.exception.ValidationErrorWithProblemCause;
import com.otilm.core.serialization.ObjectMapperFactory;
import com.otilm.core.service.ConnectorRegistrationExternalService;
import com.otilm.core.util.SecretLeakProbe;
import java.time.Instant;
import java.util.List;
import java.util.stream.Stream;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.converter.json.Jackson2ObjectMapperBuilder;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.catchThrowableOfType;
import static org.junit.jupiter.api.Named.named;
import static org.junit.jupiter.params.provider.Arguments.arguments;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class ConnectorRegistrationHandlerTest {

    private static final String SENT_VALUE = "value-the-log-must-not-show";
    private static final String MESSAGE_WITHOUT_ATTRIBUTES = """
            {"proxyId": "proxy-001", "messageType": "connector.register", "connectorRegistrationRequest":
                {"name": "my-connector", "url": "http://my-connector:8080", "authType": "none"}}""";

    @Mock
    private ConnectorRegistrationExternalService connectorRegistrationService;

    private ConnectorRegistrationHandler handler;

    @BeforeEach
    void wireHandler() {
        handler = new ConnectorRegistrationHandler(connectorRegistrationService, ObjectMapperFactory.wire());
    }

    @Test
    void getMessageType_returnsConnectorRegister() {
        assertThat(handler.getMessageType()).isEqualTo("connector.register");
    }

    @Test
    void handleResponse_withValidRequest_callsRegisterConnector() throws Exception {
        UuidDto result = new UuidDto();
        result.setUuid("test-uuid-123");
        when(connectorRegistrationService.registerConnector(any())).thenReturn(result);

        ConnectorRegistrationRequest regReq = ConnectorRegistrationRequest
                .builder()
                .name("test-connector")
                .url("https://connector.example.com")
                .authType("none")
                .proxyCode("proxy-001")
                .build();

        ProxyMessage message = ProxyMessage
                .builder()
                .proxyId("proxy-001")
                .messageType("connector.register")
                .timestamp(Instant.now())
                .connectorRegistrationRequest(regReq)
                .build();

        assertThatCode(() -> handler.handleResponse(message)).doesNotThrowAnyException();

        ArgumentCaptor<ConnectorRequestDto> captor = ArgumentCaptor.forClass(ConnectorRequestDto.class);
        verify(connectorRegistrationService).registerConnector(captor.capture());

        ConnectorRequestDto captured = captor.getValue();
        assertThat(captured.getName()).isEqualTo("test-connector");
        assertThat(captured.getUrl()).isEqualTo("https://connector.example.com");
        assertThat(captured.getProxyCode()).isEqualTo("proxy-001");
    }

    @Test
    void handleResponse_withNullRegistrationRequest_handlesGracefully() throws Exception {
        ProxyMessage message = ProxyMessage
                .builder()
                .proxyId("proxy-001")
                .messageType("connector.register")
                .timestamp(Instant.now())
                .connectorRegistrationRequest(null)
                .build();

        assertThatCode(() -> handler.handleResponse(message)).doesNotThrowAnyException();
        verify(connectorRegistrationService, never()).registerConnector(any());
    }

    @Test
    void handleResponse_serviceThrowsException_doesNotPropagate() throws Exception {
        when(connectorRegistrationService.registerConnector(any())).thenAnswer(invocation -> {
            throw new AlreadyExistException("Connector already exists");
        });

        ConnectorRegistrationRequest regReq = ConnectorRegistrationRequest
                .builder()
                .name("duplicate-connector")
                .url("https://connector.example.com")
                .authType("none")
                .build();

        ProxyMessage message = ProxyMessage
                .builder()
                .proxyId("proxy-001")
                .messageType("connector.register")
                .timestamp(Instant.now())
                .connectorRegistrationRequest(regReq)
                .build();

        assertThatCode(() -> handler.handleResponse(message)).doesNotThrowAnyException();
    }

    @ParameterizedTest
    @ValueSource(strings = {"v2", "v3"})
    void passesOnAuthAttributes_whenMessageCarriesThem(String version) throws Exception {
        // given
        acceptRegistrations();
        var username = "admin";
        ProxyMessage message = parseMessageWith("authAttributes", createStringAttribute("username", version, username));

        // when
        handler.handleResponse(message);

        // then
        assertSingleStringAttribute(captureRegisteredConnector().getAuthAttributes(), "username", version, username);
    }

    @ParameterizedTest
    @ValueSource(strings = {"v2", "v3"})
    void passesOnCustomAttributes_whenMessageCarriesThem(String version) throws Exception {
        // given
        acceptRegistrations();
        var environment = "production";
        ProxyMessage message = parseMessageWith("customAttributes",
                createStringAttribute("environment", version, environment));

        // when
        handler.handleResponse(message);

        // then
        assertSingleStringAttribute(captureRegisteredConnector().getCustomAttributes(), "environment", version,
                environment);
    }

    @Test
    void registersConnectorWithoutAttributes_whenMessageCarriesNone() throws Exception {
        // given — the proxy leaves out empty attribute lists
        acceptRegistrations();
        ProxyMessage message = parse(MESSAGE_WITHOUT_ATTRIBUTES);

        // when
        handler.handleResponse(message);

        // then
        ConnectorRequestDto registered = captureRegisteredConnector();
        assertThat(registered.getAuthAttributes()).isEmpty();
        assertThat(registered.getCustomAttributes()).isEmpty();
    }

    @ParameterizedTest
    @MethodSource("malformedAttributes")
    void refusesRegistration_whenAttributesAreMalformed(String listName, String malformedAttribute) throws Exception {
        // given
        ProxyMessage message = parseMessageWith(listName, malformedAttribute);

        try (SecretLeakProbe probe = SecretLeakProbe.capture()) {
            // when
            handler.handleResponse(message);

            // then
            verify(connectorRegistrationService, never()).registerConnector(any());
            assertThat(probe.logged())
                    .anySatisfy(line -> assertThat(line)
                            .contains("Failed to register connector", "my-connector", "malformed " + listName));
            SecretLeakProbe.assertNoneReveals(probe.logged(), SENT_VALUE);
        }
    }

    @Test
    void logsErrorMessage_whenMessageCarriesNoAttributes() throws Exception {
        // given
        ProxyMessage message = parse(MESSAGE_WITHOUT_ATTRIBUTES);
        var reason = "Connection refused";
        when(connectorRegistrationService.registerConnector(any())).thenThrow(new ConnectorException(reason));

        try (SecretLeakProbe probe = SecretLeakProbe.capture()) {
            // when
            handler.handleResponse(message);

            // then
            assertThat(probe.logged()).anySatisfy(line -> assertThat(line).contains("my-connector", reason));
        }
    }

    @ParameterizedTest
    @MethodSource("failuresQuotingTheValue")
    void hidesAttributeValue_whenRegistrationFailsWithIt(String listName, Exception failure) throws Exception {
        // given
        ProxyMessage message = parseMessageWith(listName, createStringAttribute("description", "v3", SENT_VALUE));
        when(connectorRegistrationService.registerConnector(any())).thenAnswer(invocation -> {
            throw failure;
        });

        try (SecretLeakProbe probe = SecretLeakProbe.capture()) {
            // when
            handler.handleResponse(message);

            // then
            assertThat(probe.logged())
                    .anySatisfy(line -> assertThat(line)
                            .contains("Failed to register connector", "my-connector",
                                    failure.getClass().getSimpleName()));
            SecretLeakProbe.assertNoneReveals(probe.logged(), SENT_VALUE);
        }
    }

    @Test
    void logsRefusedAttributeName_whenValidationRefusesIt() throws Exception {
        // given
        var refusedAttribute = "description";
        ProxyMessage message = parseMessageWith("customAttributes",
                createStringAttribute(refusedAttribute, "v3", SENT_VALUE));
        when(connectorRegistrationService.registerConnector(any()))
                .thenThrow(new ValidationException(ValidationErrorWithProblemCause
                        .naming(refusedAttribute, "Content for custom attribute {} is refused", refusedAttribute)));

        try (SecretLeakProbe probe = SecretLeakProbe.capture()) {
            // when
            handler.handleResponse(message);

            // then
            assertThat(probe.logged())
                    .anySatisfy(line -> assertThat(line).contains("refusedAttributes=[" + refusedAttribute + "]"));
        }
    }

    @Test
    void leavesOutRefusedAttribute_whenItsNameIsNotKnown() throws Exception {
        // given
        var unnamedProblem = new ProblemCauseDto(null, "The attribute is refused");
        ProxyMessage message = parseMessageWith("customAttributes",
                createStringAttribute("description", "v3", SENT_VALUE));
        when(connectorRegistrationService.registerConnector(any()))
                .thenThrow(new ValidationException(new ValidationErrorWithProblemCause(unnamedProblem)));

        try (SecretLeakProbe probe = SecretLeakProbe.capture()) {
            // when
            handler.handleResponse(message);

            // then
            assertThat(probe.logged()).anySatisfy(line -> assertThat(line).contains("refusedAttributes=[]"));
        }
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static Stream<Arguments> failuresQuotingTheValue() {
        var unreadable = catchThrowableOfType(IllegalArgumentException.class,
                () -> ObjectMapperFactory.wire().convertValue(SENT_VALUE, FileAttributeContentData.class));
        var unreadableContent = new ConnectorException(unreadable.getMessage(), unreadable);
        var refusedValue = new ValidationException(ValidationError
                .create("Value {} of attribute {} doesn't match regex {}", SENT_VALUE, "description", "[a-z]+"));
        return Stream
                .of("authAttributes", "customAttributes")
                .flatMap(listName -> Stream
                        .of(arguments(listName, unreadableContent), arguments(listName, refusedValue)));
    }

    private static Stream<Arguments> malformedAttributes() {
        return Stream
                .of("authAttributes", "customAttributes")
                .flatMap(listName -> Stream
                        .of(named("content is not a list", """
                                {"name": "password", "content": "%s"}""".formatted(SENT_VALUE)),
                                named("content has an unknown type", """
                                        {"name": "password", "version": "v3",
                                         "content": [{"contentType": "%s", "data": "x"}]}""".formatted(SENT_VALUE)),
                                named("data does not match its type",
                                        """
                                                {"name": "password", "version": "v3",
                                                 "content": [{"contentType": "integer", "data": "%s"}]}"""
                                                .formatted(SENT_VALUE)),
                                named("attribute is not an object", "\"" + SENT_VALUE + "\""),
                                named("attribute is null",
                                        createStringAttribute("password", "v3", SENT_VALUE) + ", null"))
                        .map(attribute -> arguments(listName, attribute)));
    }

    private void acceptRegistrations() throws Exception {
        when(connectorRegistrationService.registerConnector(any())).thenReturn(new UuidDto());
    }

    private static ProxyMessage parseMessageWith(String listName, String attribute) throws JsonProcessingException {
        return parse("""
                {"proxyId": "proxy-001", "messageType": "connector.register", "connectorRegistrationRequest":
                    {"name": "my-connector", "url": "http://my-connector:8080", "authType": "none",
                     "proxyCode": "proxy-001", "%s": [%s]}}""".formatted(listName, attribute));
    }

    @SuppressWarnings("removal")
    private static ProxyMessage parse(String json) throws JsonProcessingException {
        return ObjectMapperFactory.jmsMessage(new Jackson2ObjectMapperBuilder()).readValue(json, ProxyMessage.class);
    }

    private static String createStringAttribute(String name, String version, String value) {
        return """
                {"name": "%s", "version": "%s", "contentType": "string",
                 "content": [{"contentType": "string", "data": "%s"}]}""".formatted(name, version, value);
    }

    private ConnectorRequestDto captureRegisteredConnector() throws Exception {
        ArgumentCaptor<ConnectorRequestDto> captor = ArgumentCaptor.forClass(ConnectorRequestDto.class);
        verify(connectorRegistrationService).registerConnector(captor.capture());
        return captor.getValue();
    }

    private static void assertSingleStringAttribute(List<RequestAttribute> attributes, String name, String version,
            String value) {
        assertThat(attributes).singleElement().satisfies(attribute -> {
            assertThat(attribute.getName()).isEqualTo(name);
            assertThat(attribute.getVersion().getCode()).isEqualTo(version);
            assertThat(attribute.getContentType()).isEqualTo(AttributeContentType.STRING);
            List<? extends AttributeContent> content = attribute.getContent();
            assertThat(content).singleElement().satisfies(item -> assertThat((Object) item.getData()).isEqualTo(value));
        });
    }
}
