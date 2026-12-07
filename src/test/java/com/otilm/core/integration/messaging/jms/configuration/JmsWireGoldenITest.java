package com.otilm.core.integration.messaging.jms.configuration;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.other.ResourceEvent;
import com.otilm.api.model.core.secret.SecretState;
import com.otilm.core.messaging.model.EventMessage;
import com.otilm.core.messaging.model.SecretActionData;
import com.otilm.core.messaging.model.ValidationMessage;
import com.otilm.core.reference.ObjectRef;
import com.otilm.core.serialization.ObjectMapperFactory;
import com.otilm.core.serialization.golden.WireGolden;
import com.otilm.core.util.BaseSpringBootTest;
import jakarta.jms.JMSException;
import jakarta.jms.Session;
import jakarta.jms.TextMessage;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.converter.json.Jackson2ObjectMapperBuilder;
import org.springframework.jms.support.converter.MappingJackson2MessageConverter;
import org.springframework.jms.support.converter.MessageConverter;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class JmsWireGoldenITest extends BaseSpringBootTest {

    private static final UUID FIRST = UUID.fromString("00000000-0000-0000-0000-000000000001");
    private static final UUID SECOND = UUID.fromString("00000000-0000-0000-0000-000000000002");

    /** Audit members a Core of the 3.5 line does not write; it ignores them on read. */
    private static final List<String> AUDIT_MEMBERS = List.of("createdTimeStamp");

    @Autowired
    private Jackson2ObjectMapperBuilder objectMapperBuilder;

    @Autowired
    private MessageConverter messageConverter;

    @Test
    void jmsMapperIsConfiguredAsOnThe35Line() {
        // The converter keeps its mapper private; JmsConfig builds it with the factory fingerprinted below.
        assertInstanceOf(MappingJackson2MessageConverter.class, messageConverter);
        WireGolden
                .assertFingerprintMatches("jms-message-mapper.txt",
                        ObjectMapperFactory.jmsMessage(objectMapperBuilder));
    }

    @Test
    void validationMessageIsWrittenAsOnThe35Line() throws Exception {
        ValidationMessage message = new ValidationMessage(Resource.CERTIFICATE, List.of(FIRST), SECOND, "discovery",
                FIRST, "location");
        WireGolden.assertMatches("jms-validation-message.json", writtenWithoutAuditMembers(message));
    }

    @Test
    void eventMessageIsWrittenAsOnThe35Line() throws Exception {
        EventMessage message = new EventMessage(ResourceEvent.CERTIFICATE_STATUS_CHANGED, Resource.CERTIFICATE, FIRST,
                Map.of("at", OffsetDateTime.parse("2026-01-02T03:04:05Z")));
        WireGolden.assertMatches("jms-event-message.json", writtenWithoutAuditMembers(message));
    }

    @Test
    void carriesTheCreationTime_whenMessageIsWritten() throws Exception {
        // given
        var message = new EventMessage(ResourceEvent.CERTIFICATE_EXPIRING, Resource.CERTIFICATE, FIRST, null);

        // when
        JsonNode written = new ObjectMapper().readTree(written(message));

        // then
        OffsetDateTime writtenCreatedTimeStamp = OffsetDateTime.parse(written.path("createdTimeStamp").asText());
        assertThat(writtenCreatedTimeStamp).isAtSameInstantAs(message.getEventTimestamp());
    }

    /** An earlier Core refuses a member it does not know, so a delete without an owner must not carry one. */
    @Test
    void omitsTheOwner_whenTheSecretDeleteHasNone() throws Exception {
        // given
        var unownedDelete = SecretActionData.builder().deleteInVault(true).originalState(SecretState.ACTIVE).build();

        // when
        JsonNode data = new ObjectMapper().readTree(written(unownedDelete));

        // then
        assertThat(data.has("releasedBy")).isFalse();
    }

    @Test
    void carriesTheOwner_whenTheSecretDeleteHasOne() throws Exception {
        // given
        var owner = new ObjectRef(Resource.TSP_PROFILE_BASIC_CREDENTIAL, FIRST);
        var ownedDelete = SecretActionData.builder().releasedBy(owner).build();

        // when
        JsonNode data = new ObjectMapper().readTree(written(ownedDelete));

        // then
        assertThat(data.path("releasedBy").path("uuid").asText()).isEqualTo(owner.uuid().toString());
    }

    private String writtenWithoutAuditMembers(Object message) throws Exception {
        ObjectMapper json = new ObjectMapper();
        ObjectNode written = (ObjectNode) json.readTree(written(message));
        written.remove(AUDIT_MEMBERS);
        return json.writeValueAsString(written);
    }

    private String written(Object message) throws JMSException {
        Session session = mock(Session.class);
        TextMessage textMessage = mock(TextMessage.class);
        when(session.createTextMessage(anyString())).thenReturn(textMessage);
        messageConverter.toMessage(message, session);
        ArgumentCaptor<String> text = ArgumentCaptor.forClass(String.class);
        verify(session).createTextMessage(text.capture());
        return text.getValue();
    }
}
