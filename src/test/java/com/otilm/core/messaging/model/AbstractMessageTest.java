package com.otilm.core.messaging.model;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.otilm.api.model.core.auth.Resource;
import com.otilm.api.model.core.other.ResourceEvent;
import com.otilm.core.serialization.ObjectMapperFactory;
import java.time.OffsetDateTime;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.http.converter.json.Jackson2ObjectMapperBuilder;

import static org.assertj.core.api.Assertions.assertThat;

class AbstractMessageTest {

    private static final ObjectMapper JMS_MAPPER = ObjectMapperFactory.jmsMessage(new Jackson2ObjectMapperBuilder());

    @Test
    void setsCreationTime_whenMessageIsCreated() {
        // given
        var before = OffsetDateTime.now();

        // when
        EventMessage message = anEventMessage();

        // then
        assertThat(message.getEventTimestamp()).isBetween(before, OffsetDateTime.now());
        assertThat(message.getReadTimestamp()).isNull();
    }

    @Test
    void keepsTheProducersCreationTime_whenMessageIsRead() throws Exception {
        // given
        var producerCreatedTimeStamp = OffsetDateTime.parse("2026-01-02T03:04:05Z");
        ObjectNode written = JMS_MAPPER.valueToTree(anEventMessage());
        written.put("createdTimeStamp", producerCreatedTimeStamp.toString());

        // when
        EventMessage read = JMS_MAPPER.treeToValue(written, EventMessage.class);

        // then
        assertThat(read.getEventTimestamp()).isAtSameInstantAs(producerCreatedTimeStamp);
    }

    @Test
    void omitsReadTime_whenMessageIsWritten() {
        // given
        var readMessage = anEventMessage();
        readMessage.setReadTimestamp(OffsetDateTime.now());

        // when
        ObjectNode written = JMS_MAPPER.valueToTree(readMessage);

        // then
        assertThat(written.has("readTimeStamp")).isFalse();
    }

    @Test
    void ignoresReadTime_whenMessageCarriesOne() throws Exception {
        // given
        ObjectNode written = JMS_MAPPER.valueToTree(anEventMessage());
        written.put("readTimeStamp", "2026-01-02T03:04:05Z");

        // when
        EventMessage read = JMS_MAPPER.treeToValue(written, EventMessage.class);

        // then
        assertThat(read.getReadTimestamp()).isNull();
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static EventMessage anEventMessage() {
        return new EventMessage(ResourceEvent.CERTIFICATE_EXPIRING, Resource.CERTIFICATE, UUID.randomUUID(), null);
    }
}
