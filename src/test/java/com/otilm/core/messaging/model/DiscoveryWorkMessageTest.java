package com.otilm.core.messaging.model;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.otilm.core.model.discovery.DiscoveryWorkType;
import com.otilm.core.serialization.ObjectMapperFactory;
import java.time.OffsetDateTime;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.http.converter.json.Jackson2ObjectMapperBuilder;

import static org.assertj.core.api.Assertions.assertThat;

class DiscoveryWorkMessageTest {

    private static final ObjectMapper JMS_MAPPER = ObjectMapperFactory.jmsMessage(new Jackson2ObjectMapperBuilder());

    @Test
    void writesTheTickMembersOfTheRecord_whenWritten() {
        // given
        var message = new DiscoveryWorkMessage(UUID.randomUUID(), DiscoveryWorkType.DRAIN, 3, UUID.randomUUID());

        // when
        JsonNode written = JMS_MAPPER.valueToTree(message);

        // then
        assertThat(written.path("discoveryUuid").asText()).isEqualTo(message.discoveryUuid().toString());
        assertThat(written.path("workType").asText())
                .isEqualTo(JMS_MAPPER.valueToTree(DiscoveryWorkType.DRAIN).asText());
        assertThat(written.path("attempt").asInt()).isEqualTo(message.attempt());
        assertThat(written.path("leaseToken").asText()).isEqualTo(message.leaseToken().toString());
        assertThat(written.has("createdTimeStamp")).isTrue();
    }

    @Test
    void readsTheSameTickWithTheProducersCreationTime_whenRead() throws Exception {
        // given
        var sent = new DiscoveryWorkMessage(UUID.randomUUID(), DiscoveryWorkType.PROCESS, 1, UUID.randomUUID());
        var producerCreatedTimeStamp = OffsetDateTime.parse("2026-01-02T03:04:05Z");
        ObjectNode written = JMS_MAPPER.valueToTree(sent);
        written.put("createdTimeStamp", producerCreatedTimeStamp.toString());

        // when
        DiscoveryWorkMessage read = JMS_MAPPER.treeToValue(written, DiscoveryWorkMessage.class);

        // then
        assertThat(read).isEqualTo(sent);
        assertThat(read.getCreatedTimeStamp()).isAtSameInstantAs(producerCreatedTimeStamp);
    }

    @Test
    void readsATickWrittenByAnOlderCore_whenAuditMembersAreAbsent() throws Exception {
        // given
        var discoveryUuid = UUID.randomUUID();
        var fromAnOlderCore = "{\"discoveryUuid\":\"" + discoveryUuid + "\",\"workType\":"
                + JMS_MAPPER.writeValueAsString(DiscoveryWorkType.STATUS) + ",\"attempt\":2,\"leaseToken\":null}";

        // when
        DiscoveryWorkMessage read = JMS_MAPPER.readValue(fromAnOlderCore, DiscoveryWorkMessage.class);

        // then
        assertThat(read).isEqualTo(new DiscoveryWorkMessage(discoveryUuid, DiscoveryWorkType.STATUS, 2, null));
    }
}
