package com.otilm.core.messaging.jms.configuration;

import jakarta.jms.ConnectionFactory;
import org.apache.qpid.jms.JmsConnectionFactory;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class JmsConfigConnectionFactoryTest {

    @Test
    void connectsThroughBoundedFailover_whenBrokerIsServiceBus() {
        // given
        var serviceBus = createMessagingProperties(MessagingProperties.BrokerType.SERVICEBUS,
                "amqps://ns.servicebus.windows.net");

        // when
        ConnectionFactory factory = new JmsConfig().connectionFactory(serviceBus);

        // then
        var qpidFactory = (JmsConnectionFactory) factory;
        assertThat(qpidFactory.getRemoteURI())
                .isEqualTo(
                        "failover:(amqps://ns.servicebus.windows.net)?failover.maxReconnectAttempts=20&failover.startupMaxReconnectAttempts=1&failover.maxReconnectDelay=10000");
        assertThat(qpidFactory.getSendTimeout()).isEqualTo(15000);
        assertThat(qpidFactory.getRequestTimeout()).isEqualTo(15000);
    }

    @Test
    void connectsWithoutFailover_whenBrokerIsRabbitMq() {
        // given
        var rabbitMq = createMessagingProperties(MessagingProperties.BrokerType.RABBITMQ, "amqp://rabbitmq:5672");

        // when
        ConnectionFactory factory = new JmsConfig().connectionFactory(rabbitMq);

        // then
        assertThat(((JmsConnectionFactory) factory).getRemoteURI())
                .isEqualTo("amqp://rabbitmq:5672?amqp.idleTimeout=120000");
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static MessagingProperties createMessagingProperties(MessagingProperties.BrokerType brokerType,
            String brokerUrl) {
        return new MessagingProperties(brokerType, brokerUrl, null, null, "ilm", null, "user", "secret", null, null,
                null, null, null, null, null, null);
    }
}
