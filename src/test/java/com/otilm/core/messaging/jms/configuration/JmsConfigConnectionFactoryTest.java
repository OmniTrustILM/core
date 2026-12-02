package com.otilm.core.messaging.jms.configuration;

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
        JmsConnectionFactory factory = (JmsConnectionFactory) new JmsConfig().connectionFactory(serviceBus);

        // then
        assertThat(factory.getRemoteURI())
                .isEqualTo(
                        "failover:(amqps://ns.servicebus.windows.net)?failover.maxReconnectAttempts=20&failover.startupMaxReconnectAttempts=1&failover.maxReconnectDelay=10000");
        assertThat(factory.getSendTimeout()).isEqualTo(15000);
        assertThat(factory.getRequestTimeout()).isEqualTo(15000);
    }

    @Test
    void authenticatesWithEntraIdToken_whenManagedIdentityIsSelectedWithoutSas() {
        // given
        var managedIdentity = new MessagingProperties.AadAuth(MessagingProperties.CredentialType.MANAGED_IDENTITY, null,
                null, null, 300, 30);
        var serviceBusWithoutSas = new MessagingProperties(MessagingProperties.BrokerType.SERVICEBUS,
                "amqps://ns.servicebus.windows.net", null, null, "ilm", null, null, null, null, null, managedIdentity,
                null, null, null, null, null);

        // when
        JmsConnectionFactory factory = (JmsConnectionFactory) new JmsConfig().connectionFactory(serviceBusWithoutSas);

        // then
        assertThat(factory.getUsername()).isEqualTo("$jwt");
    }

    @Test
    void connectsWithoutFailover_whenBrokerIsRabbitMq() {
        // given
        var rabbitMq = createMessagingProperties(MessagingProperties.BrokerType.RABBITMQ, "amqp://rabbitmq:5672");

        // when
        JmsConnectionFactory factory = (JmsConnectionFactory) new JmsConfig().connectionFactory(rabbitMq);

        // then
        assertThat(factory.getRemoteURI()).isEqualTo("amqp://rabbitmq:5672?amqp.idleTimeout=120000");
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static MessagingProperties createMessagingProperties(MessagingProperties.BrokerType brokerType,
            String brokerUrl) {
        return new MessagingProperties(brokerType, brokerUrl, null, null, "ilm", null, "user", "secret", null, null,
                null, null, null, null, null, null);
    }
}
