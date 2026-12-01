package com.otilm.core.messaging.jms.configuration;

import com.otilm.core.util.RabbitMQContainerFactory;
import jakarta.jms.ConnectionFactory;
import jakarta.jms.TextMessage;
import java.util.List;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.messaginghub.pooled.jms.JmsPoolConnectionFactory;
import org.springframework.jms.core.JmsTemplate;
import org.springframework.jms.listener.DefaultMessageListenerContainer;
import org.springframework.jms.listener.SessionAwareMessageListener;
import org.testcontainers.containers.Container.ExecResult;
import org.testcontainers.containers.RabbitMQContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Checks that the Service Bus connection factory hides a connection the broker closes from listeners and producers.
 * <p>
 * RabbitMQ stands in for Service Bus: it closes client connections on request, as Service Bus does when a token
 * expires, and the factory's SAS credentials are a username and password that RabbitMQ accepts.
 */
@Testcontainers
class ServiceBusFailoverTest {

    private static final String QUEUE = "/queues/core.events";
    private static final int DELIVERY_TIMEOUT_SECONDS = 30;

    @Container
    private static final RabbitMQContainer RABBITMQ = RabbitMQContainerFactory.create();

    private RecoveryCountingListenerContainer listenerContainer;
    private JmsPoolConnectionFactory producerPool;
    private JmsTemplate jmsTemplate;
    private final BlockingQueue<String> received = new LinkedBlockingQueue<>();

    @BeforeAll
    static void importBrokerDefinitions() throws Exception {
        RabbitMQContainerFactory.importDefinitions(RABBITMQ);
    }

    @BeforeEach
    void connectListenerAndProducer() {
        var jmsConfig = new JmsConfig();
        var serviceBusOnRabbitMq = new MessagingProperties(MessagingProperties.BrokerType.SERVICEBUS,
                RABBITMQ.getAmqpUrl(), null, null, "ilm", null, RABBITMQ.getAdminUsername(),
                RABBITMQ.getAdminPassword(), null, null, null, null, null, null, null, null);
        ConnectionFactory connectionFactory = jmsConfig.connectionFactory(serviceBusOnRabbitMq);

        listenerContainer = new RecoveryCountingListenerContainer();
        listenerContainer.setConnectionFactory(connectionFactory);
        listenerContainer.setDestinationName(QUEUE);
        listenerContainer
                .setMessageListener((SessionAwareMessageListener<TextMessage>) (message, session) -> received
                        .add(message.getText()));
        listenerContainer.afterPropertiesSet();
        listenerContainer.start();

        producerPool = jmsConfig.producerConnectionFactory(connectionFactory, serviceBusOnRabbitMq);
        jmsTemplate = new JmsTemplate(producerPool);
    }

    @AfterEach
    void disconnect() {
        listenerContainer.shutdown();
        producerPool.stop();
    }

    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    void deliversWithoutListenerRecovery_whenBrokerClosesTheConnections() throws Exception {
        // given
        var sentBeforeClose = "sent before the broker closed the connections";
        var sentAfterClose = "sent after the broker closed the connections";
        jmsTemplate.convertAndSend(QUEUE, sentBeforeClose);
        assertThat(received.poll(DELIVERY_TIMEOUT_SECONDS, TimeUnit.SECONDS)).isEqualTo(sentBeforeClose);
        List<String> connectionsBeforeClose = listBrokerConnections();

        // when
        closeAllBrokerConnections();
        jmsTemplate.convertAndSend(QUEUE, sentAfterClose);

        // then
        assertThat(received.poll(DELIVERY_TIMEOUT_SECONDS, TimeUnit.SECONDS)).isEqualTo(sentAfterClose);
        assertThat(listenerContainer.recoveries()).isZero();
        assertThat(listBrokerConnections()).isNotEmpty().doesNotContainAnyElementsOf(connectionsBeforeClose);
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static List<String> listBrokerConnections() throws Exception {
        ExecResult result = runRabbitmqctl("list_connections", "name", "--quiet", "--no-table-headers");
        return result.getStdout().lines().filter(line -> !line.isBlank()).toList();
    }

    private static void closeAllBrokerConnections() throws Exception {
        runRabbitmqctl("close_all_connections", "closed by the test");
    }

    private static ExecResult runRabbitmqctl(String... arguments) throws Exception {
        var command = new String[arguments.length + 1];
        command[0] = "rabbitmqctl";
        System.arraycopy(arguments, 0, command, 1, arguments.length);
        ExecResult result = RABBITMQ.execInContainer(command);
        assertThat(result.getExitCode()).describedAs(result.getStderr()).isZero();
        return result;
    }

    /** Counts the times the container rebuilt its connection after its consumer failed. */
    private static final class RecoveryCountingListenerContainer extends DefaultMessageListenerContainer {

        private final AtomicInteger recoveries = new AtomicInteger();

        @Override
        protected void recoverAfterListenerSetupFailure() {
            recoveries.incrementAndGet();
            super.recoverAfterListenerSetupFailure();
        }

        int recoveries() {
            return recoveries.get();
        }
    }
}
