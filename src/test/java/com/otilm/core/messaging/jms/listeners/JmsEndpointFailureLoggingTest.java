package com.otilm.core.messaging.jms.listeners;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.otilm.api.exception.MessageHandlingException;
import com.otilm.core.messaging.jms.configuration.MessagingProperties;
import jakarta.jms.TextMessage;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.slf4j.LoggerFactory;
import org.springframework.jms.config.SimpleJmsListenerEndpoint;
import org.springframework.retry.support.RetryTemplate;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class JmsEndpointFailureLoggingTest {

    private static final String ENDPOINT_ID = "testListener";
    private static final String DESTINATION = "/queues/test";

    private final Logger endpointLogger = (Logger) LoggerFactory.getLogger(AbstractJmsEndpointConfig.class);
    private final ListAppender<ILoggingEvent> logged = new ListAppender<>();

    @Mock
    private MessagingProperties messagingProperties;

    @Mock
    private TextMessage textMessage;

    @BeforeEach
    void captureEndpointLogs() {
        logged.start();
        endpointLogger.addAppender(logged);
    }

    @AfterEach
    void stopCapturingEndpointLogs() {
        endpointLogger.detachAppender(logged);
    }

    @Test
    void logsTheFailureWithoutTheMessageData_whenTheHandlerCannotHandleTheMessage() throws Exception {
        // given
        var failure = "Processing the Secret create action failed";
        var secretPayload = "secret-payload";
        SimpleJmsListenerEndpoint endpoint = createEndpointWithProcessor(message -> {
            throw new MessageHandlingException("action", Map.of("encryptedContent", secretPayload), failure);
        });

        // when
        endpoint.getMessageListener().onMessage(stubTextMessage("\"first\""));

        // then
        assertThat(collectErrorEvents()).singleElement().satisfies(event -> {
            assertThat(event.getFormattedMessage())
                    .contains(DESTINATION, ENDPOINT_ID, failure)
                    .doesNotContain(secretPayload);
            assertThat(event.getThrowableProxy()).isNull();
        });
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private List<ILoggingEvent> collectErrorEvents() {
        return logged.list.stream().filter(event -> event.getLevel() == Level.ERROR).toList();
    }

    private SimpleJmsListenerEndpoint createEndpointWithProcessor(MessageProcessor<String> processor) {
        when(messagingProperties.brokerType()).thenReturn(MessagingProperties.BrokerType.RABBITMQ);

        AbstractJmsEndpointConfig<String> config = new AbstractJmsEndpointConfig<>(new ObjectMapper(), processor,
                new RetryTemplate(), messagingProperties) {
            @Override
            public SimpleJmsListenerEndpoint listenerEndpoint() {
                return listenerEndpointInternal(ENDPOINT_ID, DESTINATION, "test", null, "1", String.class);
            }
        };

        return config.listenerEndpoint();
    }

    private TextMessage stubTextMessage(String json) throws Exception {
        when(textMessage.getText()).thenReturn(json);
        return textMessage;
    }
}
