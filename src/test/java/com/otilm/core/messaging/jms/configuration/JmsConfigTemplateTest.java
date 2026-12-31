package com.otilm.core.messaging.jms.configuration;

import jakarta.jms.Connection;
import jakarta.jms.JMSException;
import jakarta.jms.MessageProducer;
import jakarta.jms.Queue;
import jakarta.jms.Session;
import jakarta.jms.TextMessage;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.messaginghub.pooled.jms.JmsPoolConnectionFactory;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.jms.UncategorizedJmsException;
import org.springframework.jms.core.JmsTemplate;
import org.springframework.jms.support.converter.SimpleMessageConverter;
import org.springframework.transaction.support.TransactionSynchronizationManager;

import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** Sends made while a transaction scope is open, which is where Core's follow-up work runs. */
@ExtendWith(MockitoExtension.class)
class JmsConfigTemplateTest {

    private static final String QUEUE = "/queues/core.events";

    @Mock
    private JmsPoolConnectionFactory connectionPool;

    @Mock
    private Connection brokenConnection;

    @Mock
    private Session brokenSession;

    private JmsTemplate jmsTemplate;

    @BeforeEach
    void breakTheFirstSession() throws Exception {
        when(connectionPool.createConnection()).thenReturn(brokenConnection);
        when(brokenConnection.createSession(false, Session.AUTO_ACKNOWLEDGE)).thenReturn(brokenSession);
        when(brokenSession.createQueue(anyString())).thenThrow(new JMSException("session is broken"));
        var rabbitMq = new MessagingProperties(MessagingProperties.BrokerType.RABBITMQ, "amqp://rabbitmq:5672", null,
                null, "ilm", null, "user", "secret", null, null, null, null, null, null, null, null);
        jmsTemplate = new JmsConfig().jmsTemplate(connectionPool, new SimpleMessageConverter(), rabbitMq);
    }

    @BeforeEach
    void openTransactionScope() {
        TransactionSynchronizationManager.initSynchronization();
    }

    @AfterEach
    void closeTransactionScope() {
        TransactionSynchronizationManager.clear();
        TransactionSynchronizationManager.unbindResourceIfPossible(connectionPool);
    }

    @Test
    void returnsTheSessionToThePool_whenASendFails() throws Exception {
        // given — the pool hands out a broken session

        // when
        ThrowingCallable send = () -> jmsTemplate.convertAndSend(QUEUE, "lost");

        // then
        assertThatThrownBy(send).isInstanceOf(UncategorizedJmsException.class);
        verify(brokenSession).close();
        verify(brokenConnection).close();
    }

    @Test
    void sendsOnANewSession_whenThePreviousSendFailed() throws Exception {
        // given
        ThrowingCallable failedSend = () -> jmsTemplate.convertAndSend(QUEUE, "first attempt");
        assertThatThrownBy(failedSend).isInstanceOf(UncategorizedJmsException.class);
        MessageProducer healthyProducer = offerHealthySession();

        // when
        jmsTemplate.convertAndSend(QUEUE, "second attempt");

        // then
        verify(healthyProducer).send(any(TextMessage.class));
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    /** Makes the pool hand out a working session next, and returns that session's producer. */
    private MessageProducer offerHealthySession() throws JMSException {
        var connection = mock(Connection.class);
        var session = mock(Session.class);
        var producer = mock(MessageProducer.class);
        when(connectionPool.createConnection()).thenReturn(connection);
        when(connection.createSession(false, Session.AUTO_ACKNOWLEDGE)).thenReturn(session);
        when(session.createQueue(QUEUE)).thenReturn(mock(Queue.class));
        when(session.createProducer(any())).thenReturn(producer);
        when(session.createTextMessage(anyString())).thenReturn(mock(TextMessage.class));
        return producer;
    }
}
