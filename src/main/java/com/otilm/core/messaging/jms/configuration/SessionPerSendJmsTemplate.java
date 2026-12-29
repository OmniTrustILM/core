package com.otilm.core.messaging.jms.configuration;

import jakarta.jms.Connection;
import jakarta.jms.ConnectionFactory;
import jakarta.jms.JMSException;
import jakarta.jms.Session;
import org.springframework.jms.core.JmsTemplate;
import org.springframework.jms.core.SessionCallback;
import org.springframework.jms.support.JmsUtils;

/**
 * Takes a session from the pool for each send. Spring's own template keeps one session for a whole transaction scope,
 * so every retry of a failed send there would use the same broken session.
 */
class SessionPerSendJmsTemplate extends JmsTemplate {

    SessionPerSendJmsTemplate(ConnectionFactory connectionFactory) {
        super(connectionFactory);
    }

    @Override
    public <T> T execute(SessionCallback<T> action, boolean startConnection) {
        Connection connection = null;
        Session session = null;
        try {
            connection = createConnection();
            session = createSession(connection);
            if (startConnection) {
                connection.start();
            }
            return action.doInJms(session);
        } catch (JMSException e) {
            throw convertJmsAccessException(e);
        } finally {
            JmsUtils.closeSession(session);
            JmsUtils.closeConnection(connection);
        }
    }
}
